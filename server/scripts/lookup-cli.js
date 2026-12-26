#!/usr/bin/env node
// lookup-cli.js - the command line.
//
// Usage (from the repo root):
//   npm run lookup -- 8.8.8.8
//   npm run lookup -- "8[.]8[.]8[.]8" example.com 44d88612fea8a8f36de82e1278abb02f
//   npm run lookup -- --detect-only "hxxps://evil[.]com/login"
//   npm run lookup -- --no-cache 8.8.8.8
//   npm run --silent lookup -- --json 8.8.8.8
//   npm run lookup -- --file list.txt
//
// For every argument it detects the IOC type, then asks every source that
// supports that type (VirusTotal, AbuseIPDB, AlienVault OTX, URLhaus) at the same
// time, and prints one row per source. A source that fails (bad key,
// timeout, quota) shows its problem in its row; the others still answer.
// Under the table it prints the combined verdict, risk score, confidence and
// the reasons behind them (scoring/score.js).
//
// Saved answers and limit counts are shared with the web server
// (services/saved.js). When a source's limit is used up, it says so and waits.
//
// Results go to the normal output (stdout), messages to the error output
// (stderr). With --json the normal output is only JSON, so another program
// can read it.

import path from 'node:path';
import { parseArgs, styleText } from 'node:util';
import { config } from '../src/config.js';
import { detectIoc } from '../src/ioc/detect.js';
import { SOURCES, lookupAll } from '../src/sources/index.js';
import { scoreResults } from '../src/scoring/score.js';
import { detectItem, lookupItem, toSafeJson } from '../src/services/lookupItem.js';
import { uniqueItems } from '../src/services/jobs.js';
import { readListFile } from '../src/services/listFile.js';
import { dailyLimitWarnings, describeList, summarize } from '../src/services/listSummary.js';
import { openSaved } from '../src/services/saved.js';

/** Longest wait for one source's turn. A normal wait is under a minute; a pause can be hours. */
const MAX_WAIT_MS = 3 * 60_000;

// styleText adds terminal colours (and automatically skips them when output
// is not a terminal or NO_COLOR is set).
const bold = (t) => styleText('bold', t);
const dim = (t) => styleText('dim', t);
const red = (t) => styleText('red', t);
const yellow = (t) => styleText('yellow', t);
const green = (t) => styleText('green', t);
const cyan = (t) => styleText('cyan', t);

const label = (name) => dim(name.padEnd(12));

// Table column widths. Pad BEFORE colouring: colour codes are invisible
// characters that would otherwise break the alignment.
const COL_SOURCE = 16;
const COL_VERDICT = 14;
const COL_SCORE = 6;

const VERDICT_COLOUR = { clean: green, suspicious: yellow, malicious: red, unknown: dim };

// Statuses that are a choice or a fact, not a failure.
const QUIET_STATUSES = new Set(['unsupported', 'skipped', 'not_found']);

function printUsage(print) {
  print(`
${bold('IOCyou - IOC lookup')}

Usage:
  npm run lookup -- [options] <ioc> [more iocs...]

Options:
  --file <path>   check every IOC in a text file, one per line
  --detect-only   only show the type; ask no source
  --no-cache      ask the sources again instead of using saved answers
  --json          print the results as JSON, for scripts (use: npm run --silent lookup -- --json ...)
  --help, -h      show this text

Examples:
  npm run lookup -- 8.8.8.8
  npm run lookup -- "1[.]1[.]1[.]1" "hxxps://example[.]com/login"
  npm run lookup -- 44d88612fea8a8f36de82e1278abb02f
`);
}

/** The text and colour of the Verdict column for one result. */
function verdictCell(result) {
  if (result.status === 'ok') return { text: result.verdict, colour: VERDICT_COLOUR[result.verdict] ?? dim };
  if (result.status === 'unsupported') return { text: 'n/a', colour: dim };
  const colour = QUIET_STATUSES.has(result.status) ? yellow : red;
  return { text: `[${result.status}]`, colour };
}

/** How fast the answer came, or how old it is. */
function answerNote(result) {
  if (result.cached) return `  (saved answer from ${result.fetchedAt.slice(0, 16).replace('T', ' ')} UTC)`;
  return result.latencyMs === null ? '' : `  (${result.latencyMs} ms)`;
}

function printSourceTable(results) {
  const labelOf = Object.fromEntries(SOURCES.map((s) => [s.id, s.label]));

  console.log(
    dim(`${'Source'.padEnd(COL_SOURCE)}${'Verdict'.padEnd(COL_VERDICT)}${'Score'.padStart(COL_SCORE)}  Summary`),
  );
  for (const r of results) {
    const v = verdictCell(r);
    const score = r.score === null ? '-' : String(r.score);
    const summary = r.status === 'unsupported' ? dim(r.summary) : r.summary;
    console.log(
      `${(labelOf[r.source] ?? r.source).padEnd(COL_SOURCE)}` +
        `${v.colour(v.text.padEnd(COL_VERDICT))}` +
        `${score.padStart(COL_SCORE)}  ${summary}`,
    );
  }

  const links = results.filter((r) => r.link && r.status !== 'unsupported');
  for (const r of links) {
    console.log(dim(`  ${(labelOf[r.source] ?? r.source).padEnd(COL_SOURCE)}${r.link}${answerNote(r)}`));
  }
}

function printVerdict(scored) {
  const colour = VERDICT_COLOUR[scored.verdict] ?? dim;
  const risk = scored.riskScore === null ? 'no score' : `risk ${scored.riskScore}/100`;
  console.log(`\n${label('Verdict')}${bold(colour(scored.verdict.toUpperCase()))}  ${risk}, confidence ${scored.confidence}`);
  console.log(dim('Why:'));
  for (const reason of scored.reasons) console.log(dim(`  - ${reason}`));
}

function readArgs() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      'detect-only': { type: 'boolean', default: false },
      'no-cache': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      file: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  const { file, json, help } = values;
  // npm starts this script inside server/. INIT_CWD is the folder npm was started in.
  const listed = file === undefined || help ? [] : readListFile(path.resolve(process.env.INIT_CWD ?? '.', file));
  return { detectOnly: values['detect-only'], fresh: values['no-cache'], json, help, isList: file !== undefined, iocs: [...positionals, ...listed] };
}

/** The text as typed, without characters that could control the terminal: a list may come from someone else. */
const printable = (text) => text.replace(/[\p{Cc}\p{Cf}]/gu, '?');

async function main() {
  let args;
  try {
    args = readArgs();
  } catch (err) {
    // An option we don't know (never treat it as an IOC), or a list we can't read.
    const badOption = err.code?.startsWith('ERR_PARSE_ARGS');
    console.error(red(badOption ? err.message.split('. ')[0] : err.message));
    if (badOption) printUsage(console.error);
    process.exitCode = 1;
    return;
  }
  const { detectOnly, fresh, json, isList } = args;
  let { iocs } = args;

  if (iocs.length === 0 || args.help) {
    printUsage(args.help ? console.log : console.error);
    process.exitCode = args.help ? 0 : 1;
    return;
  }

  if (!detectOnly) {
    const missing = SOURCES.filter((s) => !config[s.keyName]).map((s) => s.label);
    if (missing.length === SOURCES.length) {
      console.error(
        yellow('Note: no API keys found. Copy server/.env.example to server/.env and add your keys.\n') +
          yellow('      Without a key, no source can be asked.\n'),
      );
    } else if (missing.length > 0) {
      console.error(yellow(`Note: no API key for ${missing.join(', ')} - those rows will show [skipped].\n`));
    }
  }
  const anyKey = SOURCES.some((s) => config[s.keyName]);
  const saved = !detectOnly && anyKey ? await openSaved({ config, fresh, onProblem: (m) => console.error(yellow(m)) }) : null;
  const lookupOptions = {
    keys: config,
    timeoutMs: config.requestTimeoutMs,
    cache: saved?.cache,
    throttles: saved?.throttles,
    maxWaitMs: MAX_WAIT_MS,
    // Messages go to the error output, so they never mix with the results.
    onWait: (source, ms) => console.error(yellow(`${source.label}: limit reached, waiting ${Math.ceil(ms / 1000)} s for the next free lookup...`)),
  };

  if (isList) {
    const { items, duplicatesRemoved } = uniqueItems(iocs);
    iocs = items.map((item) => item.input);
    console.error(describeList(items, duplicatesRemoved, detectOnly ? {} : lookupOptions));
    if (!detectOnly) for (const warning of dailyLimitWarnings(items, lookupOptions)) console.error(yellow(warning));
  }
  const outcomes = []; // one word per entry, for the last line of a list

  if (json) {
    const items = [];
    for (const input of iocs) {
      const item = detectOnly ? await detectItem(input) : await lookupItem(input, lookupOptions);
      items.push(item);
      outcomes.push(item.result ? (item.result.verdict ?? 'detected') : item.status);
      if (isList) console.error(dim(`${items.length} of ${iocs.length} checked`));
    }
    console.log(toSafeJson(items));
    if (isList) console.error(summarize(outcomes));
    saved?.close();
    return;
  }

  for (const [i, input] of iocs.entries()) {
    const position = isList ? dim(`[${i + 1}/${iocs.length}] `) : '';
    console.log(`${cyan('▶')} ${position}${bold(printable(input))}`);
    const ioc = detectIoc(input);

    if (!ioc.valid) {
      console.log(`${label('Result')}${red('invalid')} - ${printable(ioc.reason)}\n`);
      outcomes.push('invalid');
      continue;
    }

    console.log(`${label('Type')}${bold(ioc.type)}`);
    if (ioc.value !== input) console.log(`${label('Normalized')}${ioc.value}`);
    if (ioc.hostType) console.log(`${label('Host')}${ioc.host} (${ioc.hostType})`);
    for (const note of ioc.notes) console.log(`${label('Note')}${note}`);

    if (ioc.reservedRange) {
      console.log(`${label('Scope')}${yellow(ioc.reservedRange)} - not sent to threat-intel APIs\n`);
      outcomes.push(detectOnly ? 'detected' : 'unknown');
      continue;
    }

    if (saved) {
      console.log('');
      const results = await lookupAll(ioc, lookupOptions);
      printSourceTable(results);
      const scored = scoreResults(results);
      printVerdict(scored);
      outcomes.push(scored.verdict);
    } else {
      outcomes.push(detectOnly ? 'detected' : 'unknown');
    }

    console.log('');
  }
  if (isList) console.error(summarize(outcomes));
  saved?.close();
}

main().catch((err) => {
  // Print only the message - a full error object could include request details.
  console.error(red(`Unexpected error: ${err.message}`));
  process.exitCode = 1;
});
