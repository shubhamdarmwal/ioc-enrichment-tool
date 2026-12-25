#!/usr/bin/env node
// lookup-cli.js - console tool (Phases 1-2).
//
// Usage (from the repo root):
//   npm run lookup -- 8.8.8.8
//   npm run lookup -- "8[.]8[.]8[.]8" example.com 44d88612fea8a8f36de82e1278abb02f
//   npm run lookup -- --detect-only "hxxps://evil[.]com/login"
//
// For every argument it detects the IOC type, then asks every source that
// supports that type (VirusTotal, AbuseIPDB, AlienVault OTX) at the same
// time, and prints one row per source. A source that fails (bad key,
// timeout, quota) shows its problem in its row; the others still answer.
// Under the table it prints the combined verdict, risk score, confidence and
// the reasons behind them (scoring/score.js).

import { styleText } from 'node:util';
import { config } from '../src/config.js';
import { detectIoc } from '../src/ioc/detect.js';
import { SOURCES, lookupAll } from '../src/sources/index.js';
import { scoreResults } from '../src/scoring/score.js';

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

function printUsage() {
  console.log(`
${bold('IOC Enrichment Tool - CLI')}

Usage:
  npm run lookup -- <ioc> [more iocs...]
  npm run lookup -- --detect-only <ioc> [more iocs...]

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
    const ms = r.latencyMs === null ? '' : `  (${r.latencyMs} ms)`;
    console.log(dim(`  ${(labelOf[r.source] ?? r.source).padEnd(COL_SOURCE)}${r.link}${ms}`));
  }
}

function printVerdict(scored) {
  const colour = VERDICT_COLOUR[scored.verdict] ?? dim;
  const risk = scored.riskScore === null ? 'no score' : `risk ${scored.riskScore}/100`;
  console.log(`\n${label('Verdict')}${bold(colour(scored.verdict.toUpperCase()))}  ${risk}, confidence ${scored.confidence}`);
  console.log(dim('Why:'));
  for (const reason of scored.reasons) console.log(dim(`  - ${reason}`));
}

async function main() {
  const args = process.argv.slice(2);
  const detectOnly = args.includes('--detect-only');
  const iocs = args.filter((a) => a !== '--detect-only');

  if (iocs.length === 0 || args.includes('--help') || args.includes('-h')) {
    printUsage();
    process.exitCode = iocs.length === 0 ? 1 : 0;
    return;
  }

  if (!detectOnly) {
    const missing = SOURCES.filter((s) => !config[s.keyName]).map((s) => s.label);
    if (missing.length === SOURCES.length) {
      console.log(
        yellow('Note: no API keys found. Copy server/.env.example to server/.env and add your keys.\n') +
          yellow('      Running type detection only.\n'),
      );
    } else if (missing.length > 0) {
      console.log(yellow(`Note: no API key for ${missing.join(', ')} - those rows will show [skipped].\n`));
    }
  }
  const anyKey = SOURCES.some((s) => config[s.keyName]);

  for (const input of iocs) {
    console.log(`${cyan('▶')} ${bold(input)}`);
    const ioc = detectIoc(input);

    if (!ioc.valid) {
      console.log(`${label('Result')}${red('invalid')} - ${ioc.reason}\n`);
      continue;
    }

    console.log(`${label('Type')}${bold(ioc.type)}`);
    if (ioc.value !== input) console.log(`${label('Normalized')}${ioc.value}`);
    if (ioc.hostType) console.log(`${label('Host')}${ioc.host} (${ioc.hostType})`);
    for (const note of ioc.notes) console.log(`${label('Note')}${note}`);

    if (ioc.reservedRange) {
      console.log(`${label('Scope')}${yellow(ioc.reservedRange)} - not sent to threat-intel APIs\n`);
      continue;
    }

    if (!detectOnly && anyKey) {
      console.log('');
      const results = await lookupAll(ioc, { keys: config, timeoutMs: config.requestTimeoutMs });
      printSourceTable(results);
      printVerdict(scoreResults(results));
    }

    console.log('');
  }
}

main().catch((err) => {
  // Print only the message - a full error object could include request details.
  console.error(red(`Unexpected error: ${err.message}`));
  process.exitCode = 1;
});
