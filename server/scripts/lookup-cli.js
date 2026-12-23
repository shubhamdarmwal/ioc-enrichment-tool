#!/usr/bin/env node
// lookup-cli.js - Phase 1 console tool.
//
// Usage (from the repo root):
//   npm run lookup -- 8.8.8.8
//   npm run lookup -- "8[.]8[.]8[.]8" example.com 44d88612fea8a8f36de82e1278abb02f
//   npm run lookup -- --detect-only "hxxps://evil[.]com/login"
//
// For every argument it: detects the IOC type, and if it is a public IP,
// asks AbuseIPDB about it. Other sources arrive in Phase 2.

import { styleText } from 'node:util';
import { config } from '../src/config.js';
import { detectIoc, IOC_TYPES } from '../src/ioc/detect.js';
import { checkIp } from '../src/sources/abuseipdb.js';

// styleText adds terminal colours (and automatically skips them when output
// is not a terminal or NO_COLOR is set).
const bold = (t) => styleText('bold', t);
const dim = (t) => styleText('dim', t);
const red = (t) => styleText('red', t);
const yellow = (t) => styleText('yellow', t);
const green = (t) => styleText('green', t);
const cyan = (t) => styleText('cyan', t);

const label = (name) => dim(name.padEnd(12));

function printUsage() {
  console.log(`
${bold('IOC Enrichment Tool - Phase 1 CLI')}

Usage:
  npm run lookup -- <ioc> [more iocs...]
  npm run lookup -- --detect-only <ioc> [more iocs...]

Examples:
  npm run lookup -- 8.8.8.8
  npm run lookup -- "1[.]1[.]1[.]1" "hxxps://example[.]com/login"
  npm run lookup -- 44d88612fea8a8f36de82e1278abb02f
`);
}

/**
 * Give a rough reading of the AbuseIPDB score, so a beginner can interpret it.
 * (Real scoring across all sources is built in Phase 3.)
 */
function describeAbuseScore(score, { isWhitelisted, totalReports }) {
  if (score === 0) {
    // A score of 0 can still come with reports (e.g. AbuseIPDB whitelists
    // big public services), so say why it is 0 instead of "no reports".
    if (isWhitelisted) return green('0/100 - whitelisted, low risk');
    if (totalReports === 0) return green('0/100 - no abuse reports');
    return green('0/100 - low risk');
  }
  if (score < 25) return green(`${score}/100 - low`);
  if (score < 75) return yellow(`${score}/100 - medium, worth a closer look`);
  return red(`${score}/100 - high, likely abusive`);
}

function printAbuseResult(result) {
  if (result.status !== 'ok') {
    const colour = result.status === 'skipped' ? yellow : red;
    console.log(`${label('AbuseIPDB')}${colour(`[${result.status}]`)} ${result.error.message}`);
    return;
  }

  const d = result.data;
  console.log(`${label('AbuseIPDB')}${describeAbuseScore(d.abuseConfidenceScore, d)}`);
  console.log(
    `${label('')}${d.totalReports} reports from ${d.distinctReporters} users` +
      (d.lastReportedAt ? `, last on ${d.lastReportedAt.slice(0, 10)}` : ''),
  );
  const facts = [
    d.countryCode,
    d.isp,
    d.usageType,
    d.isWhitelisted ? 'whitelisted' : null,
    d.isTor ? 'Tor exit node' : null,
  ].filter(Boolean);
  if (facts.length) console.log(`${label('')}${facts.join(' · ')}`);
  console.log(`${label('')}${dim(result.link)}  ${dim(`(${result.latencyMs} ms)`)}`);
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

  if (!detectOnly && !config.abuseipdbApiKey) {
    console.log(
      yellow('Note: no AbuseIPDB key found. Copy server/.env.example to server/.env and add your key.\n') +
        yellow('      Running type detection only.\n'),
    );
  }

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
      console.log(`${label('Scope')}${yellow(ioc.reservedRange)} - not sent to threat-intel APIs`);
    }

    const isPublicIp =
      (ioc.type === IOC_TYPES.IPV4 || ioc.type === IOC_TYPES.IPV6) && !ioc.reservedRange;

    if (!detectOnly && isPublicIp && config.abuseipdbApiKey) {
      const result = await checkIp(ioc.value, {
        apiKey: config.abuseipdbApiKey,
        timeoutMs: config.requestTimeoutMs,
      });
      printAbuseResult(result);
    } else if (!detectOnly && !isPublicIp && !ioc.reservedRange) {
      console.log(`${label('AbuseIPDB')}${dim('only checks IP addresses (more sources in Phase 2)')}`);
    }

    console.log('');
  }
}

main().catch((err) => {
  // Print only the message - a full error object could include request details.
  console.error(red(`Unexpected error: ${err.message}`));
  process.exitCode = 1;
});
