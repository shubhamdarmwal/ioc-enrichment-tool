// ticket.js - turns one lookup result into plain text for a ticket.
//
// Tickets are read by other people and other tools, so:
//  - The IOC is always DEFANGED, and vendor links are left out (some contain
//    the real address). Nobody can open it from the ticket by accident.
//  - Some text comes from the sources. Each piece is kept on ONE line, so it
//    can't add fake lines such as "Verdict: Clean" to the ticket.

import { capitalize, sourceLabel, typeLabel } from './format.js';

/** Line breaks, other control characters, and invisible ones that can reorder text. */
const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu;

/** Any text -> one line, with the IOC and any web address in it defanged. */
function oneLine(text, ioc) {
  let line = String(text ?? '').replace(UNSAFE_CHARS, ' ');
  if (ioc.value) line = line.replaceAll(ioc.value, ioc.defanged);
  return line
    .replace(/\bhttp(s?):\/\//gi, 'hxxp$1://')
    .replace(/\s+/g, ' ')
    .trim();
}

/** "2026-12-26T08:30:12.000Z" -> "2026-12-26 08:30 UTC". Tickets are shared across time zones. */
export function formatUtc(iso) {
  const time = new Date(iso ?? NaN);
  if (Number.isNaN(time.getTime())) return 'unknown time';
  return `${time.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

function sourceLine(s, ioc) {
  const answer = s.status === 'unsupported' ? 'not applicable' : oneLine(s.summary, ioc);
  // A saved answer can be hours older than the lookup, so say how old it is.
  const age = s.cached && s.fetchedAt ? ` (saved answer from ${formatUtc(s.fetchedAt)})` : '';
  return `- ${sourceLabel(s.source)}: ${answer}${age}`;
}

/**
 * The reasons that explain the SCORE. The API also gives one reason per source
 * ("VirusTotal: 66/68 engines..."), which would repeat the Sources list.
 */
function scoreReasons({ reasons, sources }) {
  const prefixes = sources.map((s) => `${sourceLabel(s.source)}: `);
  return (reasons ?? []).filter((reason) => !prefixes.some((p) => reason.startsWith(p)));
}

/** @param {object} result  a LookupResult from the API */
export function ticketText(result) {
  const { ioc } = result;
  const risk = result.riskScore === null ? 'no score' : `${result.riskScore}/100`;
  const lines = [
    `IOC: ${oneLine(ioc.defanged, ioc)} (${typeLabel(ioc.type)})`,
    `Verdict: ${capitalize(result.verdict)}`,
    `Risk: ${risk}, confidence ${result.confidence}`,
    `Checked: ${formatUtc(result.generatedAt)}`,
    '',
    'Sources:',
    ...result.sources.map((s) => sourceLine(s, ioc)),
  ];
  const reasons = scoreReasons(result);
  if (reasons.length > 0) {
    lines.push('', 'Why:', ...reasons.map((reason) => `- ${oneLine(reason, ioc)}`));
  }
  lines.push('', 'Checked with IOCyou');
  return lines.join('\n');
}
