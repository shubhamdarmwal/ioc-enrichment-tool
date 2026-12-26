// listSummary.js - what the command line says before and after a long list.

import { SOURCES } from '../sources/index.js';
import { countCalls, estimateSeconds } from './jobs.js';

const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;

/** "Checking 3 entries (1 duplicate skipped)." and, if it will be slow, for how long. */
export function describeList(items, duplicatesRemoved, { sources = SOURCES, keys, cache } = {}) {
  const skipped = duplicatesRemoved > 0 ? ` (${count(duplicatesRemoved, 'duplicate', 'duplicates')} skipped)` : '';
  const iocs = items.map((item) => item.ioc).filter((ioc) => ioc.valid);
  const minutes = estimateSeconds(iocs, { sources, keys, cache }) / 60;
  const time = minutes > 0 ? ` This can take up to about ${count(minutes, 'minute', 'minutes')}, because of the sources' limits.` : '';
  return `Checking ${count(items.length, 'entry', 'entries')}${skipped}.${time}`;
}

/** One warning for each source that hasn't enough lookups left today. */
export function dailyLimitWarnings(items, { sources = SOURCES, keys, cache, throttles } = {}) {
  const iocs = items.map((item) => item.ioc).filter((ioc) => ioc.valid);
  const warnings = [];
  for (const s of sources) {
    const limit = throttles?.[s.id]?.status();
    if (!limit?.perDay) continue;
    const left = Math.max(0, limit.perDay - limit.usedToday);
    const needed = countCalls(s, iocs, { keys, cache });
    if (needed > left) {
      warnings.push(`${s.label}: ${needed} lookups needed, but only ${left} left today. The rest get no ${s.label} answer. Run the list again after midnight UTC to add them.`);
    }
  }
  return warnings;
}

const ORDER = ['malicious', 'suspicious', 'clean', 'unknown', 'detected', 'invalid', 'error'];

/** ["clean", "malicious", "clean"] -> "Done: 1 malicious, 2 clean" */
export function summarize(outcomes) {
  const parts = ORDER.map((o) => [o, outcomes.filter((x) => x === o).length]).filter(([, n]) => n > 0);
  return `Done: ${parts.map(([o, n]) => `${n} ${o}`).join(', ')}`;
}
