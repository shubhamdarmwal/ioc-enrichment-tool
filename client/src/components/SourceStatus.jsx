// SourceStatus.jsx - one short line about the sources' limits, e.g.
//   "VirusTotal: 3 of 4 lookups this minute, 120 of 500 today"
//   "VirusTotal busy: 6 lookups waiting (bulk job, about 2 min left)"
// so a single lookup showing "VirusTotal rate limited" is no surprise.

import { formatSeconds } from '../utils/format.js';

function describe(source, bulkSecondsLeft) {
  if (!source.configured) return `${source.label}: no API key, skipped`;
  const t = source.throttle;
  if (!t) return null; // no limits we track (e.g. OTX)

  if (t.pausedForSec > 0) return `${source.label} asked us to slow down: paused for ${formatSeconds(t.pausedForSec)}`;
  if (t.perDay && t.usedToday >= t.perDay) return `${source.label}: today's ${t.perDay} lookups are used up (resets at midnight UTC)`;
  if (t.waiting > 0) {
    const job = bulkSecondsLeft > 0 ? ` (bulk job, about ${formatSeconds(bulkSecondsLeft)} left)` : '';
    return `${source.label} busy: ${t.waiting} lookup${t.waiting === 1 ? '' : 's'} waiting${job}`;
  }
  const parts = [];
  if (t.perMinute) parts.push(`${t.usedLastMinute} of ${t.perMinute} lookups this minute`);
  if (t.perDay) parts.push(`${t.usedToday} of ${t.perDay} today`);
  return `${source.label}: ${parts.join(', ')}`;
}

export function SourceStatus({ sources, bulkSecondsLeft = 0 }) {
  if (!sources) return null;
  const lines = sources.map((s) => ({ id: s.id, text: describe(s, bulkSecondsLeft), busy: s.throttle?.waiting > 0 })).filter((l) => l.text);
  if (lines.length === 0) return null;
  return (
    <ul className="source-status small" aria-label="Source limits">
      {lines.map((l) => (
        <li key={l.id} className={l.busy ? 'busy' : undefined}>
          {l.text}
        </li>
      ))}
    </ul>
  );
}
