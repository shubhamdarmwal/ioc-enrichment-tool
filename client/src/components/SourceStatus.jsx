// SourceStatus.jsx - how much of each source's limit is used: a thin bar and
// a few words, e.g. "VirusTotal  3 of 4 this minute, 120 of 500 today".
// So a single lookup showing "Rate limited" is no surprise.

import { formatSeconds } from '../utils/format.js';

/**
 * @returns {{ text: string, used: number, warn?: boolean } | null}
 *   used: how full the bar is, 0 to 1. null: nothing to show.
 */
function describe(source, bulkSecondsLeft) {
  if (!source.configured) return { text: 'no API key, skipped', used: 0 };
  const t = source.throttle;
  if (!t) return null; // no limits we track (e.g. OTX)

  if (t.pausedForSec > 0) return { text: `asked us to slow down, paused for ${formatSeconds(t.pausedForSec)}`, used: 1, warn: true };
  if (t.perDay && t.usedToday >= t.perDay) return { text: `today's ${t.perDay} lookups are used up (resets at midnight UTC)`, used: 1, warn: true };
  if (t.waiting > 0) {
    const job = bulkSecondsLeft > 0 ? ` (bulk job, about ${formatSeconds(bulkSecondsLeft)} left)` : '';
    return { text: `${t.waiting} lookup${t.waiting === 1 ? '' : 's'} waiting${job}`, used: 1, warn: true };
  }

  const parts = [];
  let used = 0; // the limit that is closest to full decides the bar
  if (t.perMinute) {
    parts.push(`${t.usedLastMinute} of ${t.perMinute} this minute`);
    used = Math.max(used, t.usedLastMinute / t.perMinute);
  }
  if (t.perDay) {
    parts.push(`${t.usedToday} of ${t.perDay} today`);
    used = Math.max(used, t.usedToday / t.perDay);
  }
  return { text: parts.join(', '), used: Math.min(used, 1) };
}

export function SourceStatus({ sources, bulkSecondsLeft = 0 }) {
  if (!sources) return null;
  const limits = sources.map((s) => ({ id: s.id, label: s.label, ...describe(s, bulkSecondsLeft) })).filter((l) => l.text);
  if (limits.length === 0) return null;
  return (
    <ul className="source-status" aria-label="Source limits">
      {limits.map((l) => (
        <li key={l.id} className={l.warn ? 'warn' : undefined}>
          <div className="limit-text">
            <strong>{l.label}</strong> <span>{l.text}</span>
          </div>
          {/* The words above say the same, so screen readers skip the bar. */}
          <div className="limit-track" aria-hidden="true">
            <div className="limit-fill" style={{ width: `${l.used * 100}%` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}
