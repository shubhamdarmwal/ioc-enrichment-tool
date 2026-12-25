// VerdictBadge.jsx - "Malicious", "Suspicious", "Clean" or "Unknown" in its colour.
// The word is always shown too, so the badge never relies on colour alone.

import { capitalize } from '../utils/format.js';

const KNOWN = new Set(['clean', 'suspicious', 'malicious', 'unknown']);

export function VerdictBadge({ verdict }) {
  const v = KNOWN.has(verdict) ? verdict : 'unknown';
  return <span className={`badge badge-${v}`}>{capitalize(v)}</span>;
}
