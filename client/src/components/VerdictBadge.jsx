// VerdictBadge.jsx - "Malicious", "Suspicious", "Clean" or "Unknown" in its colour.
// The word is always shown too, so the badge never relies on colour alone.

import { capitalize, knownVerdict } from '../utils/format.js';

export function VerdictBadge({ verdict }) {
  const v = knownVerdict(verdict);
  return <span className={`badge badge-${v}`}>{capitalize(v)}</span>;
}
