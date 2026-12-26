// SourceCards.jsx - one small card per source: its answer at a glance.
// Scores and weights are in the full table below (SourceTable.jsx).
//
// Vendor links come from OUR server's templates. We still only show https
// links, and open them with rel="noopener noreferrer" so the vendor page
// can't control this tab or see where the visit came from.

import { capitalize, isProblem, knownVerdict, safeLink, sourceLabel, statusText } from '../utils/format.js';

/** The big word on the card: the verdict, or why there is none. */
function headline(source) {
  if (source.status !== 'ok') return capitalize(statusText(source.status));
  const verdict = knownVerdict(source.verdict);
  return verdict === 'unknown' ? 'No data' : capitalize(verdict);
}

export function SourceCards({ sources }) {
  return (
    <ul className="source-cards" aria-label="Answer from each source">
      {sources.map((s) => {
        const link = safeLink(s.link);
        const label = sourceLabel(s.source);
        const tone = s.status === 'ok' ? knownVerdict(s.verdict) : 'unknown';
        const problem = isProblem(s.status);
        return (
          <li key={s.source} className={`source-card tone-${tone}${problem ? ' source-problem' : ''}`}>
            <div className="source-name">
              {link ? (
                <a href={link} target="_blank" rel="noopener noreferrer">
                  {label}
                </a>
              ) : (
                <strong>{label}</strong>
              )}
              {s.cached && <span className="tag">cached</span>}
            </div>
            <div className="source-answer">{headline(s)}</div>
            <div className="muted">{s.summary}</div>
          </li>
        );
      })}
    </ul>
  );
}
