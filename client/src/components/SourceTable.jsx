// SourceTable.jsx - one row per threat-intel source.
//
// Vendor links come from OUR server's templates. We still only show https
// links, and open them with rel="noopener noreferrer" so the vendor page
// can't control this tab or see where the visit came from.

import { VerdictBadge } from './VerdictBadge.jsx';
import { safeLink, sourceLabel } from '../utils/format.js';

const STATUS_TEXT = {
  ok: 'answered',
  not_found: 'never seen it',
  unsupported: 'not applicable',
  rate_limited: 'rate limited',
  timeout: 'timed out',
  auth_error: 'key problem',
  error: 'error',
  skipped: 'skipped',
};

export function SourceTable({ sources, breakdown = [] }) {
  const weights = new Map(breakdown.map((b) => [b.source, b.weight]));
  return (
    <div className="table-wrap">
      <table className="source-table">
        <thead>
          <tr>
            <th scope="col">Source</th>
            <th scope="col">Status</th>
            <th scope="col">Verdict</th>
            <th scope="col">Score</th>
            <th scope="col">Weight</th>
            <th scope="col">Summary</th>
          </tr>
        </thead>
        <tbody>
          {sources.map((s) => {
            const link = safeLink(s.link);
            return (
              <tr key={s.source}>
                <th scope="row">
                  {link ? (
                    <a href={link} target="_blank" rel="noopener noreferrer">
                      {sourceLabel(s.source)}
                    </a>
                  ) : (
                    sourceLabel(s.source)
                  )}
                </th>
                <td className={`status status-${s.status}`}>
                  {STATUS_TEXT[s.status] ?? s.status}
                  {s.cached && <span className="tag">cached</span>}
                </td>
                <td>
                  <VerdictBadge verdict={s.verdict} />
                </td>
                <td>{s.score ?? '–'}</td>
                <td>{weights.has(s.source) ? weights.get(s.source) : '–'}</td>
                <td>{s.summary}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
