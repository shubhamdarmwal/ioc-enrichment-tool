// SourceTable.jsx - every detail per source: status, verdict, score and weight.
// The links to the vendors are on the cards above it (SourceCards.jsx).

import { VerdictBadge } from './VerdictBadge.jsx';
import { sourceLabel, statusText } from '../utils/format.js';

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
            return (
              <tr key={s.source}>
                <th scope="row">{sourceLabel(s.source)}</th>
                <td className={`status status-${s.status}`}>
                  {statusText(s.status)}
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
