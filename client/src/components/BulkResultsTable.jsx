// BulkResultsTable.jsx - one row per pasted IOC, in the pasted order.
// Rows fill in as results arrive. Click a finished row (its IOC) to open the
// same verdict card a single lookup shows.

import { VerdictBadge } from './VerdictBadge.jsx';
import { typeLabel } from '../utils/format.js';

const STATUS_TEXT = { pending: 'waiting', running: 'checking…', done: 'done', invalid: 'not an IOC', error: 'failed' };

export function BulkResultsTable({ items, selectedIndex, onSelect }) {
  return (
    <div className="table-wrap">
      <table className="bulk-table">
        <thead>
          <tr>
            <th scope="col">#</th>
            <th scope="col">IOC</th>
            <th scope="col">Type</th>
            <th scope="col">Verdict</th>
            <th scope="col">Risk</th>
            <th scope="col">Status</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item, i) => {
            const r = item.result;
            const selected = i === selectedIndex;
            return (
              <tr key={i} className={selected ? 'selected' : undefined} aria-selected={selected}>
                <td>{i + 1}</td>
                <td className="ioc-cell">
                  {r ? (
                    <button type="button" className="link-button" onClick={() => onSelect(i)} aria-label={`Show details for ${r.ioc.defanged}`}>
                      <code>{r.ioc.defanged}</code>
                    </button>
                  ) : (
                    // Not looked up (yet): show what was pasted, as plain text.
                    <code>{item.input}</code>
                  )}
                </td>
                <td>{r ? typeLabel(r.ioc.type) : ''}</td>
                <td>{r ? <VerdictBadge verdict={r.verdict} /> : ''}</td>
                <td>{r ? (r.riskScore ?? '–') : ''}</td>
                <td className={`status status-${item.status}`}>
                  {STATUS_TEXT[item.status] ?? item.status}
                  {item.error && <div className="muted small">{item.error.message}</div>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
