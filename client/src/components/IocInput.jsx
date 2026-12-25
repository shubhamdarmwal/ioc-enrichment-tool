// IocInput.jsx - the one text box for single AND bulk lookups.
//
// One entry  -> live type detection underneath, and a "Look up" button.
// Several    -> "Start bulk job (N IOCs)". The server makes the final count
//               (it also drops duplicates after refanging).
// Ctrl+Enter (or Cmd+Enter) presses the button.

import { useId } from 'react';
import { useDetect } from '../hooks/useDetect.js';
import { countEntries } from '../utils/split.js';
import { typeLabel } from '../utils/format.js';

export const BULK_MAX = 50;

function DetectionLine({ detection }) {
  const { status, result } = detection;
  if (status === 'idle') return null;
  if (status === 'error') return <span className="muted">Couldn't check the type right now.</span>;
  if (!result) return <span className="muted">Checking…</span>;
  if (!result.valid) return <span className="detect-invalid">{result.reason}</span>;

  const sources = result.sources.map((s) => s.label).join(', ');
  return (
    <span>
      <strong>{typeLabel(result.type)}</strong>
      {result.value !== result.original && <> · <code>{result.defanged}</code></>}
      {' · '}
      {result.reservedRange ? (
        <span className="muted">{result.reservedRange}: never sent to threat-intel APIs</span>
      ) : (
        <span className="muted">checked by {sources || 'no source'}</span>
      )}
    </span>
  );
}

/**
 * @param {object} props
 * @param {string} props.value
 * @param {(text: string) => void} props.onChange
 * @param {(ioc: string) => void} props.onLookup
 * @param {((text: string) => void) | undefined} props.onBulk  undefined: bulk mode not available
 * @param {boolean} props.busy      a single lookup is running
 * @param {boolean} [props.bulkBusy] a bulk job is running (one at a time from this page)
 */
export function IocInput({ value, onChange, onLookup, onBulk, busy, bulkBusy = false }) {
  const id = useId();
  const count = countEntries(value);
  const bulk = count > 1;
  const detection = useDetect(value, !bulk);

  const tooMany = bulk && count > BULK_MAX;
  const working = bulk ? bulkBusy : busy;
  const disabled = working || count === 0 || tooMany || (bulk && !onBulk);
  const label = bulk ? `Start bulk job (${count} IOCs)` : 'Look up';

  function submit(event) {
    event.preventDefault();
    if (disabled) return;
    if (bulk) onBulk(value);
    else onLookup(value.trim());
  }

  function onKeyDown(event) {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) submit(event);
  }

  return (
    <form className="ioc-input" onSubmit={submit}>
      <label htmlFor={id}>IP, domain, URL or hash. Paste up to {BULK_MAX} for a bulk job.</label>
      <textarea
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={onKeyDown}
        rows={bulk ? 8 : 3}
        spellCheck={false}
        autoComplete="off"
        placeholder={'8.8.8.8\nhxxps://evil[.]com/login\n44d88612fea8a8f36de82e1278abb02f'}
      />
      <div className="ioc-input-row">
        <div className="detect-line" aria-live="polite">
          {tooMany ? (
            <span className="detect-invalid">{count} entries: a bulk job can hold at most {BULK_MAX}.</span>
          ) : bulk ? (
            <span className="muted">{count} entries. Duplicates and invalid lines are sorted out by the server.</span>
          ) : (
            <DetectionLine detection={detection} />
          )}
        </div>
        <button type="submit" disabled={disabled}>
          {working ? (bulk ? 'Bulk job running…' : 'Working…') : label}
        </button>
      </div>
    </form>
  );
}
