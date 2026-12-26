// VerdictCard.jsx - the full answer for ONE IOC: verdict, risk, reasons, sources.
// Used for a single lookup, and again for a row clicked in the bulk table.
//
// The IOC is shown DEFANGED (evil[.]com), so nobody opens it by accident.

import { VerdictBadge } from './VerdictBadge.jsx';
import { RiskMeter } from './RiskMeter.jsx';
import { ReasonList } from './ReasonList.jsx';
import { SourceTable } from './SourceTable.jsx';
import { CopyForTicket } from './CopyForTicket.jsx';
import { typeLabel } from '../utils/format.js';

const CONFIDENCE_TEXT = { high: 'high', medium: 'medium', low: 'low', none: 'none' };

export function VerdictCard({ result }) {
  const { ioc } = result;
  return (
    <article className={`card verdict-card verdict-${result.verdict}`} aria-label="Lookup result">
      <header className="verdict-head">
        <div>
          <div className="ioc-value">
            <code>{ioc.defanged}</code>
          </div>
          <div className="muted">
            {typeLabel(ioc.type)}
            {ioc.reservedRange && <> · {ioc.reservedRange}</>}
          </div>
        </div>
        <VerdictBadge verdict={result.verdict} />
      </header>

      <RiskMeter score={result.riskScore} />
      <p className="muted">Confidence: {CONFIDENCE_TEXT[result.confidence] ?? result.confidence}</p>
      {ioc.notes?.length > 0 && (
        <ul className="notes">
          {ioc.notes.map((note, i) => (
            <li key={i}>{note}</li>
          ))}
        </ul>
      )}

      <ReasonList reasons={result.reasons} />
      <SourceTable sources={result.sources} breakdown={result.breakdown} />
      {/* key: a new result starts without the last one's "Copied" message */}
      <CopyForTicket key={`${ioc.value} ${result.generatedAt}`} result={result} />
    </article>
  );
}
