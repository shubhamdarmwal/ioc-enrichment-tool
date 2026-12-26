// VerdictCard.jsx - the full answer for ONE IOC. The verdict and score come
// first and biggest, then each source's answer, the reasons and the details.
// Used for a single lookup, and again for a row clicked in the bulk table.
//
// The IOC is shown DEFANGED (evil[.]com), so nobody opens it by accident.

import { RiskMeter } from './RiskMeter.jsx';
import { SourceCards } from './SourceCards.jsx';
import { ReasonList } from './ReasonList.jsx';
import { SourceTable } from './SourceTable.jsx';
import { CopyForTicket } from './CopyForTicket.jsx';
import { capitalize, isProblem, knownVerdict, typeLabel } from '../utils/format.js';

export function VerdictCard({ result }) {
  const { ioc, riskScore } = result;
  const verdict = knownVerdict(result.verdict);
  const hasScore = riskScore !== null && riskScore !== undefined;
  const failed = result.sources.filter((s) => isProblem(s.status)).length;
  return (
    <article className={`card verdict-card tone-${verdict}`} aria-label="Lookup result">
      <header className="verdict-head">
        <div>
          <p className="verdict-word">{capitalize(verdict)}</p>
          <code className="ioc-value">{ioc.defanged}</code>
          <p className="muted">
            {typeLabel(ioc.type)}
            {ioc.reservedRange && <> · {ioc.reservedRange}</>}
            {' · '}Confidence: {result.confidence}
          </p>
          {/* A big "Clean" must not hide that some sources never answered. */}
          {failed > 0 && (
            <p className="verdict-warning">
              {failed} of {result.sources.length} sources could not answer, so this may be incomplete.
            </p>
          )}
        </div>
        <p className="verdict-score">
          {hasScore ? (
            <>
              <strong>{riskScore}</strong>/100
            </>
          ) : (
            'No score'
          )}
        </p>
      </header>

      <div className="verdict-body">
        {hasScore && <RiskMeter score={riskScore} />}
        {ioc.notes?.length > 0 && (
          <ul className="notes">
            {ioc.notes.map((note, i) => (
              <li key={i}>{note}</li>
            ))}
          </ul>
        )}
        <SourceCards sources={result.sources} />
        <ReasonList reasons={result.reasons} />
        <details className="source-details">
          <summary>Full source table</summary>
          <SourceTable sources={result.sources} breakdown={result.breakdown} />
        </details>
        {/* key: a new result starts without the last one's "Copied" message */}
        <CopyForTicket key={`${ioc.value} ${result.generatedAt}`} result={result} />
      </div>
    </article>
  );
}
