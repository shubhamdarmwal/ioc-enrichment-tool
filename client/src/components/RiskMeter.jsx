// RiskMeter.jsx - the 0-100 risk score as a bar, with marks where
// "suspicious" and "malicious" begin. The number itself is shown at the top
// of the card (VerdictCard.jsx), which also sets the bar's colour.

// Same numbers as VERDICT_BANDS in server/src/scoring/weights.js.
const SUSPICIOUS_FROM = 25;
const MALICIOUS_FROM = 60;

export function RiskMeter({ score }) {
  const value = Math.max(0, Math.min(100, score));
  return (
    <div className="risk">
      <div className="risk-track" role="meter" aria-label="Risk score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={value}>
        <div className="risk-fill" style={{ width: `${value}%` }} />
        <span className="risk-mark" style={{ left: `${SUSPICIOUS_FROM}%` }} />
        <span className="risk-mark" style={{ left: `${MALICIOUS_FROM}%` }} />
      </div>
      <div className="risk-scale muted">
        <span>Clean</span>
        <span style={{ left: `${SUSPICIOUS_FROM}%` }}>Suspicious {SUSPICIOUS_FROM}+</span>
        <span style={{ left: `${MALICIOUS_FROM}%` }}>Malicious {MALICIOUS_FROM}+</span>
      </div>
    </div>
  );
}
