// RiskMeter.jsx - the 0-100 risk score as a bar, with the number next to it.
// Bands match server/src/scoring/weights.js: clean 0-24, suspicious 25-59, malicious 60+.

export function riskBand(score) {
  if (score >= 60) return 'malicious';
  if (score >= 25) return 'suspicious';
  return 'clean';
}

export function RiskMeter({ score }) {
  if (score === null || score === undefined) {
    return <div className="risk risk-none">Risk: no score (no source had data)</div>;
  }
  const value = Math.max(0, Math.min(100, score));
  return (
    <div className="risk">
      <div className="risk-track" role="meter" aria-label="Risk score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={value}>
        <div className={`risk-fill risk-${riskBand(value)}`} style={{ width: `${value}%` }} />
      </div>
      <span className="risk-number">{value}/100</span>
    </div>
  );
}
