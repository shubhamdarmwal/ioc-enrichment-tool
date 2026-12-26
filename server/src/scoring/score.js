// score.js - turn the per-source results into ONE explained verdict.
//
// 1. Each source's data becomes a sub-score (0-100) using the bands in
//    weights.js. (The sources call the sub-score functions below themselves,
//    so the score in each row IS the sub-score used here.)
// 2. A weighted average is taken over the sources that returned data.
// 3. Override rules catch the obvious cases.
// 4. The score maps to a verdict. Every rule that fires adds a sentence to
//    reasons[], so an analyst can see WHY, not just WHAT.
// See docs/PLAN.md section 5.

import {
  VERDICT_BANDS,
  VIRUSTOTAL_BANDS,
  VIRUSTOTAL_SUSPICIOUS_ONLY,
  OTX_BANDS,
  URLHAUS_SCORES,
  WEIGHTS,
  VT_OVERRIDE_MIN_ENGINES,
  MALICIOUS_SOURCES_OVERRIDE,
} from './weights.js';

/** Same values as VERDICT in sources/sourceResult.js (kept here to avoid an import cycle). */
const CLEAN = 'clean';
const SUSPICIOUS = 'suspicious';
const MALICIOUS = 'malicious';
const UNKNOWN = 'unknown';

const LABELS = { virustotal: 'VirusTotal', abuseipdb: 'AbuseIPDB', otx: 'AlienVault OTX', urlhaus: 'URLhaus' };
const labelOf = (id) => LABELS[id] ?? id;

/** Statuses that mean "we wanted an answer but did not get one". They lower confidence. */
const NO_ANSWER = new Set(['error', 'timeout', 'rate_limited', 'auth_error', 'skipped']);

// ---------- sub-scores (used by the source modules) ----------

/** Score 0-100 -> clean / suspicious / malicious. */
export function verdictForScore(score) {
  if (score >= VERDICT_BANDS.MALICIOUS_FROM) return MALICIOUS;
  if (score >= VERDICT_BANDS.SUSPICIOUS_FROM) return SUSPICIOUS;
  return CLEAN;
}

/** VirusTotal engine counts -> sub-score, or null when no engine has analysed it yet. */
export function virustotalSubScore({ malicious, suspicious, totalEngines }) {
  if (totalEngines === 0) return null;
  const band = VIRUSTOTAL_BANDS.find((b) => malicious >= b.minMalicious);
  if (band) return band.score;
  return suspicious > 0 ? VIRUSTOTAL_SUSPICIOUS_ONLY : 0;
}

/**
 * OTX pulses -> sub-score. Allow-listed -> 0.
 * 0 pulses -> null (no data). The plan's table says 0, but OTX answers
 * "0 pulses" for anything it has never heard of, so treating it as 0 would
 * turn "nobody knows this hash" into "clean". No data is not clean.
 */
export function otxSubScore({ pulseCount, allowListed }) {
  if (allowListed) return 0;
  if (pulseCount === 0) return null;
  const band = OTX_BANDS.find((b) => pulseCount >= b.minPulses);
  return band ? band.score : 0;
}

/** AbuseIPDB confidence score is used directly; whitelisted -> 0. */
export function abuseipdbSubScore({ abuseConfidenceScore, isWhitelisted }) {
  return isWhitelisted ? 0 : abuseConfidenceScore;
}

/**
 * URLhaus listing -> sub-score. Only call this for something that IS listed.
 * @param {object} listing
 * @param {'url'|'host'|'file'} listing.kind
 * @param {boolean} [listing.online]  is the link (or any link on the host) still online?
 */
export function urlhausSubScore({ kind, online = false }) {
  if (kind === 'file') return URLHAUS_SCORES.file;
  return online ? URLHAUS_SCORES[kind].online : URLHAUS_SCORES[kind].notOnline;
}

// ---------- combined verdict ----------

function sourceReason(r, weight) {
  const label = labelOf(r.source);
  if (r.status === 'ok' && r.score !== null) return `${label}: ${r.summary} (sub-score ${r.score}, weight ${weight})`;
  if (r.status === 'ok' || r.status === 'not_found') return `${label}: ${r.summary} (no data - not the same as clean)`;
  if (r.status === 'unsupported') return `${label}: not applicable to this indicator type`;
  return `${label}: no answer (${r.status})`;
}

function lowerConfidence(level) {
  return level === 'high' ? 'medium' : 'low';
}

/**
 * @param {object[]} results  SourceResults, e.g. from lookupAll()
 * @returns {{
 *   verdict: 'clean'|'suspicious'|'malicious'|'unknown',
 *   riskScore: number|null,
 *   confidence: 'high'|'medium'|'low'|'none',
 *   reasons: string[],
 *   breakdown: { source: string, subScore: number, weight: number }[]
 * }}
 */
export function scoreResults(results) {
  const reasons = results.map((r) => sourceReason(r, WEIGHTS[r.source] ?? 0));
  const withData = results.filter((r) => r.status === 'ok' && r.score !== null && (WEIGHTS[r.source] ?? 0) > 0);

  if (withData.length === 0) {
    reasons.push('No source returned data, so the verdict is Unknown (no data is not the same as clean).');
    return { verdict: UNKNOWN, riskScore: null, confidence: 'none', reasons, breakdown: [] };
  }

  // 2. Weighted average, with the weights re-normalized over the sources that answered.
  const totalWeight = withData.reduce((sum, r) => sum + WEIGHTS[r.source], 0);
  const breakdown = withData.map((r) => ({
    source: r.source,
    subScore: r.score,
    weight: Math.round((WEIGHTS[r.source] / totalWeight) * 100) / 100,
  }));
  let riskScore = Math.round(withData.reduce((sum, r) => sum + r.score * WEIGHTS[r.source], 0) / totalWeight);
  const parts = breakdown.map((b) => `${labelOf(b.source)} ${b.subScore} x ${b.weight}`).join(' + ');
  reasons.push(
    withData.length === 1
      ? `Score ${riskScore} from 1 source (${labelOf(withData[0].source)}).`
      : `Weighted score ${riskScore} from ${withData.length} sources: ${parts}.`,
  );

  // 3. Overrides. The cap runs first, so real evidence from the raises wins over an allow-list.
  const vt = results.find((r) => r.source === 'virustotal' && r.status === 'ok');
  const vtMalicious = vt?.details?.malicious ?? null;
  const allowListedBy = results
    .filter((r) => r.status === 'ok' && (r.details?.isWhitelisted === true || r.details?.allowListed === true))
    .map((r) => labelOf(r.source));

  if (allowListedBy.length > 0 && vtMalicious === 0) {
    const cap = VERDICT_BANDS.MALICIOUS_FROM - 1;
    if (riskScore > cap) {
      // Only explain it when it changed something: "at most Suspicious" on a clean result is noise.
      riskScore = cap;
      reasons.push(`Override: allow-listed by ${allowListedBy.join(' and ')} and 0 VirusTotal engines flag it -> at most Suspicious.`);
    }
  }

  const raiseToMalicious = () => {
    if (riskScore < VERDICT_BANDS.MALICIOUS_FROM) riskScore = VERDICT_BANDS.MALICIOUS_FROM;
  };
  if (vtMalicious !== null && vtMalicious >= VT_OVERRIDE_MIN_ENGINES) {
    raiseToMalicious();
    reasons.push(`Override: ${vtMalicious} VirusTotal engines flag it (${VT_OVERRIDE_MIN_ENGINES}+) -> at least Malicious.`);
  }
  // A brand-new malware link is often on URLhaus before any VirusTotal engine flags it.
  const urlhaus = results.find((r) => r.source === 'urlhaus' && r.status === 'ok');
  if (urlhaus?.details?.kind === 'url' && urlhaus.details.urlStatus === 'online') {
    raiseToMalicious();
    reasons.push('Override: URLhaus lists this exact link as spreading malware right now -> at least Malicious.');
  }
  const inMaliciousBand = withData.filter((r) => r.score >= VERDICT_BANDS.MALICIOUS_FROM);
  if (inMaliciousBand.length >= MALICIOUS_SOURCES_OVERRIDE) {
    raiseToMalicious();
    reasons.push(`Override: ${inMaliciousBand.map((r) => labelOf(r.source)).join(' and ')} are all in the malicious band -> Malicious.`);
  }

  // 4. Verdict and confidence.
  const verdict = verdictForScore(riskScore);
  let confidence;
  if (withData.length === 1) {
    confidence = 'low';
    reasons.push('Confidence low: only 1 source returned data.');
  } else if (new Set(withData.map((r) => verdictForScore(r.score))).size === 1) {
    confidence = 'high';
  } else {
    confidence = 'medium';
    reasons.push('Confidence medium: the sources disagree.');
  }

  const silent = results.filter((r) => NO_ANSWER.has(r.status) && r.error?.code !== 'PRIVATE_ADDRESS');
  if (silent.length > 0 && confidence !== 'low') {
    confidence = lowerConfidence(confidence);
    reasons.push(`Confidence lowered: ${silent.map((r) => `${labelOf(r.source)} (${r.status})`).join(', ')} could not answer.`);
  }

  return { verdict, riskScore, confidence, reasons, breakdown };
}
