// weights.js - every number the scoring uses, in one place.
//
// This file is settings, not logic: change a band or a weight here and
// score.js (and every source's own row) follows. The reasoning behind each
// number is in docs/PLAN.md section 5.

/** Score -> verdict. Used for each source's row AND for the combined verdict. */
export const VERDICT_BANDS = Object.freeze({
  SUSPICIOUS_FROM: 25, // 0-24 clean
  MALICIOUS_FROM: 60, //  25-59 suspicious, 60-100 malicious
});

/**
 * VirusTotal sub-score, from the number of engines that say "malicious".
 * Checked top to bottom; the first band that matches wins.
 * 1-2 engines alone are often false positives, so they only reach "suspicious".
 */
export const VIRUSTOTAL_BANDS = Object.freeze([
  { minMalicious: 10, score: 95 },
  { minMalicious: 3, score: 70 },
  { minMalicious: 1, score: 40 },
]);
/** 0 malicious but 1+ "suspicious" engines. */
export const VIRUSTOTAL_SUSPICIOUS_ONLY = 20;

/** OTX sub-score, from the number of pulses (threat reports) that mention the IOC. */
export const OTX_BANDS = Object.freeze([
  { minPulses: 10, score: 80 },
  { minPulses: 3, score: 60 },
  { minPulses: 1, score: 30 },
]);

/**
 * URLhaus sub-score. URLhaus only lists BAD things, so "not listed" is no
 * data (null), never 0.
 * A listed host scores lower than a listed URL or file, because good sites
 * (GitHub, Google Drive) can host someone else's bad file.
 */
export const URLHAUS_SCORES = Object.freeze({
  url: { online: 95, notOnline: 80 }, //  this exact link is listed
  host: { online: 50, notOnline: 30 }, // listed links exist on this domain or IP
  file: 90, //                            this file was spread as malware
});

/**
 * How much each source counts in the combined score. Re-normalized over the
 * sources that returned data, so the weights used always add up to 1 (the
 * numbers below don't have to). A source with no data changes nothing.
 * OTX is lowest because harmless infrastructure (8.8.8.8, example.com) shows
 * up in many community pulses.
 */
export const WEIGHTS = Object.freeze({
  virustotal: 0.5,
  abuseipdb: 0.3,
  otx: 0.2,
  urlhaus: 0.3,
});

/** VirusTotal engines needed for the "at least Malicious" override. */
export const VT_OVERRIDE_MIN_ENGINES = 10;
/** Sources in the malicious band needed for the "Malicious" override. */
export const MALICIOUS_SOURCES_OVERRIDE = 2;
