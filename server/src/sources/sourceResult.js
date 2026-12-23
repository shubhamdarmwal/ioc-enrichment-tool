// sourceResult.js - builds the ONE result shape every source returns.
//
// VirusTotal, AbuseIPDB and OTX all answer differently. Each source module
// turns its own answer into a "SourceResult", so scoring, the CLI and later
// the UI never need to know which API the data came from.
// The shape is described in docs/PLAN.md section 4.

import { STATUS } from '../lib/errors.js';

/** What one source thinks of the IOC. "unknown" means no opinion - it is NOT the same as clean. */
export const VERDICT = Object.freeze({
  CLEAN: 'clean',
  SUSPICIOUS: 'suspicious',
  MALICIOUS: 'malicious',
  UNKNOWN: 'unknown',
});

/**
 * @typedef {object} SourceResult
 * @property {string} source          e.g. "abuseipdb"
 * @property {string} status          one of STATUS
 * @property {string} verdict         one of VERDICT
 * @property {number|null} score      0-100 risk from this source, null when it has no data
 * @property {string} summary         one short line for people
 * @property {object} details         the source's own numbers, already cleaned up
 * @property {string|null} link       vendor page, built from OUR template (never from the API)
 * @property {boolean} cached
 * @property {number|null} latencyMs
 * @property {string} fetchedAt       ISO time
 * @property {object|null} error      { code, message, ... } safe to display, or null
 */

/**
 * Successful answer with data.
 * @returns {SourceResult}
 */
export function okResult({ source, verdict, score, summary, details = {}, link = null, latencyMs = null }) {
  return build({ source, status: STATUS.OK, verdict, score, summary, details, link, latencyMs, error: null });
}

/**
 * The source answered "never seen it". No opinion, so the verdict is unknown.
 * @returns {SourceResult}
 */
export function notFoundResult({ source, summary, link = null, latencyMs = null }) {
  return build({
    source,
    status: STATUS.NOT_FOUND,
    verdict: VERDICT.UNKNOWN,
    score: null,
    summary,
    details: {},
    link,
    latencyMs,
    error: null,
  });
}

/**
 * The source could not give an answer (skipped, timeout, bad key, quota...).
 * @param {object} args
 * @param {string} args.status   one of STATUS (not ok / not_found)
 * @param {object} args.error    from safeError()
 * @returns {SourceResult}
 */
export function failedResult({ source, status, error, link = null, latencyMs = null }) {
  return build({
    source,
    status,
    verdict: VERDICT.UNKNOWN,
    score: null,
    summary: error?.message ?? 'No answer.',
    details: {},
    link,
    latencyMs,
    error,
  });
}

function build(fields) {
  return {
    source: fields.source,
    status: fields.status,
    verdict: fields.verdict,
    score: fields.score,
    summary: fields.summary,
    details: fields.details,
    link: fields.link,
    cached: false, // the cache (Phase 3) sets this to true when it serves a stored result
    latencyMs: fields.latencyMs,
    fetchedAt: new Date().toISOString(),
    error: fields.error,
  };
}
