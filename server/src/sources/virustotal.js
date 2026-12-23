// virustotal.js - look up an IP, domain, URL or file hash on VirusTotal (API v3).
//
// VirusTotal runs each item past ~90 antivirus engines and URL scanners and
// reports how many of them flag it ("last_analysis_stats").
//
// Docs: https://docs.virustotal.com/reference/overview
// Free public API: 4 requests/minute, 500/day, NON-COMMERCIAL use only.
//
// SECURITY NOTES
// - We only READ existing reports (GET). We never submit a URL or file for a
//   new scan: submitting would make VirusTotal visit an attacker's URL on our
//   behalf, and would share the item with every VirusTotal customer.
// - The IOC only ever becomes part of the path on the fixed host, encoded.
//   lib/http.js refuses any other host (SSRF).
// - Private / reserved IPs (and URLs pointing at them) are never sent.
// - The key goes in the x-apikey header, never in the URL.
// - Strings from the response are treated as untrusted data: we keep only
//   the fields we need, check their type and cut them to a safe length.

import { fetchJson } from '../lib/http.js';
import { STATUS, ERROR_CODE, safeError } from '../lib/errors.js';
import { IOC_TYPES } from '../ioc/detect.js';
import { VERDICT, okResult, notFoundResult, failedResult } from './sourceResult.js';

export const SOURCE = 'virustotal';
const LABEL = 'VirusTotal';
const API = 'https://www.virustotal.com/api/v3';
const GUI = 'https://www.virustotal.com/gui';

export const SUPPORTED_TYPES = Object.freeze([
  IOC_TYPES.IPV4,
  IOC_TYPES.IPV6,
  IOC_TYPES.DOMAIN,
  IOC_TYPES.URL,
  IOC_TYPES.MD5,
  IOC_TYPES.SHA1,
  IOC_TYPES.SHA256,
]);

// Per-source score: each engine that says "malicious" adds 20 points, each
// "suspicious" adds 10, capped at 100. Same bands as AbuseIPDB:
//   1 engine  -> 20 (clean: one engine alone is often a false positive)
//   2 engines -> 40 (suspicious)
//   4 engines -> 80 (malicious)
// The combined score across all sources is built in Phase 3.
const POINTS_MALICIOUS = 20;
const POINTS_SUSPICIOUS = 10;
const SUSPICIOUS_FROM = 25;
const MALICIOUS_FROM = 75;

const HASH_TYPES = new Set([IOC_TYPES.MD5, IOC_TYPES.SHA1, IOC_TYPES.SHA256]);
const SHA256_HEX = /^[a-f0-9]{64}$/;

/** Which kind of thing this is, for messages ("file", "URL"...). */
function noun(type) {
  if (HASH_TYPES.has(type)) return 'file';
  if (type === IOC_TYPES.URL) return 'URL';
  if (type === IOC_TYPES.DOMAIN) return 'domain';
  return 'IP address';
}

/**
 * VirusTotal's ID for a URL: the URL in base64url, without "=" padding.
 * https://docs.virustotal.com/reference/url
 */
export function urlId(url) {
  return Buffer.from(url, 'utf8').toString('base64url');
}

/** The API address for one IOC. The IOC is always encoded, so it can't change the path. */
export function apiUrl(ioc) {
  const v = encodeURIComponent(ioc.value);
  switch (ioc.type) {
    case IOC_TYPES.IPV4:
    case IOC_TYPES.IPV6:
      return `${API}/ip_addresses/${v}`;
    case IOC_TYPES.DOMAIN:
      return `${API}/domains/${v}`;
    case IOC_TYPES.URL:
      return `${API}/urls/${urlId(ioc.value)}`;
    default:
      return `${API}/files/${v}`;
  }
}

/**
 * The VirusTotal web page for one IOC, built from OUR template.
 * For URLs, the page needs VirusTotal's SHA-256 ID: we use it only if the
 * response gave one in the right format, otherwise we link to a search.
 */
export function guiLink(ioc, vtUrlSha256 = null) {
  const v = encodeURIComponent(ioc.value);
  switch (ioc.type) {
    case IOC_TYPES.IPV4:
    case IOC_TYPES.IPV6:
      return `${GUI}/ip-address/${v}`;
    case IOC_TYPES.DOMAIN:
      return `${GUI}/domain/${v}`;
    case IOC_TYPES.URL:
      return SHA256_HEX.test(vtUrlSha256 ?? '') ? `${GUI}/url/${vtUrlSha256}` : `${GUI}/search/${v}`;
    default:
      return `${GUI}/file/${v}`;
  }
}

// ---------- small helpers for untrusted response data ----------

/** A string from the response, or null. Cut to `max` characters. */
function text(value, max = 200) {
  return typeof value === 'string' && value.length > 0 ? value.slice(0, max) : null;
}

/** A whole, non-negative number from the response, or 0. */
function count(value) {
  return Number.isInteger(value) && value >= 0 ? value : 0;
}

/** A Unix time in seconds -> ISO string, or null. */
function isoDate(seconds) {
  return Number.isInteger(seconds) && seconds > 0 ? new Date(seconds * 1000).toISOString() : null;
}

/** Turn engine counts into a verdict, a score and one short line. */
export function describeStats({ malicious, suspicious, totalEngines }) {
  if (totalEngines === 0) {
    return { verdict: VERDICT.UNKNOWN, score: null, summary: 'Known to VirusTotal, but not analysed yet' };
  }
  const score = Math.min(100, malicious * POINTS_MALICIOUS + suspicious * POINTS_SUSPICIOUS);
  let verdict = VERDICT.CLEAN;
  if (score >= MALICIOUS_FROM) verdict = VERDICT.MALICIOUS;
  else if (score >= SUSPICIOUS_FROM) verdict = VERDICT.SUSPICIOUS;

  let summary = `${malicious}/${totalEngines} engines: malicious`;
  if (suspicious > 0) summary += `, ${suspicious} suspicious`;
  return { verdict, score, summary };
}

/** The extra facts we keep for each IOC type. */
function typeDetails(type, a) {
  if (type === IOC_TYPES.IPV4 || type === IOC_TYPES.IPV6) {
    return { asOwner: text(a.as_owner), asn: Number.isInteger(a.asn) ? a.asn : null, country: text(a.country, 2) };
  }
  if (type === IOC_TYPES.DOMAIN) {
    // categories looks like { "Forcepoint ThreatSeeker": "search engines", ... }
    const cats = a.categories && typeof a.categories === 'object' ? Object.values(a.categories) : [];
    const categories = [...new Set(cats.map((c) => text(c, 60)).filter(Boolean))].slice(0, 5);
    return { registrar: text(a.registrar), categories, createdAt: isoDate(a.creation_date) };
  }
  if (type === IOC_TYPES.URL) {
    return { title: text(a.title), finalUrl: text(a.last_final_url, 2048) };
  }
  return {
    name: text(a.meaningful_name),
    fileType: text(a.type_description),
    size: Number.isInteger(a.size) ? a.size : null,
    threatLabel: text(a.popular_threat_classification?.suggested_threat_label),
    sha256: SHA256_HEX.test(a.sha256 ?? '') ? a.sha256 : null,
  };
}

/**
 * Turn VirusTotal's JSON into a SourceResult. Kept separate from the network
 * call so tests can feed it saved sample responses.
 */
export function normalizeVirusTotal(body, { ioc, latencyMs = null }) {
  const a = body?.data?.attributes;
  const stats = a?.last_analysis_stats;
  if (!a || !stats || typeof stats !== 'object') {
    return failedResult({
      source: SOURCE,
      status: STATUS.ERROR,
      error: safeError(ERROR_CODE.BAD_RESPONSE, `${LABEL} response did not have the expected format.`),
      link: guiLink(ioc),
      latencyMs,
    });
  }

  const engines = {
    malicious: count(stats.malicious),
    suspicious: count(stats.suspicious),
    harmless: count(stats.harmless),
    undetected: count(stats.undetected),
    timeout: count(stats.timeout),
  };
  const totalEngines = engines.malicious + engines.suspicious + engines.harmless + engines.undetected;

  const details = {
    ...engines,
    totalEngines,
    reputation: Number.isInteger(a.reputation) ? a.reputation : null,
    communityVotes: { harmless: count(a.total_votes?.harmless), malicious: count(a.total_votes?.malicious) },
    lastAnalysisAt: isoDate(a.last_analysis_date),
    ...typeDetails(ioc.type, a),
  };

  const { verdict, score, summary } = describeStats(details);
  // For URLs, data.id is VirusTotal's SHA-256 of the URL, used for the web link.
  const link = guiLink(ioc, ioc.type === IOC_TYPES.URL ? body.data.id : null);
  return okResult({ source: SOURCE, verdict, score, summary, details, link, latencyMs });
}

/**
 * Look up one IOC on VirusTotal.
 *
 * @param {object} ioc  a valid result from detectIoc()
 * @param {object} options
 * @param {string|null} options.apiKey
 * @param {number} [options.timeoutMs=8000]
 * @param {number} [options.retryBaseMs]   passed to fetchJson (tests use 0)
 * @returns {Promise<import('./sourceResult.js').SourceResult>}
 */
export async function lookup(ioc, { apiKey, timeoutMs = 8000, retryBaseMs }) {
  if (!SUPPORTED_TYPES.includes(ioc.type)) {
    return failedResult({
      source: SOURCE,
      status: STATUS.UNSUPPORTED,
      error: safeError(ERROR_CODE.UNSUPPORTED_TYPE, `${LABEL} does not check ${ioc.type} indicators.`),
    });
  }
  if (ioc.reservedRange) {
    // Second line of defence: the caller should already have stopped this.
    return failedResult({
      source: SOURCE,
      status: STATUS.SKIPPED,
      error: safeError(ERROR_CODE.PRIVATE_ADDRESS, 'Private or reserved address - not sent to third-party APIs.'),
    });
  }
  if (!apiKey) {
    return failedResult({
      source: SOURCE,
      status: STATUS.SKIPPED,
      error: safeError(ERROR_CODE.NO_API_KEY, `No ${LABEL} API key configured (set VIRUSTOTAL_API_KEY in server/.env).`),
    });
  }

  const res = await fetchJson(apiUrl(ioc), {
    sourceLabel: LABEL,
    keyEnvName: 'VIRUSTOTAL_API_KEY',
    headers: { 'x-apikey': apiKey },
    timeoutMs,
    retryBaseMs,
  });

  if (!res.ok) {
    if (res.status === STATUS.NOT_FOUND) {
      // 404 means "never seen" - that is NOT the same as clean.
      return notFoundResult({
        source: SOURCE,
        summary: `${LABEL} has never seen this ${noun(ioc.type)}`,
        link: guiLink(ioc),
        latencyMs: res.latencyMs,
      });
    }
    return failedResult({ source: SOURCE, status: res.status, error: res.error, link: guiLink(ioc), latencyMs: res.latencyMs });
  }

  return normalizeVirusTotal(res.data, { ioc, latencyMs: res.latencyMs });
}
