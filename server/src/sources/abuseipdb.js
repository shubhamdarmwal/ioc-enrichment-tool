// abuseipdb.js - look up an IP address on AbuseIPDB.
//
// AbuseIPDB is a community database where people report IPs that attacked
// them (brute-force logins, port scans, spam...). It returns an
// "abuse confidence score" from 0 (no reports) to 100 (definitely abusive).
//
// Docs: https://docs.abuseipdb.com/#check-endpoint
// Free tier: 1,000 checks per day.
//
// SECURITY NOTES
// - The base URL is hard-coded. User input only ever becomes a query
//   parameter on THIS host (and lib/http.js refuses any other host), so a
//   user can never make our server call some other website (SSRF).
// - The API key goes in a request header, never in the URL, because URLs
//   often end up in logs.
// - We never return or log the raw response, which could contain the key.

import { fetchJson } from '../lib/http.js';
import { STATUS, ERROR_CODE, safeError } from '../lib/errors.js';
import { IOC_TYPES } from '../ioc/detect.js';
import { VERDICT, okResult, notFoundResult, failedResult } from './sourceResult.js';
import { abuseipdbSubScore, verdictForScore } from '../scoring/score.js';

const CHECK_URL = 'https://api.abuseipdb.com/api/v2/check';
export const SOURCE = 'abuseipdb';
const LABEL = 'AbuseIPDB';

// The score in this source's row is its sub-score from scoring/score.js:
// the confidence score as-is, or 0 when AbuseIPDB whitelists the IP.

/** We build vendor links ourselves from a fixed template - never trust links from an API. */
export function abuseIpdbLink(ip) {
  return `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`;
}

/**
 * Turn the confidence score into a sub-score, a verdict and a short line
 * people can read. A score of 0 can still come with reports (AbuseIPDB
 * whitelists big public services like 8.8.8.8), so we say WHY it is 0
 * instead of "no reports".
 * @returns {{ verdict: string, score: number, summary: string }}
 */
export function describeAbuseScore(confidence, { isWhitelisted, totalReports }) {
  const score = abuseipdbSubScore({ abuseConfidenceScore: confidence, isWhitelisted });
  const verdict = verdictForScore(score);
  let summary;
  if (isWhitelisted) {
    summary = confidence === 0 ? '0/100 - whitelisted, low risk' : `${confidence}/100, but whitelisted by AbuseIPDB`;
  } else if (confidence === 0) {
    summary = totalReports === 0 ? '0/100 - no abuse reports' : '0/100 - low risk';
  } else if (verdict === VERDICT.CLEAN) {
    summary = `${confidence}/100 - low`;
  } else if (verdict === VERDICT.SUSPICIOUS) {
    summary = `${confidence}/100 - medium, worth a closer look`;
  } else {
    summary = `${confidence}/100 - high, likely abusive`;
  }
  return { verdict, score, summary };
}

/**
 * Turn AbuseIPDB's JSON into a SourceResult. Kept separate from the network
 * call so tests can feed it saved sample responses.
 */
export function normalizeAbuseIpdb(body, { ip, latencyMs = null, quotaRemaining = null }) {
  const d = body?.data;
  if (!d || typeof d.abuseConfidenceScore !== 'number') {
    return failedResult({
      source: SOURCE,
      status: STATUS.ERROR,
      error: safeError(ERROR_CODE.BAD_RESPONSE, `${LABEL} response did not have the expected format.`),
      link: abuseIpdbLink(ip),
      latencyMs,
    });
  }

  // Keep only the fields we need, with safe defaults.
  const details = {
    abuseConfidenceScore: d.abuseConfidenceScore, // 0-100
    totalReports: d.totalReports ?? 0,
    distinctReporters: d.numDistinctUsers ?? 0,
    lastReportedAt: d.lastReportedAt ?? null,
    isWhitelisted: d.isWhitelisted ?? null,
    isTor: d.isTor ?? null,
    countryCode: d.countryCode ?? null,
    isp: d.isp ?? null,
    domain: d.domain ?? null,
    usageType: d.usageType ?? null,
    quotaRemaining,
  };

  const { verdict, score, summary } = describeAbuseScore(details.abuseConfidenceScore, details);
  return okResult({
    source: SOURCE,
    verdict,
    score,
    summary,
    details,
    link: abuseIpdbLink(ip),
    latencyMs,
  });
}

/**
 * Check one IP address.
 *
 * @param {string} ip         a validated, PUBLIC IPv4 or IPv6 address
 * @param {object} options
 * @param {string|null} options.apiKey
 * @param {number} [options.timeoutMs=8000]    give up after this long
 * @param {number} [options.maxAgeInDays=90]   only count reports this recent
 * @param {number} [options.retryBaseMs]       passed to fetchJson (tests use 0)
 * @returns {Promise<import('./sourceResult.js').SourceResult>}
 */
export async function checkIp(ip, { apiKey, timeoutMs = 8000, maxAgeInDays = 90, retryBaseMs }) {
  if (!apiKey) {
    return failedResult({
      source: SOURCE,
      status: STATUS.SKIPPED,
      error: safeError(ERROR_CODE.NO_API_KEY, `No ${LABEL} API key configured (set ABUSEIPDB_API_KEY in server/.env).`),
    });
  }

  // URL + searchParams safely encodes the value, so special characters
  // can't change the meaning of the URL.
  const url = new URL(CHECK_URL);
  url.searchParams.set('ipAddress', ip);
  url.searchParams.set('maxAgeInDays', String(maxAgeInDays));

  const res = await fetchJson(url, {
    sourceLabel: LABEL,
    keyEnvName: 'ABUSEIPDB_API_KEY',
    headers: { Key: apiKey },
    timeoutMs,
    retryBaseMs,
  });

  if (!res.ok) {
    if (res.status === STATUS.NOT_FOUND) {
      return notFoundResult({ source: SOURCE, summary: `${LABEL} has no record of this IP.`, link: abuseIpdbLink(ip), latencyMs: res.latencyMs });
    }
    return failedResult({ source: SOURCE, status: res.status, error: res.error, link: abuseIpdbLink(ip), latencyMs: res.latencyMs });
  }

  const quotaRemaining = Number.parseInt(res.headers.get('x-ratelimit-remaining') ?? '', 10);
  return normalizeAbuseIpdb(res.data, {
    ip,
    latencyMs: res.latencyMs,
    quotaRemaining: Number.isInteger(quotaRemaining) ? quotaRemaining : null,
  });
}

export const SUPPORTED_TYPES = Object.freeze([IOC_TYPES.IPV4, IOC_TYPES.IPV6]);

/**
 * Same shape as the other sources: lookup(ioc, options), where ioc comes
 * from detectIoc(). Only IP addresses are checked.
 */
export async function lookup(ioc, options) {
  if (!SUPPORTED_TYPES.includes(ioc.type)) {
    return failedResult({
      source: SOURCE,
      status: STATUS.UNSUPPORTED,
      error: safeError(ERROR_CODE.UNSUPPORTED_TYPE, `${LABEL} only checks IP addresses.`),
    });
  }
  if (ioc.reservedRange) {
    return failedResult({
      source: SOURCE,
      status: STATUS.SKIPPED,
      error: safeError(ERROR_CODE.PRIVATE_ADDRESS, 'Private or reserved address - not sent to third-party APIs.'),
    });
  }
  return checkIp(ioc.value, options);
}
