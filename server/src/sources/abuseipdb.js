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
//   parameter on THIS host, so a user can never make our server call some
//   other website (that attack is called SSRF).
// - The API key goes in a request header, never in the URL, because URLs
//   often end up in logs.
// - We never return or log the raw error/response, which could contain the key.

const CHECK_URL = 'https://api.abuseipdb.com/api/v2/check';
const SOURCE = 'abuseipdb';

/** Build a failure result with a safe, human-readable message. */
function failure(status, message, extra = {}) {
  return { source: SOURCE, status, error: { message, ...extra } };
}

/**
 * Check one IP address.
 *
 * @param {string} ip         a validated, PUBLIC IPv4 or IPv6 address
 * @param {object} options
 * @param {string} options.apiKey
 * @param {number} [options.timeoutMs=8000]    give up after this long
 * @param {number} [options.maxAgeInDays=90]   only count reports this recent
 * @returns {Promise<object>} { source, status: 'ok', data: {...} }
 *   or { source, status: 'timeout'|'auth_error'|'rate_limited'|'error'|'network_error', error }
 */
export async function checkIp(ip, { apiKey, timeoutMs = 8000, maxAgeInDays = 90 }) {
  if (!apiKey) {
    return failure('skipped', 'No AbuseIPDB API key configured (set ABUSEIPDB_API_KEY in server/.env).');
  }

  // URL + searchParams safely encodes the value, so special characters
  // can't change the meaning of the URL.
  const url = new URL(CHECK_URL);
  url.searchParams.set('ipAddress', ip);
  url.searchParams.set('maxAgeInDays', String(maxAgeInDays));

  const startedAt = Date.now();
  let response;
  try {
    response = await fetch(url, {
      headers: { Key: apiKey, Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs), // abort if the API is too slow
      redirect: 'error', // never follow redirects to other hosts
    });
  } catch (err) {
    if (err.name === 'TimeoutError') {
      return failure('timeout', `AbuseIPDB did not answer within ${timeoutMs} ms.`);
    }
    // DNS failure, no internet, TLS problem, ...
    return failure('network_error', 'Could not reach AbuseIPDB. Check your internet connection.');
  }

  const latencyMs = Date.now() - startedAt;

  // Translate HTTP status codes into statuses the rest of the app understands.
  if (response.status === 401 || response.status === 403) {
    return failure('auth_error', 'AbuseIPDB rejected the API key. Check ABUSEIPDB_API_KEY in server/.env.');
  }
  if (response.status === 429) {
    const retryAfterSec = Number(response.headers.get('retry-after')) || null;
    return failure('rate_limited', 'AbuseIPDB daily quota reached.', { retryAfterSec });
  }
  if (!response.ok) {
    return failure('error', `AbuseIPDB returned HTTP ${response.status}.`);
  }

  let body;
  try {
    body = await response.json();
  } catch {
    return failure('error', 'AbuseIPDB returned a response that was not valid JSON.');
  }

  const d = body?.data;
  if (!d || typeof d.abuseConfidenceScore !== 'number') {
    return failure('error', 'AbuseIPDB response did not have the expected format.');
  }

  // Keep only the fields we need. (Phase 2 will map this into the shared
  // normalized format used by every source.)
  return {
    source: SOURCE,
    status: 'ok',
    latencyMs,
    quotaRemaining: Number(response.headers.get('x-ratelimit-remaining')) || null,
    data: {
      ip: d.ipAddress,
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
    },
    // We build this link ourselves from a fixed template (never trust links from an API).
    link: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`,
  };
}
