// http.js - the one function every source uses to call its API.
//
// Before Phase 2, each source would have needed its own copy of: a timeout,
// "don't follow redirects", turning HTTP 401/404/429 into clear statuses,
// retrying a flaky request... Keeping it here means every source behaves the
// same and a fix is made once.
//
// SECURITY NOTES
// - Only hosts in ALLOWED_HOSTS can be contacted, and only over https.
//   Even if a bug built a URL from user input, it could not reach another
//   server (that attack is called SSRF).
// - redirect: 'error' stops an API (or anyone in between) from bouncing us
//   to a different host.
// - Error messages are written here, never copied from the response, so a
//   key or attacker-controlled text can't leak into the output.

import { STATUS, ERROR_CODE, safeError } from './errors.js';

/** The only hosts this app ever talks to. Add a host here when adding a source. */
export const ALLOWED_HOSTS = Object.freeze(
  new Set(['api.abuseipdb.com', 'www.virustotal.com', 'otx.alienvault.com', 'urlhaus-api.abuse.ch']),
);

const DEFAULT_TIMEOUT_MS = 8000;

/**
 * Read a Retry-After header. It can be a number of seconds ("60") or an HTTP
 * date ("Wed, 23 Dec 2026 10:00:00 GMT").
 * @returns {number|null} whole seconds to wait, or null if missing/unreadable
 */
export function parseRetryAfter(value, now = Date.now()) {
  if (!value) return null;
  const seconds = Number(value);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.ceil(seconds);
  const date = Date.parse(value);
  if (Number.isNaN(date)) return null;
  return Math.max(0, Math.ceil((date - now) / 1000));
}

/** Wait a short, slightly random time, so many retries don't all fire at once ("jitter"). */
function jitterDelay(baseMs) {
  if (baseMs <= 0) return Promise.resolve();
  const ms = baseMs + Math.random() * baseMs;
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Ask a threat-intel API a question and read its JSON answer.
 *
 * Most APIs use GET (the question is in the address). URLhaus uses POST (the
 * question is sent as form data): pass `form` for that. Both only READ data,
 * so retrying either one is safe.
 *
 * Retries ONCE, only when a retry can help: network errors and HTTP 5xx.
 * It never retries 4xx (our fault or a quota) or timeouts (the API is slow,
 * so asking again would just double the wait).
 *
 * @param {string|URL} url
 * @param {object} options
 * @param {string} options.sourceLabel   name for messages, e.g. "VirusTotal"
 * @param {string} [options.keyEnvName]  e.g. "VIRUSTOTAL_API_KEY", named in auth errors
 * @param {object} [options.headers]
 * @param {Record<string, string>} [options.form]  send these fields as a POST form instead of a GET
 * @param {number} [options.timeoutMs=8000]
 * @param {number} [options.retries=1]
 * @param {number} [options.retryBaseMs=500]  tests set this to 0
 * @returns {Promise<
 *   { ok: true, data: any, headers: Headers, latencyMs: number } |
 *   { ok: false, status: string, error: object, httpStatus: number|null, latencyMs: number|null }
 * >}
 */
export async function fetchJson(url, options) {
  const {
    sourceLabel,
    keyEnvName,
    headers = {},
    form = null,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    retries = 1,
    retryBaseMs = 500,
  } = options;

  const target = new URL(url);
  if (target.protocol !== 'https:' || !ALLOWED_HOSTS.has(target.hostname)) {
    // A programming mistake, not something a user can cause. Refuse loudly but safely.
    return failure(STATUS.ERROR, ERROR_CODE.HOST_NOT_ALLOWED, `Refused to contact a host that is not on the allow-list.`);
  }

  let attempt = 0;
  for (;;) {
    const result = await fetchOnce(target, { sourceLabel, keyEnvName, headers, form, timeoutMs });
    const canRetry = result.retryable && attempt < retries;
    if (!canRetry) {
      delete result.retryable;
      return result;
    }
    attempt += 1;
    await jitterDelay(retryBaseMs);
  }
}

function failure(status, code, message, { httpStatus = null, latencyMs = null, retryable = false, extra } = {}) {
  return { ok: false, status, error: safeError(code, message, extra), httpStatus, latencyMs, retryable };
}

async function fetchOnce(target, { sourceLabel, keyEnvName, headers, form, timeoutMs }) {
  const startedAt = Date.now();
  let response;
  try {
    response = await fetch(target, {
      method: form ? 'POST' : 'GET',
      // URLSearchParams encodes every value, so an IOC containing & or =
      // can't add extra form fields. fetch sets the Content-Type itself.
      body: form ? new URLSearchParams(form) : undefined,
      headers: { Accept: 'application/json', ...headers },
      signal: AbortSignal.timeout(timeoutMs),
      redirect: 'error',
    });
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    if (err?.name === 'TimeoutError') {
      return failure(STATUS.TIMEOUT, ERROR_CODE.TIMEOUT, `${sourceLabel} did not answer within ${timeoutMs} ms.`, {
        latencyMs,
      });
    }
    // DNS failure, no internet, TLS problem, a redirect we refused...
    return failure(
      STATUS.ERROR,
      ERROR_CODE.NETWORK_ERROR,
      `Could not reach ${sourceLabel}. Check your internet connection.`,
      { latencyMs, retryable: true },
    );
  }

  const latencyMs = Date.now() - startedAt;
  const httpStatus = response.status;
  const meta = { httpStatus, latencyMs };

  if (httpStatus === 401 || httpStatus === 403) {
    const hint = keyEnvName ? ` Check ${keyEnvName} in server/.env.` : '';
    return failure(STATUS.AUTH_ERROR, ERROR_CODE.AUTH_FAILED, `${sourceLabel} rejected the API key.${hint}`, meta);
  }
  if (httpStatus === 404) {
    // Not an error: for most sources it means "we have never seen this IOC".
    return { ok: false, status: STATUS.NOT_FOUND, error: null, ...meta, retryable: false };
  }
  if (httpStatus === 429) {
    const retryAfterSec = parseRetryAfter(response.headers.get('retry-after'));
    return failure(STATUS.RATE_LIMITED, ERROR_CODE.RATE_LIMITED, `${sourceLabel} rate limit or quota reached.`, {
      ...meta,
      extra: { retryAfterSec },
    });
  }
  if (!response.ok) {
    return failure(STATUS.ERROR, ERROR_CODE.UPSTREAM_ERROR, `${sourceLabel} returned HTTP ${httpStatus}.`, {
      ...meta,
      retryable: httpStatus >= 500,
    });
  }

  let data;
  try {
    data = await response.json();
  } catch {
    return failure(STATUS.ERROR, ERROR_CODE.BAD_RESPONSE, `${sourceLabel} returned a response that was not valid JSON.`, meta);
  }

  return { ok: true, data, headers: response.headers, latencyMs, retryable: false };
}
