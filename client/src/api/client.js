// client.js - EVERY call from the page to our API goes through this file.
//
// One place means one way of handling errors: every failure becomes an
// ApiError with a message that is safe to show, written by our server or by
// us here. The page never shows raw responses.

/** An error the page can show as it is. */
export class ApiError extends Error {
  /**
   * @param {string} message      safe to show
   * @param {object} [extra]
   * @param {string} [extra.code] e.g. INVALID_IOC, RATE_LIMITED, NETWORK_ERROR
   * @param {number} [extra.status] HTTP status (0 when the server could not be reached)
   * @param {number} [extra.retryAfterSec]
   */
  constructor(message, { code = 'ERROR', status = 0, retryAfterSec = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.retryAfterSec = retryAfterSec;
  }
}

async function request(path, { method = 'GET', body, signal } = {}) {
  let res;
  try {
    res = await fetch(path, {
      method,
      signal,
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (err) {
    // A cancelled request is not an error to show: pass it on as it is.
    if (err?.name === 'AbortError') throw err;
    throw new ApiError("Can't reach the server. Is it running? Start it with: npm run dev", { code: 'NETWORK_ERROR' });
  }

  let data = null;
  try {
    data = await res.json();
  } catch {
    // not JSON: handled below
  }

  if (!res.ok) {
    const error = data?.error;
    throw new ApiError(error?.message ?? `The server answered with an error (HTTP ${res.status}).`, {
      code: error?.code ?? 'HTTP_ERROR',
      status: res.status,
      retryAfterSec: error?.retryAfterSec ?? null,
    });
  }
  if (data === null) throw new ApiError('The server sent an answer the page could not read.', { code: 'BAD_RESPONSE', status: res.status });
  return data;
}

/** Type detection only, no threat-intel calls. */
export function detect(ioc, { signal } = {}) {
  return request('/api/detect', { method: 'POST', body: { ioc }, signal });
}

/** One full lookup: verdict, reasons, sources. */
export function lookup(ioc, { signal } = {}) {
  return request('/api/lookup', { method: 'POST', body: { ioc }, signal });
}

/** Start a bulk job from pasted text. */
export function startJob(input) {
  return request('/api/jobs', { method: 'POST', body: { input } });
}

/** Progress and results so far of one bulk job. */
export function getJob(jobId, { signal } = {}) {
  return request(`/api/jobs/${encodeURIComponent(jobId)}`, { signal });
}

/** The link that downloads a job's results as CSV. */
export function jobCsvUrl(jobId) {
  return `/api/jobs/${encodeURIComponent(jobId)}/export.csv`;
}

/** How much of each source's limit is used. */
export function sourcesStatus({ signal } = {}) {
  return request('/api/sources/status', { signal });
}
