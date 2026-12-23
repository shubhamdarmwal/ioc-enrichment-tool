// errors.js - the statuses and error objects every source uses.
//
// Each threat-intel API fails in its own way (bad key, quota used up, slow
// answer...). We translate all of them into the SAME small set of statuses,
// so the rest of the app (scoring, CLI, later the UI) only has to understand
// one vocabulary. See docs/PLAN.md section 4.

/** What happened when we asked a source about an IOC. */
export const STATUS = Object.freeze({
  OK: 'ok', //                     the source answered with data
  NOT_FOUND: 'not_found', //       the source has never seen this IOC
  UNSUPPORTED: 'unsupported', //   the source can't check this IOC type
  RATE_LIMITED: 'rate_limited', // quota or per-minute limit reached
  TIMEOUT: 'timeout', //           no answer in time
  AUTH_ERROR: 'auth_error', //     API key missing on their side, wrong or revoked
  ERROR: 'error', //               anything else (network down, HTTP 500, bad JSON...)
  SKIPPED: 'skipped', //           we chose not to ask (no key configured, private IP...)
});

/** Machine-readable error codes. One status can have several codes. */
export const ERROR_CODE = Object.freeze({
  NO_API_KEY: 'NO_API_KEY',
  AUTH_FAILED: 'AUTH_FAILED',
  RATE_LIMITED: 'RATE_LIMITED',
  TIMEOUT: 'TIMEOUT',
  NETWORK_ERROR: 'NETWORK_ERROR',
  UPSTREAM_ERROR: 'UPSTREAM_ERROR', // the API answered with an unexpected HTTP status
  BAD_RESPONSE: 'BAD_RESPONSE', //    the API answered, but not in the format we expect
  HOST_NOT_ALLOWED: 'HOST_NOT_ALLOWED',
  UNSUPPORTED_TYPE: 'UNSUPPORTED_TYPE', // this source can't check this IOC type
  PRIVATE_ADDRESS: 'PRIVATE_ADDRESS', //   private/reserved IP, never sent out
  INTERNAL_ERROR: 'INTERNAL_ERROR', //     a bug in our own code
});

/**
 * Build an error object that is safe to show to a user.
 *
 * SECURITY: `message` must be written by us. Never pass raw upstream text,
 * response bodies or headers in here - they could contain an API key or
 * attacker-controlled content.
 *
 * @param {string} code     one of ERROR_CODE
 * @param {string} message  short, human-readable explanation
 * @param {object} [extra]  e.g. { retryAfterSec: 60 }
 */
export function safeError(code, message, extra = {}) {
  return { code, message, ...extra };
}
