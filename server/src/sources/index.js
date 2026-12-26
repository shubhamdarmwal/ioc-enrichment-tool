// sources/index.js - the list of threat-intel sources, and one function that
// asks all of them about an IOC at the same time.
//
// Adding a source means:
//  1. write its module here, with lookup(ioc, options) and SUPPORTED_TYPES
//  2. add its host to lib/http.js and its key to config.js and .env.example
//  3. add its weight to scoring/weights.js and its name to scoring/score.js
//     (without a weight, its answers are shown but don't count)
//  4. add its name to client/src/utils/format.js
//  5. add one entry to SOURCES below

import * as virustotal from './virustotal.js';
import * as abuseipdb from './abuseipdb.js';
import * as otx from './otx.js';
import * as urlhaus from './urlhaus.js';
import { STATUS, ERROR_CODE, safeError } from '../lib/errors.js';
import { failedResult } from './sourceResult.js';
import { ttlFor } from '../services/cache.js';

/** Only real answers are worth keeping. A timeout or rate limit should be retried next time. */
const CACHEABLE = new Set([STATUS.OK, STATUS.NOT_FOUND]);

/** One cache entry per source and IOC. The API key is never part of it. */
export function cacheKey(sourceId, ioc) {
  return `${sourceId}:${ioc.type}:${ioc.value}`;
}

/** How long to pause a source that answered 429 without saying how long. */
const DEFAULT_PAUSE_SEC = 60;

/** The result for a call our own throttle refused, so it was never sent. */
function throttledResult(source, refusal) {
  const { reason, retryAfterSec } = refusal;
  const message =
    reason === 'per_day'
      ? `${source.label}: today's limit of ${source.limits.perDay} lookups is used up. It resets at midnight UTC.`
      : reason === 'paused'
        ? `${source.label} asked us to slow down. Try again in ${retryAfterSec} seconds.`
        : `${source.label}: our limit of ${source.limits.perMinute} lookups a minute is used up. Try again in ${retryAfterSec} seconds.`;
  return failedResult({
    source: source.id,
    status: STATUS.RATE_LIMITED,
    error: safeError(ERROR_CODE.RATE_LIMITED, message, { retryAfterSec, throttled: reason }),
  });
}

/**
 * @typedef {object} Source
 * @property {string} id                 matches SourceResult.source
 * @property {string} label              name shown to people
 * @property {string} keyName            the config field holding its API key
 * @property {readonly string[]} supports IOC types it can check
 * @property {{ perMinute?: number, perDay?: number }} [limits]  free-tier limits we keep under
 * @property {(ioc: object, options: object) => Promise<object>} lookup
 */

/** @type {readonly Source[]} The order here is the order results are shown in. */
export const SOURCES = Object.freeze([
  { id: virustotal.SOURCE, label: 'VirusTotal', keyName: 'virustotalApiKey', supports: virustotal.SUPPORTED_TYPES, lookup: virustotal.lookup, limits: { perMinute: 4, perDay: 500 } },
  { id: abuseipdb.SOURCE, label: 'AbuseIPDB', keyName: 'abuseipdbApiKey', supports: abuseipdb.SUPPORTED_TYPES, lookup: abuseipdb.lookup, limits: { perDay: 1000 } },
  // OTX publishes no limit, so we set none.
  { id: otx.SOURCE, label: 'AlienVault OTX', keyName: 'otxApiKey', supports: otx.SUPPORTED_TYPES, lookup: otx.lookup },
  // URLhaus publishes no number, only "fair use", so 30 a minute is our own polite limit.
  { id: urlhaus.SOURCE, label: 'URLhaus', keyName: 'urlhausApiKey', supports: urlhaus.SUPPORTED_TYPES, lookup: urlhaus.lookup, limits: { perMinute: 30 } },
]);

/** The sources that can check this IOC type. */
export function sourcesFor(type, sources = SOURCES) {
  return sources.filter((s) => s.supports.includes(type));
}

/**
 * Ask every source about one IOC, all at the same time.
 *
 * - Sources that don't support the type are not called; they get an
 *   "unsupported" result so the output still lists them.
 * - Private / reserved addresses are never sent: every source gets "skipped".
 * - With a cache, each source is checked on its own: a stored answer is
 *   reused (cached: true), and only the missing sources are asked.
 * - With throttles, each call waits for its source's turn (e.g. VirusTotal:
 *   4 a minute). If the wait would be longer than maxWaitMs, the source is
 *   not asked and gets a rate_limited result that says when to try again.
 *   A 429 from a source pauses that source's throttle.
 * - Promise.allSettled waits for every source, whether it succeeds or fails,
 *   so one broken source (bad key, timeout, even a bug) never breaks the rest.
 *
 * @param {object} ioc  a VALID result from detectIoc()
 * @param {object} options
 * @param {object} options.keys          e.g. config: { virustotalApiKey, abuseipdbApiKey, otxApiKey, urlhausApiKey }
 * @param {number} [options.timeoutMs]
 * @param {number} [options.retryBaseMs] tests use 0
 * @param {readonly Source[]} [options.sources]  tests pass fakes
 * @param {ReturnType<import('../services/cache.js').createCache>} [options.cache]
 * @param {Record<string, ReturnType<import('../services/throttle.js').createThrottle>>} [options.throttles]  by source id
 * @param {number} [options.maxWaitMs]   longest wait for a throttle slot (default: no limit)
 * @param {(source: Source, ms: number) => void} [options.onWait]  told when a source has to wait for its turn
 * @returns {Promise<object[]>} one SourceResult per source, in `sources` order
 */
export async function lookupAll(ioc, { keys = {}, timeoutMs, retryBaseMs, sources = SOURCES, cache = null, throttles = null, maxWaitMs = Infinity, onWait } = {}) {
  if (ioc.reservedRange) {
    return sources.map((s) =>
      failedResult({
        source: s.id,
        status: STATUS.SKIPPED,
        error: safeError(ERROR_CODE.PRIVATE_ADDRESS, 'Private or reserved address - not sent to third-party APIs.'),
      }),
    );
  }

  const settled = await Promise.allSettled(
    sources.map((s) => {
      if (!s.supports.includes(ioc.type)) {
        return Promise.resolve(
          failedResult({
            source: s.id,
            status: STATUS.UNSUPPORTED,
            error: safeError(ERROR_CODE.UNSUPPORTED_TYPE, `${s.label} does not check ${ioc.type} indicators.`),
          }),
        );
      }
      const key = cacheKey(s.id, ioc);
      const stored = cache?.get(key);
      if (stored) return Promise.resolve({ ...stored, cached: true, latencyMs: 0 });

      // .then() turns even a synchronous throw into a rejected promise.
      return Promise.resolve()
        .then(() => {
          const call = () => s.lookup(ioc, { apiKey: keys[s.keyName] ?? null, timeoutMs, retryBaseMs });
          // No key means no network call, so it should not use up a slot.
          const throttle = keys[s.keyName] ? throttles?.[s.id] : null;
          if (!throttle) return call();
          return throttle.schedule(call, { maxWaitMs, onWait: onWait && ((ms) => onWait(s, ms)) }).then((outcome) => {
            if (!outcome.ok) return throttledResult(s, outcome);
            if (outcome.value?.status === STATUS.RATE_LIMITED) {
              throttle.pause((outcome.value.error?.retryAfterSec ?? DEFAULT_PAUSE_SEC) * 1000);
            }
            return outcome.value;
          });
        })
        .then((result) => {
          if (cache && CACHEABLE.has(result?.status)) cache.set(key, result, ttlFor(ioc.type));
          return result;
        });
    }),
  );

  return settled.map((outcome, i) => {
    if (outcome.status === 'fulfilled') return outcome.value;
    // A source threw: that is a bug in our code, not the API's fault. Keep
    // the message generic - the real error could contain request details.
    return failedResult({
      source: sources[i].id,
      status: STATUS.ERROR,
      error: safeError(ERROR_CODE.INTERNAL_ERROR, `${sources[i].label} lookup failed unexpectedly.`),
    });
  });
}
