// sources/index.js - the list of threat-intel sources, and one function that
// asks all of them about an IOC at the same time.
//
// Adding a source later (e.g. Shodan InternetDB) means: write its module with
// lookup(ioc, options) and SUPPORTED_TYPES, add its host to lib/http.js, and
// add one entry below. Nothing else has to change.

import * as virustotal from './virustotal.js';
import * as abuseipdb from './abuseipdb.js';
import * as otx from './otx.js';
import { STATUS, ERROR_CODE, safeError } from '../lib/errors.js';
import { failedResult } from './sourceResult.js';

/**
 * @typedef {object} Source
 * @property {string} id                 matches SourceResult.source
 * @property {string} label              name shown to people
 * @property {string} keyName            the config field holding its API key
 * @property {readonly string[]} supports IOC types it can check
 * @property {(ioc: object, options: object) => Promise<object>} lookup
 */

/** @type {readonly Source[]} The order here is the order results are shown in. */
export const SOURCES = Object.freeze([
  { id: virustotal.SOURCE, label: 'VirusTotal', keyName: 'virustotalApiKey', supports: virustotal.SUPPORTED_TYPES, lookup: virustotal.lookup },
  { id: abuseipdb.SOURCE, label: 'AbuseIPDB', keyName: 'abuseipdbApiKey', supports: abuseipdb.SUPPORTED_TYPES, lookup: abuseipdb.lookup },
  { id: otx.SOURCE, label: 'AlienVault OTX', keyName: 'otxApiKey', supports: otx.SUPPORTED_TYPES, lookup: otx.lookup },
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
 * - Promise.allSettled waits for every source, whether it succeeds or fails,
 *   so one broken source (bad key, timeout, even a bug) never breaks the rest.
 *
 * @param {object} ioc  a VALID result from detectIoc()
 * @param {object} options
 * @param {object} options.keys          e.g. config: { virustotalApiKey, abuseipdbApiKey, otxApiKey }
 * @param {number} [options.timeoutMs]
 * @param {number} [options.retryBaseMs] tests use 0
 * @param {readonly Source[]} [options.sources]  tests pass fakes
 * @returns {Promise<object[]>} one SourceResult per source, in `sources` order
 */
export async function lookupAll(ioc, { keys = {}, timeoutMs, retryBaseMs, sources = SOURCES } = {}) {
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
      // .then() turns even a synchronous throw into a rejected promise.
      return Promise.resolve().then(() =>
        s.lookup(ioc, { apiKey: keys[s.keyName] ?? null, timeoutMs, retryBaseMs }),
      );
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
