// enrich.js - the whole lookup for ONE indicator, start to finish:
//   detect the type -> ask the sources -> score -> one LookupResult.
//
// The REST API uses this. The CLI runs the same two steps (lookupAll and
// scoreResults) itself, so both always give the same verdict.
// The LookupResult shape is described in docs/PLAN.md section 4.

import { detectIoc } from '../ioc/detect.js';
import { defang } from '../ioc/defang.js';
import { lookupAll } from '../sources/index.js';
import { scoreResults } from '../scoring/score.js';

const invalid = (ioc) => ({ ok: false, error: { code: 'INVALID_IOC', message: ioc.reason } });

/** The `ioc` part of a LookupResult. */
const publicIoc = (ioc) => ({
  original: ioc.original,
  value: ioc.value,
  type: ioc.type,
  defanged: defang(ioc.value),
  notes: ioc.notes,
  reservedRange: ioc.reservedRange,
});

/** Only what we can tell without asking any source. Same shape as enrich(), with just the `ioc` part. */
export function describe(input) {
  const ioc = detectIoc(input);
  return ioc.valid ? { ok: true, result: { ioc: publicIoc(ioc) } } : invalid(ioc);
}

/**
 * @param {string} input   what the user typed (may be defanged)
 * @param {object} [options]  passed to lookupAll(): keys, timeoutMs, retryBaseMs, sources, cache, throttles, maxWaitMs
 * @returns {Promise<
 *   { ok: false, error: { code: 'INVALID_IOC', message: string } } |
 *   { ok: true, result: object }
 * >}
 */
export async function enrich(input, options = {}) {
  const ioc = detectIoc(input);
  if (!ioc.valid) return invalid(ioc);

  const sources = await lookupAll(ioc, options);

  let scored;
  if (ioc.reservedRange) {
    // Never sent anywhere, so there is nothing to score. Say why, once.
    scored = {
      verdict: 'unknown',
      riskScore: null,
      confidence: 'none',
      reasons: [`${ioc.reservedRange}: never sent to third-party threat-intel APIs, so there is no verdict.`],
      breakdown: [],
    };
  } else {
    scored = scoreResults(sources);
  }

  return {
    ok: true,
    result: {
      ioc: publicIoc(ioc),
      verdict: scored.verdict,
      riskScore: scored.riskScore,
      confidence: scored.confidence,
      reasons: scored.reasons,
      breakdown: scored.breakdown,
      sources,
      generatedAt: new Date().toISOString(),
    },
  };
}
