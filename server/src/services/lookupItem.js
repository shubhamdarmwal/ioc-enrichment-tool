// lookupItem.js - look up one entry of a list. It never throws, so one bad
// entry can't stop the rest.
//
// Bulk jobs and the command line's --json both use this, so their items look
// the same: { input, status, result } or { input, status, error }.

import { describe, enrich as realEnrich } from './enrich.js';

/**
 * @param {string} input
 * @param {object} [options]        passed to enrich()
 * @param {Function} [enrich]       tests can swap in a fake
 * @returns {Promise<{ input: string, status: 'done' | 'invalid' | 'error', result?: object, error?: object }>}
 */
export async function lookupItem(input, options = {}, enrich = realEnrich) {
  try {
    const outcome = await enrich(input, options);
    return outcome.ok ? { input, status: 'done', result: outcome.result } : { input, status: 'invalid', error: outcome.error };
  } catch {
    // A bug in our code. Keep the message generic: the real error could
    // contain request details.
    return { input, status: 'error', error: { code: 'INTERNAL_ERROR', message: 'This lookup failed unexpectedly.' } };
  }
}

/** The same, for the type only: no source is asked. */
export function detectItem(input) {
  return lookupItem(input, {}, async (text) => describe(text));
}

/**
 * JSON for other programs. Everything outside plain ASCII is written as
 * \uXXXX: still the same JSON, but Windows PowerShell can't garble it and
 * hidden characters from a source can't act on the terminal.
 */
export function toSafeJson(value) {
  return JSON.stringify(value, null, 2).replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
}
