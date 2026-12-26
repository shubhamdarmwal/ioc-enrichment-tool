// saved.js - the cache and limits a program should use: from the saved file
// (store.js) when possible, otherwise in memory.
//
// The web server and the command line both start here, so they share saved
// answers and never go over a source's limit together.

import { SOURCES } from '../sources/index.js';
import { createCache } from './cache.js';
import { openStore } from './store.js';
import { createThrottles } from './throttle.js';

/**
 * @param {object} options
 * @param {{ saveResults: boolean, dataFile: string }} options.config
 * @param {readonly object[]} [options.sources]
 * @param {boolean} [options.fresh]  ask the sources again; the new answers are still saved
 * @param {(message: string) => void} [options.onProblem]
 * @returns {Promise<{ cache: object, throttles: object, close: () => void }>}
 */
export async function openSaved({ config, sources = SOURCES, fresh = false, onProblem }) {
  const store = config.saveResults ? await openStore({ file: config.dataFile, onProblem }) : null;
  const cache = store?.cache ?? createCache();
  return {
    cache: fresh ? { ...cache, get: () => undefined, has: () => false } : cache,
    throttles: createThrottles(sources, store ? { stateFor: store.limitState } : {}),
    close: () => store?.close(),
  };
}
