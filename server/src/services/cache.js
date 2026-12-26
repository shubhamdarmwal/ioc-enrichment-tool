// cache.js - a small in-memory cache for source results.
//
// Why: VirusTotal's free tier allows 4 lookups a minute and 500 a day.
// Asking again about the same IOC a few minutes later should cost nothing.
//
// How it works:
//  - Each entry expires after its own TTL (time-to-live).
//  - The cache holds at most `maxEntries`. When it is full, the entry used
//    least recently is dropped (LRU). A Map keeps insertion order, so
//    "re-insert on use" puts used entries at the end and the oldest first.
//  - Values are copied on the way in and on the way out, so a caller can
//    never change what is stored by changing the object it got back.
//  - Everything is lost when the program stops. store.js has a cache with the
//    same methods that keeps its entries in a file; this one is the fallback.

import { IOC_TYPES } from '../ioc/detect.js';

const HOUR = 60 * 60 * 1000;

/** How long results stay fresh. A file hash never changes, so it lasts longer. */
export const CACHE_TTL_MS = Object.freeze({
  default: 6 * HOUR, // IPs, domains, URLs: reputations change
  hash: 24 * HOUR,
});

export const CACHE_MAX_ENTRIES = 5000;

const HASH_TYPES = new Set([IOC_TYPES.MD5, IOC_TYPES.SHA1, IOC_TYPES.SHA256]);

/** The TTL for one IOC type. */
export function ttlFor(type) {
  return HASH_TYPES.has(type) ? CACHE_TTL_MS.hash : CACHE_TTL_MS.default;
}

/**
 * @param {object} [options]
 * @param {number} [options.maxEntries]
 * @param {() => number} [options.now]  tests pass a fake clock
 */
export function createCache({ maxEntries = CACHE_MAX_ENTRIES, now = Date.now } = {}) {
  /** @type {Map<string, { value: unknown, expiresAt: number }>} */
  const entries = new Map();
  let hits = 0;
  let misses = 0;

  return {
    /** The stored value, or undefined if it is missing or expired. */
    get(key) {
      const entry = entries.get(key);
      if (!entry || entry.expiresAt <= now()) {
        if (entry) entries.delete(key);
        misses += 1;
        return undefined;
      }
      // Mark as recently used.
      entries.delete(key);
      entries.set(key, entry);
      hits += 1;
      return structuredClone(entry.value);
    },

    /**
     * Is a fresh value stored? Unlike get(), this does not count as a hit or
     * a miss and does not mark the entry as used. Bulk jobs use it to guess
     * how long a job will take.
     */
    has(key) {
      const entry = entries.get(key);
      return Boolean(entry && entry.expiresAt > now());
    },

    set(key, value, ttlMs) {
      if (!(ttlMs > 0)) return;
      entries.delete(key);
      while (entries.size >= maxEntries) {
        entries.delete(entries.keys().next().value);
      }
      entries.set(key, { value: structuredClone(value), expiresAt: now() + ttlMs });
    },

    clear() {
      entries.clear();
      hits = 0;
      misses = 0;
    },

    /** Numbers only - never the keys, which are the IOCs people looked up. */
    stats() {
      return { size: entries.size, maxEntries, hits, misses };
    },
  };
}
