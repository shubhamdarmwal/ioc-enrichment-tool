import { describe, it, expect } from 'vitest';
import { createCache, ttlFor, CACHE_TTL_MS, CACHE_MAX_ENTRIES } from '../../src/services/cache.js';

/** A clock the test moves by hand. */
function fakeClock(start = 1_000_000) {
  let t = start;
  return { now: () => t, advance: (ms) => { t += ms; } };
}

describe('ttlFor', () => {
  it.each(['md5', 'sha1', 'sha256'])('%s lasts 24 hours', (type) => {
    expect(ttlFor(type)).toBe(24 * 60 * 60 * 1000);
  });
  it.each(['ipv4', 'ipv6', 'domain', 'url'])('%s lasts 6 hours', (type) => {
    expect(ttlFor(type)).toBe(6 * 60 * 60 * 1000);
  });
});

describe('createCache', () => {
  it('defaults to about 5,000 entries', () => {
    expect(CACHE_MAX_ENTRIES).toBe(5000);
    expect(createCache().stats().maxEntries).toBe(5000);
  });

  it('returns what was stored, until it expires', () => {
    const clock = fakeClock();
    const cache = createCache({ now: clock.now });
    cache.set('k', { a: 1 }, 1000);
    expect(cache.get('k')).toEqual({ a: 1 });
    clock.advance(999);
    expect(cache.get('k')).toEqual({ a: 1 });
    clock.advance(1);
    expect(cache.get('k')).toBeUndefined();
    expect(cache.stats().size).toBe(0); // the expired entry was removed
  });

  it('gives a 6 h IP entry up after 6 h but keeps a hash for 24 h', () => {
    const clock = fakeClock();
    const cache = createCache({ now: clock.now });
    cache.set('ip', 1, ttlFor('ipv4'));
    cache.set('hash', 2, ttlFor('sha256'));
    clock.advance(CACHE_TTL_MS.default);
    expect(cache.get('ip')).toBeUndefined();
    expect(cache.get('hash')).toBe(2);
  });

  it('drops the least recently used entry when full', () => {
    const cache = createCache({ maxEntries: 2 });
    cache.set('a', 1, 1000);
    cache.set('b', 2, 1000);
    cache.get('a'); // a is now newer than b
    cache.set('c', 3, 1000);
    expect(cache.get('b')).toBeUndefined();
    expect(cache.get('a')).toBe(1);
    expect(cache.get('c')).toBe(3);
    expect(cache.stats().size).toBe(2);
  });

  it('overwriting a key does not grow the cache', () => {
    const cache = createCache({ maxEntries: 2 });
    cache.set('a', 1, 1000);
    cache.set('a', 2, 1000);
    cache.set('b', 3, 1000);
    expect(cache.get('a')).toBe(2);
    expect(cache.stats().size).toBe(2);
  });

  it('stores a copy, so callers cannot change what is cached', () => {
    const cache = createCache();
    const value = { details: { n: 1 } };
    cache.set('k', value, 1000);
    value.details.n = 99;
    const got = cache.get('k');
    got.details.n = 42;
    expect(cache.get('k')).toEqual({ details: { n: 1 } });
  });

  it('ignores a zero or missing TTL', () => {
    const cache = createCache();
    cache.set('a', 1, 0);
    cache.set('b', 1);
    expect(cache.stats().size).toBe(0);
  });

  it('counts hits and misses, and clear() resets everything', () => {
    const cache = createCache();
    cache.set('a', 1, 1000);
    cache.get('a');
    cache.get('nope');
    expect(cache.stats()).toEqual({ size: 1, maxEntries: 5000, hits: 1, misses: 1 });
    cache.clear();
    expect(cache.stats()).toEqual({ size: 0, maxEntries: 5000, hits: 0, misses: 0 });
  });
});
