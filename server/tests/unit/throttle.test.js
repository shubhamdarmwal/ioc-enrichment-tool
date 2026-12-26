import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createThrottle, createThrottles } from '../../src/services/throttle.js';

// Fake timers replace Date.now and setTimeout, so "a minute" passes instantly.
beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-23T10:00:00Z'));
});
afterEach(() => vi.useRealTimers());

/** Start `n` calls at once; record when each one actually ran. */
function startMany(throttle, n, opts) {
  const ranAt = [];
  const promises = Array.from({ length: n }, (_, i) =>
    throttle.schedule(async () => { ranAt[i] = Date.now(); return i; }, opts));
  return { ranAt, promises };
}

const T0 = Date.parse('2026-12-23T10:00:00Z');

describe('createThrottle: per minute', () => {
  it('runs the first 4 at once and makes the 5th wait a minute', async () => {
    const throttle = createThrottle({ perMinute: 4 });
    const { ranAt, promises } = startMany(throttle, 5);
    await vi.advanceTimersByTimeAsync(0);
    expect(ranAt.filter(Boolean)).toHaveLength(4);
    expect(throttle.status().waiting).toBe(1);

    await vi.advanceTimersByTimeAsync(60_000);
    const results = await Promise.all(promises);
    expect(results.map((r) => r.value)).toEqual([0, 1, 2, 3, 4]);
    expect(ranAt.slice(0, 4)).toEqual([T0, T0, T0, T0]);
    expect(ranAt[4]).toBe(T0 + 60_000);
  });

  it('keeps first-come, first-served order across several minutes', async () => {
    const throttle = createThrottle({ perMinute: 2 });
    const { ranAt, promises } = startMany(throttle, 6);
    await vi.advanceTimersByTimeAsync(180_000);
    await Promise.all(promises);
    expect(ranAt.map((t) => (t - T0) / 1000)).toEqual([0, 0, 60, 60, 120, 120]);
  });

  it('never starts more than perMinute in any 60-second window', async () => {
    const throttle = createThrottle({ perMinute: 4 });
    const ranAt = [];
    const all = [];
    for (let i = 0; i < 12; i += 1) {
      all.push(throttle.schedule(async () => ranAt.push(Date.now())));
      await vi.advanceTimersByTimeAsync(7_000); // a new call every 7 s
    }
    await vi.advanceTimersByTimeAsync(200_000);
    await Promise.all(all);
    for (const t of ranAt) {
      expect(ranAt.filter((u) => u >= t && u < t + 60_000).length).toBeLessThanOrEqual(4);
    }
  });

  it('refuses instead of waiting longer than maxWaitMs, and says when to retry', async () => {
    const throttle = createThrottle({ perMinute: 1 });
    await throttle.schedule(async () => 'first');
    await vi.advanceTimersByTimeAsync(15_000);
    const refused = await throttle.schedule(async () => 'never', { maxWaitMs: 10_000 });
    expect(refused).toEqual({ ok: false, reason: 'per_minute', retryAfterSec: 45 });
  });

  it('waits when the wait fits inside maxWaitMs', async () => {
    const throttle = createThrottle({ perMinute: 1 });
    await throttle.schedule(async () => 'first');
    await vi.advanceTimersByTimeAsync(55_000);
    const p = throttle.schedule(async () => 'second', { maxWaitMs: 10_000 });
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await p).toEqual({ ok: true, value: 'second' });
  });

  it('tells the caller about a wait, and only then', async () => {
    const throttle = createThrottle({ perMinute: 1 });
    const onWait = vi.fn();
    await throttle.schedule(async () => 1, { onWait });
    expect(onWait).not.toHaveBeenCalled();
    const p = throttle.schedule(async () => 2, { onWait });
    throttle.pause(90_000);
    await vi.advanceTimersByTimeAsync(90_000);
    await p;
    expect(onWait.mock.calls).toEqual([[60_000], [30_000]]); // its turn, then the pause
  });

  it('a refused call does not use up a slot', async () => {
    const throttle = createThrottle({ perMinute: 1, perDay: 10 });
    await throttle.schedule(async () => 1);
    await throttle.schedule(async () => 2, { maxWaitMs: 0 });
    expect(throttle.status()).toMatchObject({ usedLastMinute: 1, usedToday: 1 });
  });
});

describe('createThrottle: per day', () => {
  it('refuses after the daily limit until UTC midnight, then allows again', async () => {
    const throttle = createThrottle({ perDay: 2 });
    await throttle.schedule(async () => 1);
    await throttle.schedule(async () => 2);
    const refused = await throttle.schedule(async () => 3);
    // 10:00 UTC -> midnight is 14 hours away
    expect(refused).toEqual({ ok: false, reason: 'per_day', retryAfterSec: 14 * 3600 });

    vi.setSystemTime(new Date('2026-12-24T00:00:01Z'));
    expect(await throttle.schedule(async () => 4)).toEqual({ ok: true, value: 4 });
    expect(throttle.status().usedToday).toBe(1);
  });
});

describe('createThrottle: pause after a 429', () => {
  it('holds every new call until the pause is over', async () => {
    const throttle = createThrottle({ perMinute: 4 });
    throttle.pause(30_000);
    expect(throttle.status().pausedForSec).toBe(30);
    const { ranAt, promises } = startMany(throttle, 2);
    await vi.advanceTimersByTimeAsync(29_000);
    expect(ranAt.filter(Boolean)).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(1_000);
    await Promise.all(promises);
    expect(ranAt).toEqual([T0 + 30_000, T0 + 30_000]);
  });

  it('also holds calls that were already waiting', async () => {
    const throttle = createThrottle({ perMinute: 1 });
    await throttle.schedule(async () => 1);
    const p = throttle.schedule(async () => Date.now()); // slot at +60 s
    throttle.pause(90_000);
    await vi.advanceTimersByTimeAsync(90_000);
    expect((await p).value).toBe(T0 + 90_000);
  });

  it('refuses with reason paused when the pause is longer than maxWaitMs', async () => {
    const throttle = createThrottle({ perMinute: 4 });
    throttle.pause(60_000);
    expect(await throttle.schedule(async () => 1, { maxWaitMs: 10_000 }))
      .toEqual({ ok: false, reason: 'paused', retryAfterSec: 60 });
  });

  it('gives the call back when a pause starts while it waits and is too long', async () => {
    const throttle = createThrottle({ perMinute: 1, perDay: 10 });
    await throttle.schedule(async () => 1);
    const fn = vi.fn();
    const p = throttle.schedule(fn, { maxWaitMs: 60_000 }); // slot at +60 s
    throttle.pause(90_000);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(await p).toEqual({ ok: false, reason: 'paused', retryAfterSec: 30 });
    expect(fn).not.toHaveBeenCalled();
    expect(throttle.status().usedToday).toBe(1); // never sent, so not counted
  });

  it('pauses for a day at most', () => {
    const throttle = createThrottle({});
    throttle.pause(7 * 24 * 3600_000);
    expect(throttle.status().pausedForSec).toBe(24 * 3600);
  });

  it('never shortens a longer pause', () => {
    const throttle = createThrottle({});
    throttle.pause(60_000);
    throttle.pause(5_000);
    expect(throttle.status().pausedForSec).toBe(60);
  });
});

describe('createThrottle: errors and status', () => {
  it('passes errors from the call through', async () => {
    const throttle = createThrottle({ perMinute: 4 });
    await expect(throttle.schedule(async () => { throw new Error('boom'); })).rejects.toThrow('boom');
    expect(throttle.status().waiting).toBe(0);
  });

  it('reports numbers only', async () => {
    const throttle = createThrottle({ perMinute: 4, perDay: 500 });
    await throttle.schedule(async () => 1);
    expect(throttle.status()).toEqual({ perMinute: 4, perDay: 500, usedLastMinute: 1, waiting: 0, usedToday: 1, pausedForSec: 0 });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(throttle.status().usedLastMinute).toBe(0);
  });
});

describe('createThrottle: status without a per-minute limit', () => {
  it('still counts the calls of the last minute', async () => {
    const throttle = createThrottle({ perDay: 1000 });
    for (let i = 0; i < 3; i += 1) await throttle.schedule(async () => i);
    expect(throttle.status()).toMatchObject({ usedLastMinute: 3, usedToday: 3 });
  });
});

describe('createThrottles', () => {
  it('makes one throttle per source that has limits, none for the rest', () => {
    const throttles = createThrottles([
      { id: 'vt', limits: { perMinute: 4, perDay: 500 } },
      { id: 'abuse', limits: { perDay: 1000 } },
      { id: 'otx' },
    ]);
    expect(Object.keys(throttles)).toEqual(['vt', 'abuse']);
    expect(throttles.vt.status()).toMatchObject({ perMinute: 4, perDay: 500 });
    expect(throttles.abuse.status()).toMatchObject({ perMinute: null, perDay: 1000 });
  });
});
