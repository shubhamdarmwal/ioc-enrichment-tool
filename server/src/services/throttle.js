// throttle.js - keeps each source under its own request limits.
//
// VirusTotal's free tier allows 4 lookups a minute and 500 a day. If we send
// a 5th lookup inside a minute, VirusTotal refuses it (429). So we slow
// ourselves down instead: every call to a source first gets a start time
// ("slot") from that source's throttle, waits until then, and only then runs.
//
// The rules, per source:
//  - perMinute: at most N calls start in any 60-second window. The (N+1)th
//    call gets a slot 60 s after the call N places before it.
//  - perDay: at most N calls per UTC day. Past that we refuse until UTC
//    midnight. The count is kept in memory, so it starts at 0 again when the
//    server restarts (VirusTotal still counts the calls made before).
//  - pause(): when a source answers 429 anyway, nobody gets a slot until
//    the time it asked us to wait.
//  - maxWaitMs: a caller can say "don't make me wait longer than this".
//    A single lookup from the web page uses this to fail fast with a clear
//    message instead of hanging. A bulk job is happy to wait.
//
// Calls get their slots in the order they asked: first come, first served.

const DAY_MS = 24 * 60 * 60 * 1000;

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Start of the next UTC midnight, as a timestamp. */
function nextUtcMidnight(t) {
  return (Math.floor(t / DAY_MS) + 1) * DAY_MS;
}

/**
 * @param {object} [options]
 * @param {number|null} [options.perMinute]
 * @param {number|null} [options.perDay]
 * @param {number} [options.windowMs]   length of the "minute" (tests shorten it)
 * @param {() => number} [options.now]  tests pass a fake clock
 * @param {(ms: number) => Promise<void>} [options.sleep]
 */
export function createThrottle({ perMinute = null, perDay = null, windowMs = 60_000, now = Date.now, sleep = defaultSleep } = {}) {
  /** Start times handed out, oldest first. Only the last `perMinute` matter. */
  let slots = [];
  let waiting = 0;
  let pausedUntil = 0;
  let day = Math.floor(now() / DAY_MS);
  let usedToday = 0;

  function rollDay(t) {
    const today = Math.floor(t / DAY_MS);
    if (today !== day) {
      day = today;
      usedToday = 0;
    }
  }

  function refused(reason, waitMs) {
    return { ok: false, reason, retryAfterSec: Math.max(1, Math.ceil(waitMs / 1000)) };
  }

  /** The earliest time a new call may start. */
  function nextSlot(t) {
    let slot = Math.max(t, pausedUntil);
    if (perMinute && slots.length >= perMinute) {
      slot = Math.max(slot, slots[slots.length - perMinute] + windowMs);
    }
    return slot;
  }

  return {
    /**
     * Run fn when the limits allow it.
     * @returns {Promise<{ ok: true, value: any } |
     *   { ok: false, reason: 'per_minute' | 'per_day' | 'paused', retryAfterSec: number }>}
     */
    async schedule(fn, { maxWaitMs = Infinity } = {}) {
      const askedAt = now();
      rollDay(askedAt);
      if (perDay && usedToday >= perDay) {
        return refused('per_day', nextUtcMidnight(askedAt) - askedAt);
      }

      const slot = nextSlot(askedAt);
      if (slot - askedAt > maxWaitMs) {
        return refused(slot === pausedUntil ? 'paused' : 'per_minute', slot - askedAt);
      }

      slots.push(slot);
      if (perMinute && slots.length > perMinute) slots = slots.slice(-perMinute);
      usedToday += 1;

      waiting += 1;
      try {
        if (slot > askedAt) await sleep(slot - askedAt);
        // A 429 may have paused the source while we waited.
        while (now() < pausedUntil) {
          if (pausedUntil - askedAt > maxWaitMs) {
            usedToday -= 1;
            return refused('paused', pausedUntil - now());
          }
          await sleep(pausedUntil - now());
        }
      } finally {
        waiting -= 1;
      }

      return { ok: true, value: await fn() };
    },

    /** Stop handing out slots for `ms` (after a 429). */
    pause(ms) {
      pausedUntil = Math.max(pausedUntil, now() + ms);
    },

    /** Numbers for GET /api/sources/status. */
    status() {
      const t = now();
      rollDay(t);
      return {
        perMinute,
        perDay,
        usedLastMinute: slots.filter((s) => s <= t && s > t - windowMs).length,
        waiting,
        usedToday,
        pausedForSec: pausedUntil > t ? Math.ceil((pausedUntil - t) / 1000) : 0,
      };
    },
  };
}

/**
 * One throttle per source that has limits. Sources without limits get none.
 * @param {readonly { id: string, limits?: { perMinute?: number, perDay?: number } }[]} sources
 */
export function createThrottles(sources, options = {}) {
  const throttles = {};
  for (const s of sources) {
    if (s.limits && (s.limits.perMinute || s.limits.perDay)) {
      throttles[s.id] = createThrottle({ ...options, perMinute: s.limits.perMinute ?? null, perDay: s.limits.perDay ?? null });
    }
  }
  return throttles;
}
