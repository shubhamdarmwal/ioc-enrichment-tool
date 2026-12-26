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
//    midnight.
//  - pause(): when a source answers 429 anyway, nobody gets a slot until
//    the time it asked us to wait.
//  - maxWaitMs: a caller can say "don't make me wait longer than this".
//    A single lookup from the web page uses this to fail fast with a clear
//    message instead of hanging. A bulk job is happy to wait.
//
// Calls get their slots in the order they asked: first come, first served.
//
// Where the counts are kept: in memory by default, so they are lost on a
// restart. The server passes a state from store.js instead, which keeps them
// in a file that the command line can share.

const DAY_MS = 24 * 60 * 60 * 1000;

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Start of the next UTC midnight, as a timestamp. */
function nextUtcMidnight(t) {
  return (Math.floor(t / DAY_MS) + 1) * DAY_MS;
}

/** A saved slot or pause further ahead than this means the computer's clock was changed. */
const MAX_AHEAD_MS = DAY_MS;

/**
 * Keeps one throttle's counts in memory.
 * update(change) gets the current state (null at first) and must return
 * { state, result }: the new state to keep, and what update() returns.
 */
export function memoryState() {
  let state = null;
  return {
    read: () => state,
    update(change) {
      const changed = change(state);
      state = changed.state;
      return changed.result;
    },
  };
}

/** The stored counts, tidied up for the time `t`. */
function current(stored, t) {
  const day = Math.floor(t / DAY_MS);
  const pausedUntil = stored?.pausedUntil ?? 0;
  return {
    /** Start times handed out, oldest first. */
    slots: (stored?.slots ?? []).filter((s) => s <= t + MAX_AHEAD_MS),
    pausedUntil: pausedUntil <= t + MAX_AHEAD_MS ? pausedUntil : 0,
    day,
    usedToday: stored?.day === day ? stored.usedToday : 0,
  };
}

/**
 * @param {object} [options]
 * @param {number|null} [options.perMinute]
 * @param {number|null} [options.perDay]
 * @param {number} [options.windowMs]   length of the "minute" (tests shorten it)
 * @param {() => number} [options.now]  tests pass a fake clock
 * @param {(ms: number) => Promise<void>} [options.sleep]
 * @param {ReturnType<typeof memoryState>} [options.state]  where the counts are kept
 */
export function createThrottle({ perMinute = null, perDay = null, windowMs = 60_000, now = Date.now, sleep = defaultSleep, state = memoryState() } = {}) {
  let waiting = 0; // calls of THIS program waiting for their slot

  const pausedUntil = () => current(state.read(), now()).pausedUntil;

  function refused(reason, waitMs) {
    return { ok: false, reason, retryAfterSec: Math.max(1, Math.ceil(waitMs / 1000)) };
  }

  /** The earliest time a new call may start. */
  function nextSlot({ slots, pausedUntil: paused }, t) {
    let slot = Math.max(t, paused);
    if (perMinute && slots.length >= perMinute) {
      slot = Math.max(slot, slots[slots.length - perMinute] + windowMs);
    }
    return slot;
  }

  return {
    /**
     * Run fn when the limits allow it. onWait(ms) is called before every wait.
     * @returns {Promise<{ ok: true, value: any } |
     *   { ok: false, reason: 'per_minute' | 'per_day' | 'paused', retryAfterSec: number }>}
     */
    async schedule(fn, { maxWaitMs = Infinity, onWait = () => {} } = {}) {
      const askedAt = now();
      // Look and take in one step, so nobody else can take the same slot.
      const { slot, refusal } = state.update((stored) => {
        const s = current(stored, askedAt);
        if (perDay && s.usedToday >= perDay) {
          return { state: s, result: { refusal: refused('per_day', nextUtcMidnight(askedAt) - askedAt) } };
        }
        const next = nextSlot(s, askedAt);
        if (next - askedAt > maxWaitMs) {
          return { state: s, result: { refusal: refused(next === s.pausedUntil ? 'paused' : 'per_minute', next - askedAt) } };
        }
        const slots = [...s.slots, next];
        // Without a per-minute limit, only status() needs them: keep the last minute.
        s.slots = perMinute ? slots.slice(-perMinute) : slots.filter((x) => x > askedAt - windowMs);
        s.usedToday += 1;
        return { state: s, result: { slot: next } };
      });
      if (refusal) return refusal;

      waiting += 1;
      try {
        if (slot > askedAt) {
          onWait(slot - askedAt);
          await sleep(slot - askedAt);
        }
        // A 429 may have paused the source while we waited.
        for (let until = pausedUntil(); now() < until; until = pausedUntil()) {
          if (until - askedAt > maxWaitMs) {
            // Never sent, so it doesn't count.
            state.update((stored) => {
              const s = current(stored, now());
              return { state: { ...s, usedToday: Math.max(0, s.usedToday - 1) } };
            });
            return refused('paused', until - now());
          }
          onWait(until - now());
          await sleep(until - now());
        }
      } finally {
        waiting -= 1;
      }

      return { ok: true, value: await fn() };
    },

    /** Stop handing out slots for `ms`, at most a day (after a 429). */
    pause(ms) {
      state.update((stored) => {
        const s = current(stored, now());
        return { state: { ...s, pausedUntil: Math.max(s.pausedUntil, now() + Math.min(ms, MAX_AHEAD_MS)) } };
      });
    },

    /** Numbers for GET /api/sources/status. */
    status() {
      const t = now();
      const s = current(state.read(), t);
      return {
        perMinute,
        perDay,
        usedLastMinute: s.slots.filter((slot) => slot <= t && slot > t - windowMs).length,
        waiting,
        usedToday: s.usedToday,
        pausedForSec: s.pausedUntil > t ? Math.ceil((s.pausedUntil - t) / 1000) : 0,
      };
    },
  };
}

/**
 * One throttle per source that has limits. Sources without limits get none.
 * @param {readonly { id: string, limits?: { perMinute?: number, perDay?: number } }[]} sources
 * @param {object} [options]  createThrottle() options for every throttle, plus:
 * @param {(sourceId: string) => object} [options.stateFor]  where each source's counts are kept
 */
export function createThrottles(sources, { stateFor = memoryState, ...options } = {}) {
  const throttles = {};
  for (const s of sources) {
    if (s.limits && (s.limits.perMinute || s.limits.perDay)) {
      throttles[s.id] = createThrottle({ ...options, perMinute: s.limits.perMinute ?? null, perDay: s.limits.perDay ?? null, state: stateFor(s.id) });
    }
  }
  return throttles;
}
