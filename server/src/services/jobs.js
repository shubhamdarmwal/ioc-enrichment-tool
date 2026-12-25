// jobs.js - bulk lookups as background jobs.
//
// Why a background job? VirusTotal's free tier allows 4 lookups a minute, so
// 50 hashes take about 12 minutes. No web request should stay open that long.
// Instead:
//   1. POST /api/jobs   -> the job starts, and the answer comes back at once
//                          with a job id and a time estimate (202).
//   2. GET /api/jobs/:id -> the page asks every few seconds ("polling") and
//                          gets the progress and every result so far.
//
// The rules (decided 2026-12-25):
//  - Input is one block of text, split on newlines, commas and spaces.
//  - Duplicates (after refanging) are dropped. Lines that are not an IOC are
//    kept in the results as "invalid", and the rest still run.
//  - At most 50 IOCs per job. A job with no valid IOC is refused.
//  - Inside a job, up to 3 IOCs are looked up at the same time. The
//    per-source throttles still keep VirusTotal at 4 a minute.
//  - Jobs wait as long as their turn takes (no 10-second limit).
//  - Job ids are random UUIDs, so nobody can guess someone else's job.
//  - At most 3 jobs run at once. A finished job is deleted after 1 hour, and
//    at most 50 jobs are kept (the oldest finished one goes first).
//  - Everything is in memory, so jobs are lost when the server restarts.

import { randomUUID } from 'node:crypto';
import { detectIoc } from '../ioc/detect.js';
import { enrich as realEnrich } from './enrich.js';
import { SOURCES, cacheKey } from '../sources/index.js';

export const JOB_MAX_IOCS = 50;
export const JOB_CONCURRENCY = 3;
export const MAX_RUNNING_JOBS = 3;
export const MAX_STORED_JOBS = 50;
export const JOB_TTL_MS = 60 * 60 * 1000; // 1 hour after it finishes

/**
 * Split pasted text into separate entries: newlines, commas and spaces.
 * Some defanged spellings contain spaces ("evil dot com", "evil[ . ]com"),
 * so those spaces are removed first, or the split would cut one IOC into three.
 */
export function splitBulkInput(text) {
  return String(text ?? '')
    // "[ . ]", "( dot )", "[ :// ]" ... -> "[.]", "(dot)", "[://]"  (first, so the next rule leaves "( dot )" alone)
    .replace(/([[({])[ \t]*(\.|dot|:\/\/|:|\/)[ \t]*([\])}])/gi, '$1$2$3')
    // "evil dot com" -> "evil.com" (spaces or tabs only, never across lines)
    .replace(/[ \t]+dot[ \t]+/gi, '.')
    .split(/[\s,]+/)
    .filter((part) => part !== '');
}

/**
 * Turn pasted text into job items, in the order they were pasted.
 * Two entries are duplicates when they are the same IOC after refanging,
 * e.g. "8[.]8[.]8[.]8" and "8.8.8.8".
 * @returns {{ items: { input: string, ioc: object }[], duplicatesRemoved: number }}
 */
export function prepareItems(text) {
  const seen = new Set();
  const items = [];
  let duplicatesRemoved = 0;
  for (const input of splitBulkInput(text)) {
    const ioc = detectIoc(input);
    const key = ioc.valid ? `${ioc.type}:${ioc.value}` : `invalid:${input}`;
    if (seen.has(key)) {
      duplicatesRemoved += 1;
      continue;
    }
    seen.add(key);
    items.push({ input, ioc });
  }
  return { items, duplicatesRemoved };
}

/**
 * Guess how many seconds the remaining lookups will take.
 * The slow part is a source with a per-minute limit (VirusTotal: 4 a minute),
 * so we count, per such source, the lookups it will really have to make:
 * it supports the type, has a key, and has no cached answer yet.
 */
export function estimateSeconds(iocs, { sources = SOURCES, keys = {}, cache = null } = {}) {
  let seconds = 0;
  for (const s of sources) {
    const perMinute = s.limits?.perMinute;
    if (!perMinute || !keys[s.keyName]) continue;
    const calls = iocs.filter(
      (ioc) => !ioc.reservedRange && s.supports.includes(ioc.type) && !cache?.has(cacheKey(s.id, ioc)),
    ).length;
    seconds = Math.max(seconds, Math.ceil(calls / perMinute) * 60);
  }
  return seconds;
}

/**
 * @param {object} [options]
 * @param {Function} [options.enrich]      tests can swap in a fake
 * @param {object} [options.lookupOptions] passed to enrich(): keys, timeoutMs, sources, cache, throttles
 * @param {() => number} [options.now]     tests pass a fake clock
 * @param {() => string} [options.newId]
 */
export function createJobStore({ enrich = realEnrich, lookupOptions = {}, now = Date.now, newId = randomUUID } = {}) {
  /** @type {Map<string, object>} insertion order = oldest first */
  const jobs = new Map();

  function isActive(job) {
    return job.status !== 'done';
  }

  /** Delete finished jobs older than 1 hour. */
  function prune() {
    const t = now();
    for (const [id, job] of jobs) {
      if (job.finishedAt !== null && t - job.finishedAt >= JOB_TTL_MS) jobs.delete(id);
    }
  }

  /** Make room for one more job by dropping the oldest finished one. */
  function makeRoom() {
    while (jobs.size >= MAX_STORED_JOBS) {
      const oldestDone = [...jobs.values()].find((job) => !isActive(job));
      // Can't happen while MAX_RUNNING_JOBS < MAX_STORED_JOBS, but never loop forever.
      if (!oldestDone) return;
      jobs.delete(oldestDone.id);
    }
  }

  async function lookupItem(item) {
    item.status = 'running';
    try {
      const outcome = await enrich(item.input, { ...lookupOptions, maxWaitMs: Infinity });
      if (outcome.ok) {
        item.result = outcome.result;
        item.status = 'done';
      } else {
        item.error = outcome.error;
        item.status = 'invalid';
      }
    } catch {
      // A bug in our code. Keep the message generic: the real error could
      // contain request details.
      item.error = { code: 'INTERNAL_ERROR', message: 'This lookup failed unexpectedly.' };
      item.status = 'error';
    }
  }

  async function run(job) {
    job.status = 'running';
    const queue = job.items.filter((item) => item.status === 'pending');
    // Up to JOB_CONCURRENCY workers, each taking the next item until none are left.
    const worker = async () => {
      while (queue.length > 0) await lookupItem(queue.shift());
    };
    await Promise.all(Array.from({ length: Math.min(JOB_CONCURRENCY, queue.length) }, worker));
    job.status = 'done';
    job.finishedAt = now();
  }

  /** The public view of a job: what GET /api/jobs/:id returns. */
  function view(job) {
    const pending = job.items.filter((item) => item.status === 'pending' || item.status === 'running');
    return {
      jobId: job.id,
      status: job.status,
      total: job.items.length,
      done: job.items.length - pending.length,
      invalid: job.items.filter((item) => item.status === 'invalid').length,
      duplicatesRemoved: job.duplicatesRemoved,
      estimatedSecondsLeft: job.status === 'done' ? 0 : estimateSeconds(pending.map((item) => item.ioc), lookupOptions),
      createdAt: new Date(job.createdAt).toISOString(),
      finishedAt: job.finishedAt === null ? null : new Date(job.finishedAt).toISOString(),
      items: job.items.map(({ input, status, result, error }) => ({
        input,
        status,
        ...(result ? { result } : {}),
        ...(error ? { error } : {}),
      })),
    };
  }

  return {
    /**
     * Start a job from pasted text.
     * @returns {{ ok: true, job: object } |
     *   { ok: false, code: 'NO_VALID_IOCS' | 'TOO_MANY_IOCS' | 'TOO_MANY_JOBS', message: string }}
     */
    create(text) {
      prune();
      const { items, duplicatesRemoved } = prepareItems(text);
      if (items.length > JOB_MAX_IOCS) {
        return { ok: false, code: 'TOO_MANY_IOCS', message: `A job can hold at most ${JOB_MAX_IOCS} IOCs (got ${items.length} after removing duplicates).` };
      }
      if (!items.some((item) => item.ioc.valid)) {
        return { ok: false, code: 'NO_VALID_IOCS', message: 'None of the entries is an IOC we recognise.' };
      }
      if ([...jobs.values()].filter(isActive).length >= MAX_RUNNING_JOBS) {
        return { ok: false, code: 'TOO_MANY_JOBS', message: `${MAX_RUNNING_JOBS} jobs are already running. Try again when one has finished.` };
      }
      makeRoom();

      const job = {
        id: newId(),
        status: 'queued',
        createdAt: now(),
        finishedAt: null,
        duplicatesRemoved,
        items: items.map(({ input, ioc }) =>
          ioc.valid
            ? { input, ioc, status: 'pending' }
            : { input, ioc, status: 'invalid', error: { code: 'INVALID_IOC', message: ioc.reason } },
        ),
      };
      jobs.set(job.id, job);
      // Start in the background. run() catches every lookup error itself,
      // so this promise never rejects.
      void run(job);
      return { ok: true, job: view(job) };
    },

    /** The job's current view, or null if there is no such job (or it expired). */
    get(id) {
      prune();
      const job = jobs.get(id);
      return job ? view(job) : null;
    },

    /** Numbers only, never IOCs. */
    stats() {
      prune();
      const all = [...jobs.values()];
      return { stored: all.length, running: all.filter(isActive).length };
    },
  };
}
