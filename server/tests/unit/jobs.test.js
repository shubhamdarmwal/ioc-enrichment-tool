import { describe, it, expect, vi } from 'vitest';
import {
  splitBulkInput,
  prepareItems,
  estimateSeconds,
  createJobStore,
  JOB_MAX_IOCS,
  JOB_CONCURRENCY,
  JOB_TTL_MS,
  MAX_RUNNING_JOBS,
  MAX_STORED_JOBS,
} from '../../src/services/jobs.js';
import { detectIoc } from '../../src/ioc/detect.js';
import { createCache } from '../../src/services/cache.js';
import { cacheKey } from '../../src/sources/index.js';

/** Wait until every pending promise callback has run. */
const flush = () => new Promise((resolve) => setImmediate(resolve));

/** A fake enrich() that answers at once with a tiny LookupResult. */
const quickEnrich = vi.fn(async (input) => ({ ok: true, result: { ioc: { original: input }, verdict: 'clean' } }));

/** A fake enrich() whose answers we release by hand, to see what runs at the same time. */
function manualEnrich() {
  const waiting = [];
  const enrich = vi.fn(
    (input) =>
      new Promise((resolve) => {
        waiting.push(() => resolve({ ok: true, result: { ioc: { original: input }, verdict: 'clean' } }));
      }),
  );
  return { enrich, waiting, releaseAll: () => waiting.splice(0).forEach((release) => release()) };
}

let idCounter = 0;
const testIds = () => `job-${++idCounter}`;

const VT = { id: 'virustotal', keyName: 'virustotalApiKey', supports: ['ipv4', 'domain', 'md5'], limits: { perMinute: 4, perDay: 500 } };
const OTX = { id: 'otx', keyName: 'otxApiKey', supports: ['ipv4', 'domain', 'md5'] };

describe('splitBulkInput', () => {
  it('splits on newlines, commas, spaces and tabs, and drops empty parts', () => {
    expect(splitBulkInput('8.8.8.8, 1.1.1.1\nevil[.]com\r\n\n  \tabc,,')).toEqual(['8.8.8.8', '1.1.1.1', 'evil[.]com', 'abc']);
  });

  it('keeps defanged spellings with spaces in one piece', () => {
    expect(splitBulkInput('evil dot com, bad DOT example dot org')).toEqual(['evil.com', 'bad.example.org']);
    expect(splitBulkInput('evil[ . ]com hxxp[ :// ]x( dot )org')).toEqual(['evil[.]com', 'hxxp[://]x(dot)org']);
  });

  it('does not join a "dot" across lines', () => {
    expect(splitBulkInput('evil\ndot\ncom')).toEqual(['evil', 'dot', 'com']);
  });

  it('turns "evil dot com" into one valid IOC', () => {
    const { items } = prepareItems('evil dot com');
    expect(items.map((i) => [i.ioc.valid, i.ioc.value])).toEqual([[true, 'evil.com']]);
  });

  it('gives an empty list for empty or missing input', () => {
    expect(splitBulkInput('')).toEqual([]);
    expect(splitBulkInput(undefined)).toEqual([]);
  });
});

describe('prepareItems', () => {
  it('drops duplicates after refanging and keeps the first spelling', () => {
    const { items, duplicatesRemoved } = prepareItems('8[.]8[.]8[.]8\n8.8.8.8\nEVIL.com evil[.]com');
    expect(items.map((i) => i.input)).toEqual(['8[.]8[.]8[.]8', 'EVIL.com']);
    expect(duplicatesRemoved).toBe(2);
  });

  it('treats hashes in upper and lower case as the same IOC', () => {
    const { items } = prepareItems('44D88612FEA8A8F36DE82E1278ABB02F 44d88612fea8a8f36de82e1278abb02f');
    expect(items).toHaveLength(1);
  });

  it('keeps invalid entries (once each), in the order they were pasted', () => {
    const { items, duplicatesRemoved } = prepareItems('nope 8.8.8.8 nope');
    expect(items.map((i) => [i.input, i.ioc.valid])).toEqual([
      ['nope', false],
      ['8.8.8.8', true],
    ]);
    expect(duplicatesRemoved).toBe(1);
  });
});

describe('estimateSeconds', () => {
  const iocs = (...values) => values.map((v) => detectIoc(v));
  const keys = { virustotalApiKey: 'k', otxApiKey: 'k' };

  it('counts a minute for every 4 VirusTotal lookups', () => {
    const fifty = Array.from({ length: 50 }, (_, i) => detectIoc(i.toString(16).padStart(32, '0')));
    expect(estimateSeconds(fifty, { sources: [VT, OTX], keys })).toBe(13 * 60);
    expect(estimateSeconds(iocs('8.8.8.8', '1.1.1.1'), { sources: [VT, OTX], keys })).toBe(60);
  });

  it('is 0 without a per-minute limit, without a key, or for private IPs', () => {
    expect(estimateSeconds(iocs('8.8.8.8'), { sources: [OTX], keys })).toBe(0);
    expect(estimateSeconds(iocs('8.8.8.8'), { sources: [VT], keys: {} })).toBe(0);
    expect(estimateSeconds(iocs('10.0.0.1'), { sources: [VT], keys })).toBe(0);
  });

  it('skips IOCs VirusTotal has a cached answer for', () => {
    const cache = createCache();
    const [ip] = iocs('8.8.8.8');
    cache.set(cacheKey('virustotal', ip), { status: 'ok' }, 60_000);
    expect(estimateSeconds([ip], { sources: [VT], keys, cache })).toBe(0);
    // has() is only a peek: it does not count as a cache hit
    expect(cache.stats().hits).toBe(0);
  });
});

describe('createJobStore', () => {
  it('runs a job in the background and keeps results in the pasted order', async () => {
    const store = createJobStore({ enrich: quickEnrich, newId: testIds });
    const created = store.create('8.8.8.8\nnot-an-ioc\nevil[.]com');

    expect(created.ok).toBe(true);
    expect(created.job).toMatchObject({ status: 'running', total: 3, invalid: 1, duplicatesRemoved: 0 });

    await flush();
    const job = store.get(created.job.jobId);
    expect(job.status).toBe('done');
    expect(job.done).toBe(3);
    expect(job.estimatedSecondsLeft).toBe(0);
    expect(job.finishedAt).not.toBeNull();
    expect(job.items.map((i) => [i.input, i.status])).toEqual([
      ['8.8.8.8', 'done'],
      ['not-an-ioc', 'invalid'],
      ['evil[.]com', 'done'],
    ]);
    expect(job.items[0].result.verdict).toBe('clean');
    expect(job.items[1].error.code).toBe('INVALID_IOC');
    // the internal detectIoc() object is not part of the answer
    expect(job.items[0]).not.toHaveProperty('ioc');
  });

  it('never runs more than 3 lookups of one job at the same time, and waits without a time limit', async () => {
    const { enrich, waiting, releaseAll } = manualEnrich();
    const store = createJobStore({ enrich, newId: testIds, lookupOptions: { keys: { a: 1 } } });
    const { job } = store.create('1.1.1.1 2.2.2.2 3.3.3.3 4.4.4.4 5.5.5.5');

    await flush();
    expect(waiting).toHaveLength(JOB_CONCURRENCY);
    expect(store.get(job.jobId).items.map((i) => i.status)).toEqual(['running', 'running', 'running', 'pending', 'pending']);
    expect(enrich.mock.calls[0][1]).toEqual({ keys: { a: 1 }, maxWaitMs: Infinity });

    releaseAll();
    await flush();
    expect(waiting).toHaveLength(2);
    releaseAll();
    await flush();
    expect(store.get(job.jobId).status).toBe('done');
    expect(enrich).toHaveBeenCalledTimes(5);
  });

  it('turns a crash in one lookup into a generic error and finishes the rest', async () => {
    const enrich = vi.fn(async (input) => {
      if (input === '2.2.2.2') throw new Error('secret request details');
      return { ok: true, result: { verdict: 'clean' } };
    });
    const store = createJobStore({ enrich, newId: testIds });
    const { job } = store.create('1.1.1.1 2.2.2.2 3.3.3.3');
    await flush();

    const done = store.get(job.jobId);
    expect(done.status).toBe('done');
    expect(done.items.map((i) => i.status)).toEqual(['done', 'error', 'done']);
    expect(JSON.stringify(done)).not.toContain('secret');
  });

  it('refuses a job with no valid IOC', () => {
    const store = createJobStore({ enrich: quickEnrich, newId: testIds });
    expect(store.create('nope, also-nope')).toMatchObject({ ok: false, code: 'NO_VALID_IOCS' });
  });

  it(`refuses more than ${JOB_MAX_IOCS} IOCs, counted after removing duplicates`, () => {
    const store = createJobStore({ enrich: quickEnrich, newId: testIds });
    const ips = (n) => Array.from({ length: n }, (_, i) => `8.8.${Math.floor(i / 250)}.${i % 250}`);

    expect(store.create(ips(51).join('\n'))).toMatchObject({ ok: false, code: 'TOO_MANY_IOCS' });
    // 50 different IOCs + 10 repeats is fine
    expect(store.create([...ips(50), ...ips(10)].join('\n'))).toMatchObject({ ok: true, job: { total: 50, duplicatesRemoved: 10 } });
  });

  it(`allows at most ${MAX_RUNNING_JOBS} running jobs at once`, async () => {
    const { enrich, releaseAll } = manualEnrich();
    const store = createJobStore({ enrich, newId: testIds });
    for (let i = 0; i < MAX_RUNNING_JOBS; i += 1) expect(store.create('8.8.8.8').ok).toBe(true);

    expect(store.create('8.8.8.8')).toMatchObject({ ok: false, code: 'TOO_MANY_JOBS' });
    expect(store.stats()).toEqual({ stored: 3, running: 3 });

    releaseAll();
    await flush();
    expect(store.create('8.8.8.8').ok).toBe(true);
  });

  it('deletes a finished job 1 hour after it finished', async () => {
    let t = 1_000_000;
    const store = createJobStore({ enrich: quickEnrich, newId: testIds, now: () => t });
    const { job } = store.create('8.8.8.8');
    await flush();

    t += JOB_TTL_MS - 1;
    expect(store.get(job.jobId)).not.toBeNull();
    t += 1;
    expect(store.get(job.jobId)).toBeNull();
  });

  it(`keeps at most ${MAX_STORED_JOBS} jobs, dropping the oldest finished one first`, async () => {
    const store = createJobStore({ enrich: quickEnrich, newId: testIds });
    const ids = [];
    for (let i = 0; i < MAX_STORED_JOBS + 1; i += 1) {
      ids.push(store.create('8.8.8.8').job.jobId);
      await flush();
    }
    expect(store.stats().stored).toBe(MAX_STORED_JOBS);
    expect(store.get(ids[0])).toBeNull();
    expect(store.get(ids[1])).not.toBeNull();
  });

  it('uses random UUIDs for job ids by default', () => {
    const store = createJobStore({ enrich: quickEnrich });
    const { job } = store.create('8.8.8.8');
    expect(job.jobId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it('answers null for an unknown id', () => {
    expect(createJobStore({ enrich: quickEnrich }).get('nope')).toBeNull();
  });
});
