import { execFile } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { openStore, savedVersion } from '../../src/services/store.js';
import { createThrottle } from '../../src/services/throttle.js';
import { lookupAll } from '../../src/sources/index.js';
import { okResult } from '../../src/sources/sourceResult.js';
import { detectIoc } from '../../src/ioc/detect.js';
import * as weights from '../../src/scoring/weights.js';

const run = promisify(execFile);
const HOUR = 3600_000;

let dir;
let file;
let opened;
let clock;
beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'iocyou-test-'));
  file = path.join(dir, 'data', 'iocyou.db');
  opened = [];
  clock = Date.parse('2026-12-23T10:00:00Z');
});
afterEach(() => {
  for (const store of opened) store.close(); // Windows can't delete an open file
  rmSync(dir, { recursive: true, force: true });
});

const now = () => clock;
async function open(options = {}) {
  const store = await openStore({ file, now, ...options });
  if (store) opened.push(store);
  return store;
}
function close(store) {
  opened = opened.filter((s) => s !== store);
  store.close();
}
/** Everything in the data folder as text (SQLite also writes -wal and -shm files). */
const rawFiles = () => readdirSync(path.dirname(file)).map((f) => readFileSync(path.join(path.dirname(file), f), 'latin1')).join('');

describe('saved results', () => {
  it('are still there after a restart, until they expire', async () => {
    const first = await open();
    first.cache.set('vt:ipv4:8.8.8.8', { score: 0, details: { a: [1] } }, 6 * HOUR);
    close(first);

    const second = await open();
    expect(second.cache.has('vt:ipv4:8.8.8.8')).toBe(true);
    expect(second.cache.get('vt:ipv4:8.8.8.8')).toEqual({ score: 0, details: { a: [1] } });
    clock += 6 * HOUR;
    expect(second.cache.has('vt:ipv4:8.8.8.8')).toBe(false);
    expect(second.cache.get('vt:ipv4:8.8.8.8')).toBeUndefined();
    expect(second.cache.stats()).toEqual({ size: 0, maxEntries: 5000, hits: 1, misses: 1 });
  });

  it('are shared by two programs at the same time', async () => {
    const server = await open();
    const cli = await open();
    server.cache.set('k', 1, HOUR);
    expect(cli.cache.get('k')).toBe(1);
  });

  it('are ignored when the scoring has changed', async () => {
    const before = await open({ version: '1-old' });
    before.cache.set('k', { score: 95 }, HOUR);
    close(before);
    expect((await open({ version: '1-new' })).cache.get('k')).toBeUndefined();
  });

  it('drop the entries used longest ago when full', async () => {
    const { cache } = await open({ maxEntries: 2 });
    for (const k of ['a', 'b']) { cache.set(k, k, HOUR); clock += 1; }
    cache.get('a'); // a is now newer than b
    clock += 1;
    cache.set('c', 'c', HOUR);
    expect(['a', 'b', 'c'].map((k) => cache.has(k))).toEqual([true, false, true]);
  });

  it('overwrite, and ignore a zero or missing TTL', async () => {
    const { cache } = await open();
    cache.set('a', 1, HOUR);
    cache.set('a', 2, HOUR);
    cache.set('b', 1, 0);
    cache.set('c', 1);
    expect(cache.get('a')).toBe(2);
    expect(cache.stats().size).toBe(1);
  });

  it('are really gone from the disk after clear and compact, but limits stay', async () => {
    const store = await open();
    store.cache.set('vt:domain:secret-lookup.example', { summary: 'x'.repeat(5000) }, HOUR);
    await createThrottle({ perDay: 500, now, state: store.limitState('vt') }).schedule(async () => {});
    expect(rawFiles()).toContain('secret-lookup.example');
    store.cache.clear();
    store.compact();
    expect(store.cache.stats().size).toBe(0);
    expect(rawFiles()).not.toContain('secret-lookup.example');
    expect(store.limitState('vt').read().usedToday).toBe(1);
  });

  it('work with a real lookup, and never contain the API key', async () => {
    const key = 'super-secret-key-123';
    const lookup = vi.fn(async () => okResult({ source: 'vt', verdict: 'clean', score: 0, summary: 'fine' }));
    const sources = [{ id: 'vt', label: 'VT', keyName: 'vtKey', supports: ['ipv4'], lookup }];
    const ioc = detectIoc('8.8.8.8');
    const first = await open();
    await lookupAll(ioc, { keys: { vtKey: key }, sources, cache: first.cache });
    close(first);
    const [again] = await lookupAll(ioc, { keys: { vtKey: key }, sources, cache: (await open()).cache });
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(again).toMatchObject({ cached: true, summary: 'fine' });
    expect(rawFiles()).toContain('8.8.8.8');
    expect(rawFiles()).not.toContain(key);
  });

  it.skipIf(process.platform === 'win32')('can only be read by this account', async () => {
    await open();
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });
});

describe('savedVersion', () => {
  it('changes when any scoring number changes', () => {
    expect(savedVersion()).toBe(savedVersion({ ...weights }));
    expect(savedVersion({ ...weights, WEIGHTS: { ...weights.WEIGHTS, otx: 0.21 } })).not.toBe(savedVersion());
  });
});

describe('saved limit counts', () => {
  const limited = (store) => createThrottle({ perMinute: 2, perDay: 3, now, state: store.limitState('vt') });
  const call = (throttle) => throttle.schedule(async () => 'sent', { maxWaitMs: 0 });

  it('survive a restart, per minute and per day', async () => {
    const first = await open();
    await call(limited(first));
    await call(limited(first));
    close(first);

    const throttle = limited(await open());
    expect(await call(throttle)).toEqual({ ok: false, reason: 'per_minute', retryAfterSec: 60 });
    clock += 60_000;
    expect((await call(throttle)).ok).toBe(true);
    expect(await call(throttle)).toMatchObject({ ok: false, reason: 'per_day' });
    clock = Date.parse('2026-12-24T00:00:01Z');
    expect((await call(throttle)).ok).toBe(true);
  });

  it('keep each source apart, and share a pause', async () => {
    const server = await open();
    const cli = await open();
    limited(server).pause(30_000);
    expect(limited(cli).status().pausedForSec).toBe(30);
    expect(createThrottle({ now, state: cli.limitState('other') }).status().pausedForSec).toBe(0);
  });

  it('ignore times far in the future, saved while the clock was wrong', async () => {
    const store = await open();
    const throttle = limited(store);
    clock += 400 * 24 * HOUR;
    throttle.pause(1000);
    await throttle.schedule(async () => {}, { maxWaitMs: 0 });
    clock -= 400 * 24 * HOUR;
    expect((await call(throttle)).ok).toBe(true);
  });

  it('two programs running at once never go over the limit', async () => {
    const script = fileURLToPath(new URL('../fixtures/take-slots.mjs', import.meta.url));
    const results = await Promise.all([1, 2, 3].map(() => run(process.execPath, [script, file, '15'])));
    // 45 tries, 20 allowed a minute
    expect(results.reduce((sum, r) => sum + Number(r.stdout), 0)).toBe(20);
    // No problems, and no "experimental" warning on Node 22.
    expect(results.map((r) => r.stderr)).toEqual(['', '', '']);
  });
});

describe('when the file has a problem', () => {
  it('gives null and says why, without changing a file that is not ours', async () => {
    await open().then(close);
    writeFileSync(file, 'this is not a database, but it could be important '.repeat(50));
    const onProblem = vi.fn();
    expect(await openStore({ file, onProblem })).toBeNull();
    expect(onProblem).toHaveBeenCalledTimes(1);
    expect(onProblem.mock.calls[0][0]).toContain('only be kept in memory');
    expect(readFileSync(file, 'utf8')).toContain('it could be important');
  });

  it('lookups and limits keep working if it breaks later, and it is reported once', async () => {
    const onProblem = vi.fn();
    const store = await openStore({ file, now, onProblem });
    const throttle = createThrottle({ perMinute: 2, now, state: store.limitState('vt') });
    await throttle.schedule(async () => {});
    store.close(); // from here on every use of the file fails

    store.cache.set('k', 1, HOUR);
    expect(store.cache.get('k')).toBeUndefined();
    expect(store.cache.has('k')).toBe(false);
    expect(store.cache.stats().size).toBe(0);
    expect((await throttle.schedule(async () => 'sent', { maxWaitMs: 0 })).ok).toBe(true);
    expect(await throttle.schedule(async () => 'sent', { maxWaitMs: 0 })).toMatchObject({ ok: false, reason: 'per_minute' });
    expect(throttle.status().usedToday).toBe(2);
    expect(onProblem).toHaveBeenCalledTimes(1);
  });

  it('creates the folder when it is missing', async () => {
    expect(existsSync(path.dirname(file))).toBe(false);
    await open();
    expect(existsSync(file)).toBe(true);
  });
});
