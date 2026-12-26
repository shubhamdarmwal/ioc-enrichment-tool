import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { detectIoc } from '../../src/ioc/detect.js';
import { openSaved } from '../../src/services/saved.js';
import { lookupAll } from '../../src/sources/index.js';
import { okResult } from '../../src/sources/sourceResult.js';

let dir;
let config;
let opened;
beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'iocyou-test-'));
  config = { saveResults: true, dataFile: path.join(dir, 'iocyou.db') };
  opened = [];
});
afterEach(() => {
  for (const saved of opened) saved.close();
  rmSync(dir, { recursive: true, force: true });
});

const lookup = vi.fn(async () => okResult({ source: 'vt', verdict: 'clean', score: 0, summary: 'fine' }));
const sources = [{ id: 'vt', label: 'VT', keyName: 'vtKey', supports: ['ipv4'], lookup, limits: { perMinute: 2 } }];

/** One run of a program: open, look one IP up, close. */
async function runOnce(ip, options = {}) {
  const saved = await openSaved({ config, sources, ...options });
  opened.push(saved);
  const [result] = await lookupAll(detectIoc(ip), { keys: { vtKey: 'k' }, sources, cache: saved.cache, throttles: saved.throttles, maxWaitMs: 0 });
  return result;
}

describe('openSaved', () => {
  beforeEach(() => lookup.mockClear());

  it('a second run uses the saved answer and costs no lookup', async () => {
    expect((await runOnce('8.8.8.8')).cached).toBe(false);
    expect((await runOnce('8.8.8.8')).cached).toBe(true);
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  it('the limit counts across runs', async () => {
    await runOnce('8.8.8.8');
    await runOnce('1.1.1.1');
    expect((await runOnce('9.9.9.9')).status).toBe('rate_limited');
    expect(lookup).toHaveBeenCalledTimes(2);
  });

  it('fresh asks again, saves the new answer, and still counts towards the limit', async () => {
    await runOnce('8.8.8.8');
    lookup.mockResolvedValueOnce(okResult({ source: 'vt', verdict: 'malicious', score: 95, summary: 'new' }));
    expect(await runOnce('8.8.8.8', { fresh: true })).toMatchObject({ cached: false, summary: 'new' });
    expect(await runOnce('8.8.8.8')).toMatchObject({ cached: true, summary: 'new' });
    expect((await runOnce('8.8.8.8', { fresh: true })).status).toBe('rate_limited');
  });

  it('uses memory, and writes no file, when saving is off', async () => {
    config.saveResults = false;
    expect((await runOnce('8.8.8.8')).cached).toBe(false);
    expect((await runOnce('8.8.8.8')).cached).toBe(false); // a new run remembers nothing
    expect(existsSync(config.dataFile)).toBe(false);
  });
});
