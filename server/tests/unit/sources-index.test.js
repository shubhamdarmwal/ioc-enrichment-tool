import { describe, it, expect, vi, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { detectIoc } from '../../src/ioc/detect.js';
import { SOURCES, sourcesFor, lookupAll } from '../../src/sources/index.js';
import { okResult } from '../../src/sources/sourceResult.js';

const ioc = (input) => {
  const r = detectIoc(input);
  if (!r.valid) throw new Error(`test IOC is invalid: ${input}`);
  return r;
};

const fixture = (path) => readFileSync(new URL(`../fixtures/${path}.json`, import.meta.url), 'utf8');

/** A fake source that records how it was called. */
function fakeSource(id, supports, impl) {
  return {
    id,
    label: id.toUpperCase(),
    keyName: `${id}Key`,
    supports,
    lookup: vi.fn(impl ?? (async () => okResult({ source: id, verdict: 'clean', score: 0, summary: `${id} ok` }))),
  };
}

afterEach(() => vi.unstubAllGlobals());

describe('SOURCES / sourcesFor', () => {
  it('lists the sources in display order', () => {
    expect(SOURCES.map((s) => s.id)).toEqual(['virustotal', 'abuseipdb', 'otx', 'urlhaus']);
  });

  it.each([
    ['ipv4', ['virustotal', 'abuseipdb', 'otx', 'urlhaus']],
    ['ipv6', ['virustotal', 'abuseipdb', 'otx']],
    ['domain', ['virustotal', 'otx', 'urlhaus']],
    ['url', ['virustotal', 'otx', 'urlhaus']],
    ['md5', ['virustotal', 'otx', 'urlhaus']],
    ['sha1', ['virustotal', 'otx']],
    ['sha256', ['virustotal', 'otx', 'urlhaus']],
  ])('%s is checked by %j', (type, ids) => {
    expect(sourcesFor(type).map((s) => s.id)).toEqual(ids);
  });
});

describe('lookupAll', () => {
  it('passes each source its own key and keeps the source order', async () => {
    const a = fakeSource('a', ['ipv4']);
    const b = fakeSource('b', ['ipv4']);
    const results = await lookupAll(ioc('8.8.8.8'), {
      keys: { aKey: 'key-a', bKey: 'key-b' },
      timeoutMs: 1234,
      sources: [a, b],
    });
    expect(results.map((r) => r.source)).toEqual(['a', 'b']);
    expect(a.lookup.mock.calls[0][1]).toMatchObject({ apiKey: 'key-a', timeoutMs: 1234 });
    expect(b.lookup.mock.calls[0][1]).toMatchObject({ apiKey: 'key-b', timeoutMs: 1234 });
  });

  it('asks all sources at the same time, not one after another', async () => {
    const started = [];
    let release;
    const gate = new Promise((resolve) => (release = resolve));
    const slow = (id) =>
      fakeSource(id, ['ipv4'], async () => {
        started.push(id);
        await gate;
        return okResult({ source: id, verdict: 'clean', score: 0, summary: 'ok' });
      });

    const pending = lookupAll(ioc('8.8.8.8'), { sources: [slow('a'), slow('b'), slow('c')] });
    await new Promise((r) => setTimeout(r, 0));
    expect(started).toEqual(['a', 'b', 'c']); // all started before any finished
    release();
    expect(await pending).toHaveLength(3);
  });

  it('does not call a source that cannot check this type, but still lists it', async () => {
    const ipOnly = fakeSource('iponly', ['ipv4']);
    const all = fakeSource('all', ['ipv4', 'domain']);
    const results = await lookupAll(ioc('example.com'), { sources: [ipOnly, all] });
    expect(ipOnly.lookup).not.toHaveBeenCalled();
    expect(results[0]).toMatchObject({ source: 'iponly', status: 'unsupported', verdict: 'unknown' });
    expect(results[0].summary).toBe('IPONLY does not check domain indicators.');
    expect(results[1]).toMatchObject({ source: 'all', status: 'ok' });
  });

  it.each(['10.0.0.1', '127.0.0.1', 'http://192.168.0.5/login'])('never calls any source for %s', async (input) => {
    const a = fakeSource('a', ['ipv4', 'url']);
    const results = await lookupAll(ioc(input), { sources: [a] });
    expect(a.lookup).not.toHaveBeenCalled();
    expect(results[0]).toMatchObject({ status: 'skipped' });
    expect(results[0].error.code).toBe('PRIVATE_ADDRESS');
  });

  it('survives a source that throws, without leaking the error text', async () => {
    const broken = fakeSource('broken', ['ipv4'], async () => {
      throw new Error('crash with secret-key-xyz');
    });
    const syncBroken = fakeSource('syncbroken', ['ipv4'], () => {
      throw new Error('sync crash');
    });
    const fine = fakeSource('fine', ['ipv4']);
    const results = await lookupAll(ioc('8.8.8.8'), { sources: [broken, syncBroken, fine] });

    expect(results[0]).toMatchObject({ source: 'broken', status: 'error', verdict: 'unknown' });
    expect(results[0].error.code).toBe('INTERNAL_ERROR');
    expect(JSON.stringify(results)).not.toContain('secret-key-xyz');
    expect(results[1]).toMatchObject({ source: 'syncbroken', status: 'error' });
    expect(results[2]).toMatchObject({ source: 'fine', status: 'ok' });
  });

  it('with the real sources: one bad key does not break the others', async () => {
    // Route each request by host to a saved answer; VirusTotal rejects its key.
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url) => {
        const host = new URL(url).hostname;
        if (host === 'www.virustotal.com') return new Response('{}', { status: 401 });
        if (host === 'api.abuseipdb.com') return new Response(fixture('abuseipdb/whitelisted'), { status: 200 });
        if (host === 'otx.alienvault.com') return new Response(fixture('otx/ip-allowlisted'), { status: 200 });
        if (host === 'urlhaus-api.abuse.ch') return new Response('{"query_status":"no_results"}', { status: 200 });
        throw new Error(`unexpected host ${host}`);
      }),
    );

    const results = await lookupAll(ioc('8.8.8.8'), {
      keys: { virustotalApiKey: 'bad', abuseipdbApiKey: 'good', otxApiKey: 'good', urlhausApiKey: 'good' },
      retryBaseMs: 0,
    });

    expect(results.map((r) => [r.source, r.status, r.verdict])).toEqual([
      ['virustotal', 'auth_error', 'unknown'],
      ['abuseipdb', 'ok', 'clean'],
      ['otx', 'ok', 'clean'],
      ['urlhaus', 'not_found', 'unknown'],
    ]);
    expect(results[0].summary).toContain('VIRUSTOTAL_API_KEY');
  });

  it('with the real sources: a missing key is skipped without a network call', async () => {
    const fetchMock = vi.fn(async () => new Response(fixture('otx/domain-noisy-allowlisted'), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);

    const results = await lookupAll(ioc('example.com'), { keys: { otxApiKey: 'good' }, retryBaseMs: 0 });

    expect(results.map((r) => [r.source, r.status])).toEqual([
      ['virustotal', 'skipped'],
      ['abuseipdb', 'unsupported'],
      ['otx', 'ok'],
      ['urlhaus', 'skipped'],
    ]);
    expect(fetchMock).toHaveBeenCalledTimes(1); // only OTX was asked
  });
});

describe('lookupAll with a cache', async () => {
  const { createCache } = await import('../../src/services/cache.js');
  const { failedResult } = await import('../../src/sources/sourceResult.js');

  it('asks each source once, then serves the stored answer marked cached', async () => {
    const cache = createCache();
    const sources = [fakeSource('a', ['ipv4']), fakeSource('b', ['ipv4'])];
    const first = await lookupAll(ioc('8.8.8.8'), { sources, cache });
    expect(first.every((r) => r.cached === false)).toBe(true);

    const second = await lookupAll(ioc('8.8.8.8'), { sources, cache });
    expect(second.map((r) => r.cached)).toEqual([true, true]);
    expect(second.map((r) => r.latencyMs)).toEqual([0, 0]);
    expect(second[0].summary).toBe('a ok');
    expect(second[0].fetchedAt).toBe(first[0].fetchedAt); // shows how old the answer is
    for (const s of sources) expect(s.lookup).toHaveBeenCalledTimes(1);
  });

  it('treats a defanged and a plain IOC as the same entry', async () => {
    const cache = createCache();
    const sources = [fakeSource('a', ['ipv4'])];
    await lookupAll(ioc('8[.]8[.]8[.]8'), { sources, cache });
    await lookupAll(ioc('8.8.8.8'), { sources, cache });
    expect(sources[0].lookup).toHaveBeenCalledTimes(1);
  });

  it('caches not_found too, but never failures', async () => {
    const cache = createCache();
    const sources = [
      fakeSource('nf', ['ipv4'], async () => failedResult({ source: 'nf', status: 'not_found' })),
      fakeSource('slow', ['ipv4'], async () => failedResult({ source: 'slow', status: 'timeout' })),
      fakeSource('busy', ['ipv4'], async () => failedResult({ source: 'busy', status: 'rate_limited' })),
      fakeSource('bug', ['ipv4'], async () => { throw new Error('boom'); }),
    ];
    await lookupAll(ioc('8.8.8.8'), { sources, cache });
    const again = await lookupAll(ioc('8.8.8.8'), { sources, cache });
    expect(again.map((r) => r.cached)).toEqual([true, false, false, false]);
    expect(sources.map((s) => s.lookup.mock.calls.length)).toEqual([1, 2, 2, 2]);
  });

  it('only retries the source that failed last time', async () => {
    const cache = createCache();
    let otxDown = true;
    const sources = [
      fakeSource('vt', ['ipv4']),
      fakeSource('otx', ['ipv4'], async () =>
        otxDown ? failedResult({ source: 'otx', status: 'timeout' }) : okResult({ source: 'otx', verdict: 'clean', score: 0, summary: 'otx ok' })),
    ];
    await lookupAll(ioc('8.8.8.8'), { sources, cache });
    otxDown = false;
    const again = await lookupAll(ioc('8.8.8.8'), { sources, cache });
    expect(again.map((r) => [r.cached, r.status])).toEqual([[true, 'ok'], [false, 'ok']]);
    expect(sources[0].lookup).toHaveBeenCalledTimes(1);
  });

  it('keeps different IOCs and different sources apart', async () => {
    const cache = createCache();
    const sources = [fakeSource('a', ['ipv4']), fakeSource('b', ['ipv4'])];
    await lookupAll(ioc('8.8.8.8'), { sources, cache });
    await lookupAll(ioc('1.1.1.1'), { sources, cache });
    expect(cache.stats().size).toBe(4);
    expect(sources[0].lookup).toHaveBeenCalledTimes(2);
  });

  it('never stores the API key', async () => {
    const cache = createCache();
    const sources = [fakeSource('a', ['ipv4'])];
    await lookupAll(ioc('8.8.8.8'), { sources, cache, keys: { aKey: 'super-secret-key' } });
    expect(JSON.stringify(cache.get('a:ipv4:8.8.8.8'))).not.toContain('super-secret-key');
  });

  it('does not cache skipped private IPs or unsupported types', async () => {
    const cache = createCache();
    const sources = [fakeSource('a', ['domain'])];
    await lookupAll(ioc('10.0.0.5'), { sources, cache });
    await lookupAll(ioc('8.8.8.8'), { sources, cache });
    expect(cache.stats().size).toBe(0);
  });
});

describe('lookupAll with throttles', async () => {
  const { createThrottle } = await import('../../src/services/throttle.js');
  const { failedResult } = await import('../../src/sources/sourceResult.js');
  const { STATUS } = await import('../../src/lib/errors.js');

  const limited = (id, limits, impl) => ({ ...fakeSource(id, ['ipv4'], impl), limits });
  const keys = { vtKey: 'k', abKey: 'k' };

  it('keeps the free-tier limits (and our own for URLhaus) on the real sources', () => {
    expect(Object.fromEntries(SOURCES.map((s) => [s.id, s.limits ?? null]))).toEqual({
      virustotal: { perMinute: 4, perDay: 500 },
      abuseipdb: { perDay: 1000 },
      otx: null,
      urlhaus: { perMinute: 30 },
    });
  });

  it('answers rate_limited, without calling the source, when the wait is too long', async () => {
    const vt = limited('vt', { perMinute: 1 });
    const throttles = { vt: createThrottle({ perMinute: 1 }) };
    await lookupAll(ioc('8.8.8.8'), { sources: [vt], keys, throttles, maxWaitMs: 0 });
    const [second] = await lookupAll(ioc('1.1.1.1'), { sources: [vt], keys, throttles, maxWaitMs: 0 });
    expect(second).toMatchObject({ source: 'vt', status: STATUS.RATE_LIMITED, verdict: 'unknown' });
    expect(second.error).toMatchObject({ code: 'RATE_LIMITED', throttled: 'per_minute' });
    expect(second.error.retryAfterSec).toBeGreaterThan(0);
    expect(second.summary).toMatch(/^VT: our limit of 1 lookups a minute is used up\. Try again in \d+ seconds\.$/);
    expect(vt.lookup).toHaveBeenCalledTimes(1);
  });

  it('only the throttled source is held back; the others still answer', async () => {
    const vt = limited('vt', { perMinute: 1 });
    const ab = fakeSource('ab', ['ipv4']);
    const throttles = { vt: createThrottle({ perMinute: 1 }) };
    await lookupAll(ioc('8.8.8.8'), { sources: [vt, ab], keys, throttles, maxWaitMs: 0 });
    const results = await lookupAll(ioc('1.1.1.1'), { sources: [vt, ab], keys, throttles, maxWaitMs: 0 });
    expect(results.map((r) => r.status)).toEqual(['rate_limited', 'ok']);
  });

  it('says which source is waiting, and for how long', async () => {
    const vt = limited('vt', { perMinute: 1 });
    const throttles = { vt: createThrottle({ perMinute: 1, windowMs: 40 }) };
    const onWait = vi.fn();
    await lookupAll(ioc('8.8.8.8'), { sources: [vt], keys, throttles, onWait });
    const [second] = await lookupAll(ioc('1.1.1.1'), { sources: [vt], keys, throttles, onWait });
    expect(second.status).toBe('ok');
    expect(onWait).toHaveBeenCalledExactlyOnceWith(vt, expect.any(Number));
  });

  it('says when the daily limit resets', async () => {
    const vt = limited('vt', { perDay: 1 });
    const throttles = { vt: createThrottle({ perDay: 1 }) };
    await lookupAll(ioc('8.8.8.8'), { sources: [vt], keys, throttles });
    const [r] = await lookupAll(ioc('1.1.1.1'), { sources: [vt], keys, throttles });
    expect(r.summary).toBe("VT: today's limit of 1 lookups is used up. It resets at midnight UTC.");
  });

  it('pauses the source after a 429, using its Retry-After', async () => {
    const vt = limited('vt', { perMinute: 4 }, async () =>
      failedResult({ source: 'vt', status: STATUS.RATE_LIMITED, error: { code: 'RATE_LIMITED', message: 'x', retryAfterSec: 30 } }));
    const throttles = { vt: createThrottle({ perMinute: 4 }) };
    await lookupAll(ioc('8.8.8.8'), { sources: [vt], keys, throttles });
    expect(throttles.vt.status().pausedForSec).toBe(30);
    const [r] = await lookupAll(ioc('1.1.1.1'), { sources: [vt], keys, throttles, maxWaitMs: 0 });
    expect(r.error.throttled).toBe('paused');
    expect(vt.lookup).toHaveBeenCalledTimes(1);
  });

  it('pauses 60 s when a 429 gives no Retry-After', async () => {
    const vt = limited('vt', { perMinute: 4 }, async () =>
      failedResult({ source: 'vt', status: STATUS.RATE_LIMITED, error: { code: 'RATE_LIMITED', message: 'x', retryAfterSec: null } }));
    const throttles = { vt: createThrottle({ perMinute: 4 }) };
    await lookupAll(ioc('8.8.8.8'), { sources: [vt], keys, throttles });
    expect(throttles.vt.status().pausedForSec).toBe(60);
  });

  it('a cache hit does not use up a slot', async () => {
    const { createCache } = await import('../../src/services/cache.js');
    const vt = limited('vt', { perMinute: 1 });
    const throttles = { vt: createThrottle({ perMinute: 1 }) };
    const cache = createCache();
    await lookupAll(ioc('8.8.8.8'), { sources: [vt], keys, throttles, cache, maxWaitMs: 0 });
    const [again] = await lookupAll(ioc('8.8.8.8'), { sources: [vt], keys, throttles, cache, maxWaitMs: 0 });
    expect(again).toMatchObject({ status: 'ok', cached: true });
    expect(throttles.vt.status().usedLastMinute).toBe(1);
  });

  it('a source without an API key does not use up a slot', async () => {
    const vt = limited('vt', { perMinute: 1 });
    const throttles = { vt: createThrottle({ perMinute: 1 }) };
    await lookupAll(ioc('8.8.8.8'), { sources: [vt], keys: {}, throttles });
    expect(throttles.vt.status().usedLastMinute).toBe(0);
  });

  it('a throttled answer is not cached', async () => {
    const { createCache } = await import('../../src/services/cache.js');
    const vt = limited('vt', { perMinute: 1 });
    const throttles = { vt: createThrottle({ perMinute: 1 }) };
    const cache = createCache();
    await lookupAll(ioc('8.8.8.8'), { sources: [vt], keys, throttles, cache });
    await lookupAll(ioc('1.1.1.1'), { sources: [vt], keys, throttles, cache, maxWaitMs: 0 });
    expect(cache.get('vt:ipv4:1.1.1.1')).toBeUndefined();
  });
});
