import { describe, it, expect, vi } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { okResult } from '../../src/sources/sourceResult.js';
import { defang } from '../../src/ioc/defang.js';

/** Fake sources, so these tests never touch the network. */
function fakeSources({ vtImpl } = {}) {
  const make = (id, label, keyName, supports, impl) => ({
    id,
    label,
    keyName,
    supports,
    lookup: vi.fn(impl ?? (async () => okResult({ source: id, verdict: 'clean', score: 0, summary: `${label}: nothing found`, details: { malicious: 0 } }))),
  });
  return [
    make('virustotal', 'VirusTotal', 'virustotalApiKey', ['ipv4', 'domain', 'md5'], vtImpl),
    make('abuseipdb', 'AbuseIPDB', 'abuseipdbApiKey', ['ipv4']),
    make('otx', 'AlienVault OTX', 'otxApiKey', ['ipv4', 'domain', 'md5']),
  ];
}

const KEYS = { virustotalApiKey: 'vt-secret', abuseipdbApiKey: 'abuse-secret', otxApiKey: null };

function app(overrides = {}) {
  const sources = overrides.sources ?? fakeSources();
  return { sources, http: request(createApp({ keys: KEYS, sources, ...overrides })) };
}

describe('GET /api/health', () => {
  it('says which sources have a key, without revealing any key', async () => {
    const res = await app().http.get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      status: 'ok',
      sources: [
        { id: 'virustotal', label: 'VirusTotal', configured: true },
        { id: 'abuseipdb', label: 'AbuseIPDB', configured: true },
        { id: 'otx', label: 'AlienVault OTX', configured: false },
      ],
      cache: { size: 0, maxEntries: 5000, hits: 0, misses: 0 },
    });
    expect(res.text).not.toContain('secret');
  });
});

describe('POST /api/lookup', () => {
  it('returns a full LookupResult for a defanged IP', async () => {
    const { http, sources } = app();
    const res = await http.post('/api/lookup').send({ ioc: '8[.]8[.]8[.]8' });

    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/application\/json/);
    expect(res.body.ioc).toEqual({
      original: '8[.]8[.]8[.]8',
      value: '8.8.8.8',
      type: 'ipv4',
      defanged: '8[.]8[.]8[.]8',
      notes: ['Defanged notation was converted back to normal form.'],
      reservedRange: null,
    });
    expect(res.body).toMatchObject({ verdict: 'clean', riskScore: 0, confidence: 'high' });
    expect(res.body.sources.map((s) => s.source)).toEqual(['virustotal', 'abuseipdb', 'otx']);
    expect(Array.isArray(res.body.reasons)).toBe(true);
    expect(Number.isNaN(Date.parse(res.body.generatedAt))).toBe(false);
    // each source got its own key
    expect(sources[0].lookup.mock.calls[0][1].apiKey).toBe('vt-secret');
    expect(res.text).not.toContain('secret');
  });

  it('returns 200 with verdict unknown for a private IP, and sends it nowhere', async () => {
    const { http, sources } = app();
    const res = await http.post('/api/lookup').send({ ioc: '192.168.1.10' });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ verdict: 'unknown', riskScore: null, confidence: 'none' });
    expect(res.body.reasons[0]).toContain('never sent');
    for (const s of sources) expect(s.lookup).not.toHaveBeenCalled();
  });

  it('still answers 200 when a source crashes (partial result)', async () => {
    const sources = fakeSources({ vtImpl: async () => { throw new Error('boom'); } });
    const res = await app({ sources }).http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    expect(res.status).toBe(200);
    expect(res.body.sources[0]).toMatchObject({ source: 'virustotal', status: 'error' });
    expect(res.body.verdict).toBe('clean');
    expect(res.text).not.toContain('boom');
  });

  it('answers 422 when the text is not an IOC', async () => {
    const res = await app().http.post('/api/lookup').send({ ioc: 'not an indicator' });
    expect(res.status).toBe(422);
    expect(res.body.error.code).toBe('INVALID_IOC');
  });

  it.each([
    ['no body', undefined],
    ['missing ioc', {}],
    ['empty ioc', { ioc: '   ' }],
    ['ioc not a string', { ioc: 42 }],
    ['extra fields', { ioc: '8.8.8.8', admin: true }],
    ['ioc too long', { ioc: 'a'.repeat(2049) }],
  ])('answers 400 for %s', async (_, body) => {
    const req = app().http.post('/api/lookup');
    const res = body === undefined ? await req : await req.send(body);
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('INVALID_REQUEST');
  });

  it('answers 400 for broken JSON without echoing it back', async () => {
    const res = await app().http.post('/api/lookup').set('Content-Type', 'application/json').send('{"ioc": <script>');
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('INVALID_JSON');
    expect(res.text).not.toContain('<script>');
  });

  it('answers 413 for a body over 50 kB', async () => {
    const res = await app().http.post('/api/lookup').send({ ioc: 'x'.repeat(60 * 1024) });
    expect(res.status).toBe(413);
    expect(res.body.error.code).toBe('BODY_TOO_LARGE');
  });

  it('hides the details of a bug behind a generic 500', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const enrich = async () => { throw new Error('secret internal detail at C:\\path\\file.js'); };
    const res = await app({ enrich }).http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    expect(res.status).toBe(500);
    expect(res.body).toEqual({ error: { code: 'INTERNAL_ERROR', message: 'Something went wrong on our side.' } });
    expect(res.text).not.toContain('secret');
    spy.mockRestore();
  });
});

describe('general behaviour', () => {
  it('returns a JSON 404 for unknown endpoints', async () => {
    const res = await app().http.get('/api/nope');
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('NOT_FOUND');
  });

  it('does not send X-Powered-By', async () => {
    const res = await app().http.get('/api/health');
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  it('only accepts POST on /api/lookup', async () => {
    const res = await app().http.get('/api/lookup');
    expect(res.status).toBe(404);
  });
});

describe('defang (for display)', () => {
  it.each([
    ['https://evil.com/login', 'hxxps://evil[.]com/login'],
    ['http://1.2.3.4/x', 'hxxp://1[.]2[.]3[.]4/x'],
    ['example.com', 'example[.]com'],
    ['2001:db8::1', '2001:db8::1'],
    ['44d88612fea8a8f36de82e1278abb02f', '44d88612fea8a8f36de82e1278abb02f'],
  ])('%s -> %s', (input, expected) => {
    expect(defang(input)).toBe(expected);
  });
});

describe('security headers (helmet)', () => {
  it('sends a strict CSP that forbids framing, plus nosniff', async () => {
    const res = await app().http.get('/api/health');
    const csp = res.headers['content-security-policy'];
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
  });

  it('leaves out HSTS and upgrade-insecure-requests outside production', async () => {
    const res = await app({ production: false }).http.get('/api/health');
    expect(res.headers['strict-transport-security']).toBeUndefined();
    expect(res.headers['content-security-policy']).not.toContain('upgrade-insecure-requests');
  });

  it('turns on HSTS and upgrade-insecure-requests in production', async () => {
    const res = await app({ production: true }).http.get('/api/health');
    expect(res.headers['strict-transport-security']).toMatch(/max-age=\d+/);
    expect(res.headers['content-security-policy']).toContain('upgrade-insecure-requests');
  });

  it('sends the headers on errors too', async () => {
    const res = await app().http.get('/api/nope');
    expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'");
  });
});

describe('rate limit on /api/lookup', () => {
  it('answers 429 in our JSON shape once the limit is used up', async () => {
    // cache off, so every allowed request really reaches the sources
    const { http, sources } = app({ lookupRateLimit: 2, cache: null });
    for (let i = 0; i < 2; i += 1) {
      const ok = await http.post('/api/lookup').send({ ioc: '8.8.8.8' });
      expect(ok.status).toBe(200);
      expect(ok.headers.ratelimit).toBeDefined();
      expect(ok.headers['ratelimit-policy']).toBeDefined();
    }
    const res = await http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('RATE_LIMITED');
    expect(res.body.error.retryAfterSec).toBeGreaterThan(0);
    expect(Number(res.headers['retry-after'])).toBe(res.body.error.retryAfterSec);
    expect(res.headers['x-ratelimit-limit']).toBeUndefined();
    // the blocked request never reached the sources
    expect(sources[0].lookup).toHaveBeenCalledTimes(2);
  });

  it('also counts bad requests, so junk cannot flood it either', async () => {
    const { http } = app({ lookupRateLimit: 1 });
    expect((await http.post('/api/lookup').send({})).status).toBe(400);
    expect((await http.post('/api/lookup').send({ ioc: '8.8.8.8' })).status).toBe(429);
  });

  it('does not limit /api/health', async () => {
    const { http } = app({ lookupRateLimit: 1 });
    for (let i = 0; i < 3; i += 1) expect((await http.get('/api/health')).status).toBe(200);
  });

  it('defaults to 30 lookups per minute', async () => {
    const res = await app().http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    expect(res.headers['ratelimit-policy']).toContain('q=30');
  });
});

describe('cache', () => {
  it('serves the second lookup of the same IOC from the cache', async () => {
    const { http, sources } = app();
    const first = await http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    expect(first.body.sources.map((s) => s.cached)).toEqual([false, false, false]);

    const second = await http.post('/api/lookup').send({ ioc: '8[.]8[.]8[.]8' });
    expect(second.status).toBe(200);
    expect(second.body.sources.map((s) => s.cached)).toEqual([true, true, true]);
    expect(second.body.verdict).toBe(first.body.verdict);
    for (const s of sources) expect(s.lookup).toHaveBeenCalledTimes(1);
  });

  it('shows cache numbers, but never the IOCs, on /api/health', async () => {
    const { http } = app();
    await http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    await http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    const res = await http.get('/api/health');
    expect(res.body.cache).toEqual({ size: 3, maxEntries: 5000, hits: 3, misses: 3 });
    expect(res.text).not.toContain('8.8.8.8');
  });

  it('can be turned off with cache: null', async () => {
    const { http, sources } = app({ cache: null });
    await http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    await http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    expect(sources[0].lookup).toHaveBeenCalledTimes(2);
    expect((await http.get('/api/health')).body.cache).toBeNull();
  });

  it('two apps do not share a cache', async () => {
    const sources = fakeSources();
    await app({ sources }).http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    await app({ sources }).http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    expect(sources[0].lookup).toHaveBeenCalledTimes(2);
  });
});

describe('throttling', () => {
  /** Fake sources with the real free-tier limits on VirusTotal and AbuseIPDB. */
  function limitedSources() {
    const [vt, ab, otx] = fakeSources();
    return [{ ...vt, limits: { perMinute: 4, perDay: 500 } }, { ...ab, limits: { perDay: 1000 } }, otx];
  }

  it('the 5th lookup in a minute gets a clear VirusTotal rate_limited answer instead of hanging', async () => {
    const sources = limitedSources();
    const { http } = app({ sources, maxWaitMs: 0 });
    for (const ip of ['1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4']) {
      const r = await http.post('/api/lookup').send({ ioc: ip });
      expect(r.body.sources[0].status).toBe('ok');
    }
    const res = await http.post('/api/lookup').send({ ioc: '5.5.5.5' });
    expect(res.status).toBe(200);
    expect(res.body.sources[0]).toMatchObject({ source: 'virustotal', status: 'rate_limited' });
    expect(res.body.sources[0].summary).toContain('our limit of 4 lookups a minute is used up');
    expect(res.body.sources[1].status).toBe('ok'); // AbuseIPDB still answered
    expect(sources[0].lookup).toHaveBeenCalledTimes(4);
  });

  it('GET /api/sources/status shows limits and use, never keys or IOCs', async () => {
    const { http } = app({ sources: limitedSources() });
    await http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    const res = await http.get('/api/sources/status');
    expect(res.status).toBe(200);
    expect(res.body.sources).toEqual([
      { id: 'virustotal', label: 'VirusTotal', configured: true,
        throttle: { perMinute: 4, perDay: 500, usedLastMinute: 1, waiting: 0, usedToday: 1, pausedForSec: 0 } },
      { id: 'abuseipdb', label: 'AbuseIPDB', configured: true,
        throttle: { perMinute: null, perDay: 1000, usedLastMinute: 1, waiting: 0, usedToday: 1, pausedForSec: 0 } },
      { id: 'otx', label: 'AlienVault OTX', configured: false, throttle: null },
    ]);
    expect(res.text).not.toContain('secret');
    expect(res.text).not.toContain('8.8.8.8');
  });

  it('the app builds throttles from the real SOURCES by default', async () => {
    const res = await request(createApp({ keys: {} })).get('/api/sources/status');
    expect(res.body.sources.map((s) => s.throttle?.perMinute ?? null)).toEqual([4, null, null, 30]);
  });

  it('single lookups wait at most 10 seconds by default', async () => {
    const { LOOKUP_MAX_WAIT_MS } = await import('../../src/routes/lookup.js');
    expect(LOOKUP_MAX_WAIT_MS).toBe(10_000);
  });
});

describe('bulk jobs', () => {
  /** Poll GET /api/jobs/:id until the job is done, like the web page will. */
  async function waitForJob(http, jobId) {
    for (let i = 0; i < 50; i += 1) {
      const res = await http.get(`/api/jobs/${jobId}`);
      if (res.body.status === 'done') return res;
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    throw new Error('job did not finish');
  }

  it('starts a job (202), then polling returns every result in the pasted order', async () => {
    const { http } = app();
    const res = await http.post('/api/jobs').send({ input: '8[.]8[.]8[.]8\nnot-an-ioc, 8.8.8.8\nevil.com' });

    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ status: 'running', total: 3, invalid: 1, duplicatesRemoved: 1 });
    expect(typeof res.body.estimatedSeconds).toBe('number');
    expect(res.headers.location).toBe(`/api/jobs/${res.body.jobId}`);

    const done = await waitForJob(http, res.body.jobId);
    expect(done.status).toBe(200);
    expect(done.headers['cache-control']).toBe('no-store');
    expect(done.body.items.map((i) => [i.input, i.status])).toEqual([
      ['8[.]8[.]8[.]8', 'done'],
      ['not-an-ioc', 'invalid'],
      ['evil.com', 'done'],
    ]);
    // each result has the same shape as POST /api/lookup
    expect(done.body.items[0].result).toMatchObject({ ioc: { value: '8.8.8.8', type: 'ipv4' }, verdict: 'clean' });
    expect(done.text).not.toContain('secret');
  });

  it('shares the cache with single lookups', async () => {
    const { http, sources } = app();
    const res = await http.post('/api/jobs').send({ input: '8.8.8.8' });
    await waitForJob(http, res.body.jobId);

    const single = await http.post('/api/lookup').send({ ioc: '8.8.8.8' });
    expect(single.body.sources.map((s) => s.cached)).toEqual([true, true, true]);
    expect(sources[0].lookup).toHaveBeenCalledTimes(1);
  });

  it('estimates a minute per 4 VirusTotal lookups', async () => {
    const [vt, ab, otx] = fakeSources();
    const { http } = app({ sources: [{ ...vt, limits: { perMinute: 4 } }, ab, otx] });
    const hashes = Array.from({ length: 9 }, (_, i) => String(i).repeat(32)).join('\n');
    const res = await http.post('/api/jobs').send({ input: hashes });
    expect(res.body.estimatedSeconds).toBe(180);
  });

  it('answers 400 for a wrong body or more than 50 IOCs', async () => {
    const { http } = app();
    expect((await http.post('/api/jobs').send({ ioc: '8.8.8.8' })).status).toBe(400);
    expect((await http.post('/api/jobs').send({ input: '   ' })).status).toBe(400);

    const many = Array.from({ length: 51 }, (_, i) => `8.8.8.${i}`).join('\n');
    const res = await http.post('/api/jobs').send({ input: many });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('TOO_MANY_IOCS');
  });

  it('answers 422 when no entry is an IOC', async () => {
    const res = await app().http.post('/api/jobs').send({ input: 'hello world' });
    expect(res.status).toBe(422);
    expect(res.body.error.code).toBe('NO_VALID_IOCS');
  });

  it('answers 429 with Retry-After when 3 jobs are already running', async () => {
    // A VirusTotal that never answers keeps the jobs running.
    const { http } = app({ sources: fakeSources({ vtImpl: () => new Promise(() => {}) }) });
    for (let i = 0; i < 3; i += 1) expect((await http.post('/api/jobs').send({ input: '8.8.8.8' })).status).toBe(202);

    const res = await http.post('/api/jobs').send({ input: '8.8.8.8' });
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('30');
    expect(res.body.error).toMatchObject({ code: 'TOO_MANY_JOBS', retryAfterSec: 30 });
  });

  it('answers 404 in our JSON shape for an unknown job', async () => {
    const res = await app().http.get('/api/jobs/00000000-0000-4000-8000-000000000000');
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('JOB_NOT_FOUND');
  });

  it('exports a job as a safe CSV download', async () => {
    const { http } = app();
    const res = await http.post('/api/jobs').send({ input: '8.8.8.8\n=1+1' });
    await waitForJob(http, res.body.jobId);

    const csv = await http.get(`/api/jobs/${res.body.jobId}/export.csv`).buffer(true).parse((r, cb) => {
      let text = '';
      r.setEncoding('utf8');
      r.on('data', (chunk) => (text += chunk));
      r.on('end', () => cb(null, text));
    });
    expect(csv.status).toBe(200);
    expect(csv.headers['content-type']).toBe('text/csv; charset=utf-8');
    expect(csv.headers['content-disposition']).toBe(`attachment; filename="ioc-job-${res.body.jobId.slice(0, 8)}.csv"`);
    expect(csv.headers['cache-control']).toBe('no-store');

    const lines = csv.body.replace(/^\uFEFF/, '').trimEnd().split('\r\n');
    expect(lines[0]).toBe(
      '"input","ioc","ioc_defanged","type","row_status","verdict","risk_score","confidence",' +
        '"virustotal_status","virustotal_score","abuseipdb_status","abuseipdb_score","otx_status","otx_score",' +
        '"reasons","error","checked_at"',
    );
    expect(lines[1]).toMatch(/^"8\.8\.8\.8","8\.8\.8\.8","8\[\.\]8\[\.\]8\[\.\]8","ipv4","done","clean","0","high",/);
    expect(lines[2].startsWith(`"'=1+1",`)).toBe(true);
    expect(csv.body).not.toContain('secret');
  });

  it('answers 404 in JSON for the CSV of an unknown job', async () => {
    const res = await app().http.get('/api/jobs/00000000-0000-4000-8000-000000000000/export.csv');
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('JOB_NOT_FOUND');
  });

  it('limits starting jobs to 5 a minute per IP, but never limits polling', async () => {
    const { http } = app({ jobsRateLimit: 2 });
    const first = await http.post('/api/jobs').send({ input: '8.8.8.8' });
    await http.post('/api/jobs').send({ input: '1.1.1.1' });
    const third = await http.post('/api/jobs').send({ input: '9.9.9.9' });
    expect(third.status).toBe(429);
    expect(third.body.error.code).toBe('RATE_LIMITED');

    for (let i = 0; i < 5; i += 1) expect((await http.get(`/api/jobs/${first.body.jobId}`)).status).toBe(200);
    expect((await app().http.post('/api/jobs').send({ input: '8.8.8.8' })).headers['ratelimit-policy']).toContain('q=5');
  });
});

describe('POST /api/detect', () => {
  it('refangs and detects, says which sources a lookup would ask, and calls none of them', async () => {
    const { http, sources } = app();
    const res = await http.post('/api/detect').send({ ioc: '8[.]8[.]8[.]8' });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      valid: true,
      original: '8[.]8[.]8[.]8',
      type: 'ipv4',
      value: '8.8.8.8',
      defanged: '8[.]8[.]8[.]8',
      notes: ['Defanged notation was converted back to normal form.'],
      reservedRange: null,
      sources: [
        { id: 'virustotal', label: 'VirusTotal' },
        { id: 'abuseipdb', label: 'AbuseIPDB' },
        { id: 'otx', label: 'AlienVault OTX' },
      ],
    });
    for (const s of sources) expect(s.lookup).not.toHaveBeenCalled();
    expect((await http.get('/api/health')).body.cache.misses).toBe(0);
  });

  it('only lists the sources that support the type', async () => {
    const res = await app().http.post('/api/detect').send({ ioc: 'evil.com' });
    expect(res.body.sources.map((s) => s.id)).toEqual(['virustotal', 'otx']);
  });

  it('shows the host of a URL', async () => {
    const res = await app().http.post('/api/detect').send({ ioc: 'hxxps://evil[.]com/login' });
    expect(res.body).toMatchObject({ valid: true, type: 'url', value: 'https://evil.com/login', host: 'evil.com', hostType: 'domain' });
  });

  it('lists no sources for a private IP, because it is never sent', async () => {
    const res = await app().http.post('/api/detect').send({ ioc: '10.0.0.1' });
    expect(res.body).toMatchObject({ valid: true, type: 'ipv4', sources: [] });
    expect(res.body.reservedRange).toBeTruthy();
  });

  it('answers 200 with valid: false for text that is not an IOC', async () => {
    const res = await app().http.post('/api/detect').send({ ioc: 'hello' });
    expect(res.status).toBe(200);
    expect(res.body.valid).toBe(false);
    expect(typeof res.body.reason).toBe('string');
    expect(res.body).not.toHaveProperty('type');
  });

  it('answers 400 for a wrong body', async () => {
    const { http } = app();
    expect((await http.post('/api/detect').send({ input: 'x' })).status).toBe(400);
    expect((await http.post('/api/detect').send({ ioc: 'a'.repeat(2049) })).status).toBe(400);
  });

  it('is rate limited, by default to 120 a minute', async () => {
    const { http } = app({ detectRateLimit: 1 });
    await http.post('/api/detect').send({ ioc: '8.8.8.8' });
    const res = await http.post('/api/detect').send({ ioc: '8.8.8.8' });
    expect(res.status).toBe(429);
    expect((await app().http.post('/api/detect').send({ ioc: '8.8.8.8' })).headers['ratelimit-policy']).toContain('q=120');
  });
});

describe('serving the built web page', () => {
  function builtPage() {
    const dir = mkdtempSync(path.join(tmpdir(), 'ioc-client-'));
    writeFileSync(path.join(dir, 'index.html'), '<!doctype html><title>IOC Enrichment Tool</title>');
    writeFileSync(path.join(dir, 'app.js'), 'console.log(1)');
    return dir;
  }

  it('serves index.html and its files, with the security headers', async () => {
    const { http } = app({ clientDir: builtPage() });
    const page = await http.get('/');
    expect(page.status).toBe(200);
    expect(page.headers['content-type']).toMatch(/text\/html/);
    expect(page.text).toContain('IOC Enrichment Tool');
    expect(page.headers['content-security-policy']).toContain("default-src 'self'");
    expect((await http.get('/app.js')).headers['content-type']).toMatch(/javascript/);
  });

  it('answers any other page address with the page, but /api stays JSON', async () => {
    const { http } = app({ clientDir: builtPage() });
    expect((await http.get('/some/page')).text).toContain('IOC Enrichment Tool');
    const api = await http.get('/api/nope');
    expect(api.status).toBe(404);
    expect(api.headers['content-type']).toMatch(/application\/json/);
    expect((await http.post('/api/lookup').send({ ioc: '8.8.8.8' })).status).toBe(200);
  });

  it('serves no page when the folder has not been built', async () => {
    const { http } = app({ clientDir: path.join(tmpdir(), 'does-not-exist-ioc') });
    expect((await http.get('/')).status).toBe(404);
  });
});
