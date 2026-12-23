import { describe, it, expect, vi } from 'vitest';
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
