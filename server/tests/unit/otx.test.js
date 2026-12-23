import { describe, it, expect, vi, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { detectIoc } from '../../src/ioc/detect.js';
import { lookup, normalizeOtx, describePulses, apiUrl, webLink, otxSection } from '../../src/sources/otx.js';

const fixture = (name) =>
  JSON.parse(readFileSync(new URL(`../fixtures/otx/${name}.json`, import.meta.url), 'utf8'));

const ioc = (input) => {
  const r = detectIoc(input);
  if (!r.valid) throw new Error(`test IOC is invalid: ${input}`);
  return r;
};

const OPTS = { apiKey: 'otx-test-key', retryBaseMs: 0 };
const API = 'https://otx.alienvault.com/api/v1/indicators';

const SOURCE_RESULT_KEYS = [
  'source', 'status', 'verdict', 'score', 'summary', 'details',
  'link', 'cached', 'latencyMs', 'fetchedAt', 'error',
].sort();

function stubFetch(status, body = {}) {
  const fn = vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status }));
  vi.stubGlobal('fetch', fn);
  return fn;
}

afterEach(() => vi.unstubAllGlobals());

describe('otxSection / apiUrl / webLink', () => {
  it.each([
    ['8.8.8.8', 'IPv4', `${API}/IPv4/8.8.8.8/general`, 'https://otx.alienvault.com/indicator/ip/8.8.8.8'],
    ['2001:4860:4860::8888', 'IPv6', `${API}/IPv6/2001%3A4860%3A4860%3A%3A8888/general`, 'https://otx.alienvault.com/indicator/ip/2001%3A4860%3A4860%3A%3A8888'],
    ['example.com', 'domain', `${API}/domain/example.com/general`, 'https://otx.alienvault.com/indicator/domain/example.com'],
    ['www.example.com', 'hostname', `${API}/hostname/www.example.com/general`, 'https://otx.alienvault.com/indicator/hostname/www.example.com'],
    ['https://example.com/', 'url', `${API}/url/https%3A%2F%2Fexample.com%2F/general`, 'https://otx.alienvault.com/indicator/url/https%3A%2F%2Fexample.com%2F'],
    ['44d88612fea8a8f36de82e1278abb02f', 'file', `${API}/file/44d88612fea8a8f36de82e1278abb02f/general`, 'https://otx.alienvault.com/indicator/file/44d88612fea8a8f36de82e1278abb02f'],
  ])('%s -> section %s', (input, section, api, web) => {
    expect(otxSection(ioc(input))).toBe(section);
    expect(apiUrl(ioc(input))).toBe(api);
    expect(webLink(ioc(input))).toBe(web);
  });

  it('keeps a URL with path tricks inside one encoded path segment', () => {
    const path = new URL(apiUrl(ioc('https://evil.test/../../x?a=1#f'))).pathname;
    expect(path.split('/')).toHaveLength(7); // '', api, v1, indicators, url, <value>, general
    expect(path.endsWith('/general')).toBe(true);
  });
});

describe('describePulses', () => {
  it.each([
    [1, 'suspicious', 30, 'Referenced in 1 pulse'],
    [2, 'suspicious', 30, 'Referenced in 2 pulses'],
    [3, 'malicious', 60, 'Referenced in 3 pulses'],
    [9, 'malicious', 60, 'Referenced in 9 pulses'],
    [10, 'malicious', 80, 'Referenced in 10 pulses'],
    [50, 'malicious', 80, 'Referenced in 50+ pulses'],
  ])('%i pulses -> %s (%i)', (pulseCount, verdict, score, summary) => {
    expect(describePulses({ pulseCount, allowListed: false, allowListReasons: [] })).toEqual({ verdict, score, summary });
  });

  it('has no opinion when there are no pulses (no data is not clean)', () => {
    expect(describePulses({ pulseCount: 0, allowListed: false, allowListReasons: [] })).toEqual({
      verdict: 'unknown',
      score: null,
      summary: 'Not in any OTX threat pulse',
    });
  });

  it('lets the allow-list win over a noisy pulse count', () => {
    expect(describePulses({ pulseCount: 50, allowListed: true, allowListReasons: ['Whitelisted domain'] })).toEqual({
      verdict: 'clean',
      score: 0,
      summary: 'In 50+ pulses, but allow-listed by OTX (Whitelisted domain)',
    });
  });
});

describe('normalizeOtx', () => {
  it('reads an allow-listed IP as clean, with network facts', () => {
    const r = normalizeOtx(fixture('ip-allowlisted'), { ioc: ioc('8.8.8.8'), latencyMs: 900 });
    expect(Object.keys(r).sort()).toEqual(SOURCE_RESULT_KEYS);
    expect(r).toMatchObject({
      source: 'otx',
      status: 'ok',
      verdict: 'clean',
      score: 0,
      summary: 'Allow-listed by OTX (Known False Positive)',
      link: 'https://otx.alienvault.com/indicator/ip/8.8.8.8',
      latencyMs: 900,
      error: null,
    });
    expect(r.details).toMatchObject({
      pulseCount: 0,
      allowListed: true,
      allowListReasons: ['Known False Positive', 'Whitelisted IP'],
      country: 'United States of America',
      asn: 'AS15169 google llc',
    });
  });

  it('does not call a popular, allow-listed domain malicious just because of pulse noise', () => {
    const r = normalizeOtx(fixture('domain-noisy-allowlisted'), { ioc: ioc('example.com') });
    expect(r).toMatchObject({ verdict: 'clean', score: 0 });
    expect(r.details.pulseCount).toBe(50);
    expect(r.details.popularity).toEqual(['Akamai rank: #1608', 'Whitelisted domain example.com']);
  });

  it('does not treat popularity alone as an allow-list', () => {
    const r = normalizeOtx(fixture('file-popular-not-allowlisted'), { ioc: ioc('3395856ce81f2b7382dee72602f798b642f14140') });
    expect(r).toMatchObject({ verdict: 'suspicious', score: 30, summary: 'Referenced in 1 pulse' });
    expect(r.details.allowListed).toBe(false);
    expect(r.details.popularity).toEqual(['Akamai rank: #20']);
  });

  it('collects malware families, ATT&CK IDs and adversaries from pulses', () => {
    const r = normalizeOtx(fixture('hostname-malicious'), { ioc: ioc('cdn.bad-example.test') });
    expect(r).toMatchObject({ verdict: 'malicious', score: 60, summary: 'Referenced in 8 pulses' });
    expect(r.details.malwareFamilies).toEqual(['Emotet', 'Qakbot']);
    expect(r.details.attackIds).toEqual(['T1071.001', 'T1059']); // 'not-an-id' dropped
    expect(r.details.adversaries).toEqual(['TA542']);
    expect(r.details.topPulses[0]).toEqual({
      name: 'Emotet C2 infrastructure',
      created: '2026-11-14T07:25:50.524000',
      tags: ['emotet', 'c2', 'botnet', 'loader', 'malspam'], // at most 5
      link: 'https://otx.alienvault.com/pulse/6916d97edb28b2616ffac3ab',
    });
  });

  it('builds pulse links only from well-formed pulse IDs', () => {
    const r = normalizeOtx(fixture('file-popular-not-allowlisted'), { ioc: ioc('3395856ce81f2b7382dee72602f798b642f14140') });
    expect(r.details.topPulses[0].link).toBeNull();
  });

  it('returns unknown when no pulse mentions it', () => {
    const r = normalizeOtx(fixture('url-none'), { ioc: ioc('https://quiet-site.test/page') });
    expect(r).toMatchObject({ status: 'ok', verdict: 'unknown', score: null, summary: 'Not in any OTX threat pulse' });
  });

  it('treats pulse text as untrusted: long strings are cut, wrong types dropped', () => {
    const body = fixture('hostname-malicious');
    body.pulse_info.pulses[0].name = 'x'.repeat(5000);
    body.pulse_info.pulses[0].tags = ['ok', 42, null, { evil: true }];
    body.pulse_info.pulses.push(null, 'not a pulse');
    const r = normalizeOtx(body, { ioc: ioc('cdn.bad-example.test') });
    expect(r.details.topPulses[0].name).toHaveLength(120);
    expect(r.details.topPulses[0].tags).toEqual(['ok']);
    expect(r.details.topPulses).toHaveLength(2);
  });

  it.each([null, {}, { pulse_info: {} }, { pulse_info: { count: '3' } }, { pulse_info: { count: -1 } }])(
    'reports an unexpected format (%j)',
    (body) => {
      const r = normalizeOtx(body, { ioc: ioc('8.8.8.8') });
      expect(r).toMatchObject({ status: 'error', verdict: 'unknown' });
      expect(r.error.code).toBe('BAD_RESPONSE');
    },
  );
});

describe('lookup', () => {
  it('sends a GET with the key in the X-OTX-API-KEY header, never in the URL', async () => {
    const fetchMock = stubFetch(200, fixture('ip-allowlisted'));
    const r = await lookup(ioc('8.8.8.8'), OPTS);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe(`${API}/IPv4/8.8.8.8/general`);
    expect(String(url)).not.toContain('otx-test-key');
    expect(init.method ?? 'GET').toBe('GET');
    expect(init.headers['X-OTX-API-KEY']).toBe('otx-test-key');
    expect(r).toMatchObject({ status: 'ok', verdict: 'clean' });
  });

  it('turns 404 into not_found (unknown, not clean)', async () => {
    stubFetch(404);
    const r = await lookup(ioc('example.com'), OPTS);
    expect(r).toMatchObject({ status: 'not_found', verdict: 'unknown', score: null, error: null });
  });

  it.each(['192.168.1.10', 'http://10.0.0.5/admin', '::1'])('never sends the private address %s', async (input) => {
    const fetchMock = stubFetch(200, {});
    const r = await lookup(ioc(input), OPTS);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.status).toBe('skipped');
    expect(r.error.code).toBe('PRIVATE_ADDRESS');
  });

  it('skips without calling the API when no key is set', async () => {
    const fetchMock = stubFetch(200, {});
    const r = await lookup(ioc('8.8.8.8'), { apiKey: null });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.error.code).toBe('NO_API_KEY');
    expect(r.summary).toContain('OTX_API_KEY');
  });

  it('rejects an IOC type it does not support', async () => {
    const fetchMock = stubFetch(200, {});
    const r = await lookup({ type: 'email', value: 'a@b.c', reservedRange: null }, OPTS);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.status).toBe('unsupported');
  });

  it('passes an auth error through safely', async () => {
    stubFetch(403, { detail: 'Authentication failed for otx-test-key' });
    const r = await lookup(ioc('8.8.8.8'), OPTS);
    expect(r).toMatchObject({ status: 'auth_error', verdict: 'unknown' });
    expect(JSON.stringify(r)).not.toContain('otx-test-key');
  });
});
