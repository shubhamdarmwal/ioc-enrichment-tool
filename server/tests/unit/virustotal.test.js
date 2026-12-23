import { describe, it, expect, vi, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { detectIoc } from '../../src/ioc/detect.js';
import {
  lookup,
  normalizeVirusTotal,
  describeStats,
  apiUrl,
  guiLink,
  urlId,
} from '../../src/sources/virustotal.js';

const fixture = (name) =>
  JSON.parse(readFileSync(new URL(`../fixtures/virustotal/${name}.json`, import.meta.url), 'utf8'));

const ioc = (input) => {
  const r = detectIoc(input);
  if (!r.valid) throw new Error(`test IOC is invalid: ${input}`);
  return r;
};

const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';
const EICAR_MD5 = '44d88612fea8a8f36de82e1278abb02f';
const OPTS = { apiKey: 'vt-test-key', retryBaseMs: 0 };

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

describe('apiUrl / guiLink / urlId', () => {
  it.each([
    ['8.8.8.8', 'https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8', 'https://www.virustotal.com/gui/ip-address/8.8.8.8'],
    ['2001:4860:4860::8888', 'https://www.virustotal.com/api/v3/ip_addresses/2001%3A4860%3A4860%3A%3A8888', 'https://www.virustotal.com/gui/ip-address/2001%3A4860%3A4860%3A%3A8888'],
    ['example.com', 'https://www.virustotal.com/api/v3/domains/example.com', 'https://www.virustotal.com/gui/domain/example.com'],
    [EICAR_MD5, `https://www.virustotal.com/api/v3/files/${EICAR_MD5}`, `https://www.virustotal.com/gui/file/${EICAR_MD5}`],
  ])('builds the addresses for %s', (input, api, gui) => {
    expect(apiUrl(ioc(input))).toBe(api);
    expect(guiLink(ioc(input))).toBe(gui);
  });

  it('uses the base64url ID (no padding) for URL lookups', () => {
    expect(urlId('https://example.com/')).toBe('aHR0cHM6Ly9leGFtcGxlLmNvbS8');
    expect(apiUrl(ioc('https://example.com/'))).toBe('https://www.virustotal.com/api/v3/urls/aHR0cHM6Ly9leGFtcGxlLmNvbS8');
  });

  it('keeps a URL with path tricks inside one encoded path segment', () => {
    const url = apiUrl(ioc('https://evil.test/../../files/x?a=1#frag'));
    const path = new URL(url).pathname;
    expect(path.startsWith('/api/v3/urls/')).toBe(true);
    expect(path.split('/')).toHaveLength(5); // '', 'api', 'v3', 'urls', '<id>'
  });

  it('links URLs by VirusTotal ID only when it is a real SHA-256, else to a search', () => {
    const u = ioc('https://example.com/');
    expect(guiLink(u, 'a'.repeat(64))).toBe(`https://www.virustotal.com/gui/url/${'a'.repeat(64)}`);
    expect(guiLink(u, 'javascript:alert(1)')).toBe('https://www.virustotal.com/gui/search/https%3A%2F%2Fexample.com%2F');
    expect(guiLink(u)).toBe('https://www.virustotal.com/gui/search/https%3A%2F%2Fexample.com%2F');
  });
});

describe('describeStats', () => {
  it.each([
    [0, 0, 94, 'clean', 0, '0/94 engines: malicious'],
    [0, 3, 94, 'clean', 20, '0/94 engines: malicious, 3 suspicious'],
    [1, 0, 94, 'suspicious', 40, '1/94 engines: malicious'],
    [2, 0, 94, 'suspicious', 40, '2/94 engines: malicious'],
    [3, 0, 94, 'malicious', 70, '3/94 engines: malicious'],
    [9, 0, 94, 'malicious', 70, '9/94 engines: malicious'],
    [10, 0, 94, 'malicious', 95, '10/94 engines: malicious'],
    [62, 0, 71, 'malicious', 95, '62/71 engines: malicious'],
  ])('%i malicious + %i suspicious of %i -> %s (%i)', (malicious, suspicious, totalEngines, verdict, score, summary) => {
    expect(describeStats({ malicious, suspicious, totalEngines })).toEqual({ verdict, score, summary });
  });

  it('has no opinion when no engine has analysed it yet', () => {
    expect(describeStats({ malicious: 0, suspicious: 0, totalEngines: 0 })).toMatchObject({
      verdict: 'unknown',
      score: null,
    });
  });
});

describe('normalizeVirusTotal', () => {
  it('flags the EICAR test file as malicious', () => {
    const r = normalizeVirusTotal(fixture('file-eicar'), { ioc: ioc(EICAR_SHA256), latencyMs: 300 });
    expect(Object.keys(r).sort()).toEqual(SOURCE_RESULT_KEYS);
    expect(r).toMatchObject({
      source: 'virustotal',
      status: 'ok',
      verdict: 'malicious',
      score: 95,
      summary: '62/71 engines: malicious',
      link: `https://www.virustotal.com/gui/file/${EICAR_SHA256}`,
      latencyMs: 300,
      error: null,
    });
    expect(r.details).toMatchObject({
      malicious: 62,
      undetected: 9,
      timeout: 1,
      totalEngines: 71,
      name: 'eicar.com',
      fileType: 'DOS COM',
      size: 68,
      threatLabel: 'virus.eicar/test',
      sha256: EICAR_SHA256,
      lastAnalysisAt: '2025-12-23T08:53:20.000Z',
    });
  });

  it('reads a clean IP with its network owner', () => {
    const r = normalizeVirusTotal(fixture('ip-clean'), { ioc: ioc('8.8.8.8') });
    expect(r).toMatchObject({ verdict: 'clean', score: 0, summary: '0/94 engines: malicious' });
    expect(r.details).toMatchObject({ asOwner: 'GOOGLE', asn: 15169, country: 'US', reputation: 512 });
  });

  it('reads a suspicious domain with unique categories', () => {
    const r = normalizeVirusTotal(fixture('domain-suspicious'), { ioc: ioc('login-example.test') });
    expect(r).toMatchObject({ verdict: 'suspicious', score: 40, summary: '2/94 engines: malicious, 1 suspicious' });
    expect(r.details.categories).toEqual(['phishing', 'newly registered websites']);
    expect(r.details.registrar).toBe('Example Registrar, Inc.');
  });

  it('links a URL by the SHA-256 ID from the response', () => {
    const body = fixture('url-known');
    const r = normalizeVirusTotal(body, { ioc: ioc('https://example.com/') });
    expect(r.link).toBe(`https://www.virustotal.com/gui/url/${body.data.id}`);
    expect(r.details).toMatchObject({ title: 'Example Domain', finalUrl: 'https://example.com/' });
  });

  it('returns unknown for an item that is known but not analysed', () => {
    const r = normalizeVirusTotal(fixture('not-analysed'), { ioc: ioc('fresh-domain.test') });
    expect(r).toMatchObject({ status: 'ok', verdict: 'unknown', score: null });
  });

  it('treats response data as untrusted: wrong types are dropped, long text is cut', () => {
    const body = fixture('file-eicar');
    body.data.attributes.meaningful_name = 'x'.repeat(5000);
    body.data.attributes.size = '68';
    body.data.attributes.last_analysis_stats.malicious = -5;
    body.data.attributes.sha256 = '<script>';
    const r = normalizeVirusTotal(body, { ioc: ioc(EICAR_SHA256) });
    expect(r.details.name).toHaveLength(200);
    expect(r.details.size).toBeNull();
    expect(r.details.malicious).toBe(0);
    expect(r.details.sha256).toBeNull();
  });

  it.each([null, {}, { data: {} }, { data: { attributes: {} } }])('reports an unexpected format (%j)', (body) => {
    const r = normalizeVirusTotal(body, { ioc: ioc('8.8.8.8') });
    expect(r).toMatchObject({ status: 'error', verdict: 'unknown' });
    expect(r.error.code).toBe('BAD_RESPONSE');
  });
});

describe('lookup', () => {
  it('sends a GET with the key in the x-apikey header, never in the URL', async () => {
    const fetchMock = stubFetch(200, fixture('ip-clean'));
    const r = await lookup(ioc('8.8.8.8'), OPTS);

    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe('https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8');
    expect(String(url)).not.toContain('vt-test-key');
    expect(init.method ?? 'GET').toBe('GET'); // read-only: we never submit scans
    expect(init.headers['x-apikey']).toBe('vt-test-key');
    expect(r).toMatchObject({ status: 'ok', verdict: 'clean' });
  });

  it.each([
    [EICAR_MD5, 'VirusTotal has never seen this file'],
    ['https://example.com/new', 'VirusTotal has never seen this URL'],
    ['example.com', 'VirusTotal has never seen this domain'],
    ['8.8.4.4', 'VirusTotal has never seen this IP address'],
  ])('turns 404 for %s into not_found (unknown, not clean)', async (input, summary) => {
    stubFetch(404, { error: { code: 'NotFoundError' } });
    const r = await lookup(ioc(input), OPTS);
    expect(r).toMatchObject({ status: 'not_found', verdict: 'unknown', score: null, summary, error: null });
  });

  it('never sends a private IP', async () => {
    const fetchMock = stubFetch(200, {});
    const r = await lookup(ioc('192.168.1.10'), OPTS);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r).toMatchObject({ status: 'skipped' });
    expect(r.error.code).toBe('PRIVATE_ADDRESS');
  });

  it('never sends a URL that points at a private IP', async () => {
    const fetchMock = stubFetch(200, {});
    const r = await lookup(ioc('http://10.0.0.5/admin'), OPTS);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.status).toBe('skipped');
  });

  it('skips without calling the API when no key is set', async () => {
    const fetchMock = stubFetch(200, {});
    const r = await lookup(ioc('8.8.8.8'), { apiKey: null });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.error.code).toBe('NO_API_KEY');
  });

  it('rejects an IOC type it does not support', async () => {
    const fetchMock = stubFetch(200, {});
    const r = await lookup({ type: 'email', value: 'a@b.c', reservedRange: null }, OPTS);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.status).toBe('unsupported');
  });

  it('passes a quota error through safely', async () => {
    stubFetch(429, { error: { code: 'QuotaExceededError', message: 'quota for vt-test-key exceeded' } });
    const r = await lookup(ioc('8.8.8.8'), OPTS);
    expect(r).toMatchObject({ status: 'rate_limited', verdict: 'unknown' });
    expect(JSON.stringify(r)).not.toContain('vt-test-key'); // upstream text is never copied
  });
});
