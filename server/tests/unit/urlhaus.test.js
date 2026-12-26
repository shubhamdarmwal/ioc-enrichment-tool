import { describe, it, expect, vi, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { detectIoc } from '../../src/ioc/detect.js';
import { lookup, normalizeUrlhaus, apiRequest, webLink } from '../../src/sources/urlhaus.js';

// The fixtures follow the format in the URLhaus docs, with made-up .test names.
const fixture = (name) =>
  JSON.parse(readFileSync(new URL(`../fixtures/urlhaus/${name}.json`, import.meta.url), 'utf8'));

const ioc = (input) => {
  const r = detectIoc(input);
  if (!r.valid) throw new Error(`test IOC is invalid: ${input}`);
  return r;
};

const OPTS = { apiKey: 'urlhaus-test-key', retryBaseMs: 0 };
const API = 'https://urlhaus-api.abuse.ch/v1';
const BAD_URL = 'http://bad-example.test/invoice.exe';
const MD5 = '00000000000000000000000000000abc';
const SHA256 = MD5.padStart(64, '0');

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

describe('apiRequest / webLink', () => {
  it.each([
    [BAD_URL, 'url', `${API}/url/`, { url: BAD_URL }],
    ['bad-example.test', 'host', `${API}/host/`, { host: 'bad-example.test' }],
    ['8.8.8.8', 'host', `${API}/host/`, { host: '8.8.8.8' }],
    [MD5, 'file', `${API}/payload/`, { md5_hash: MD5 }],
    [SHA256, 'file', `${API}/payload/`, { sha256_hash: SHA256 }],
  ])('%s -> %s', (input, kind, url, form) => {
    expect(apiRequest(ioc(input))).toEqual({ kind, url, form });
  });

  it('encodes the IOC in the web link', () => {
    expect(webLink(ioc('http://bad.test/?a=1&b=2'))).toBe(
      'https://urlhaus.abuse.ch/browse.php?search=http%3A%2F%2Fbad.test%2F%3Fa%3D1%26b%3D2',
    );
  });
});

describe('normalizeUrlhaus: URL', () => {
  it('scores an exact link that is online as malicious (95)', () => {
    const r = normalizeUrlhaus(fixture('url-online'), { ioc: ioc(BAD_URL), latencyMs: 300 });
    expect(Object.keys(r).sort()).toEqual(SOURCE_RESULT_KEYS);
    expect(r).toMatchObject({
      source: 'urlhaus',
      status: 'ok',
      verdict: 'malicious',
      score: 95,
      summary: 'This exact link is listed as spreading malware (currently online)',
      latencyMs: 300,
      error: null,
    });
    expect(r.details).toEqual({
      kind: 'url',
      urlStatus: 'online',
      threat: 'malware_download',
      tags: ['emotet', 'exe'],
      malwareFamilies: ['Heodo'],
      firstSeen: '2026-12-20 09:12:03 UTC',
    });
  });

  it.each([
    ['offline', 'offline', 'currently offline'],
    ['unknown', 'unknown', 'online status unknown'],
    ['something-new', 'unknown', 'online status unknown'],
    [undefined, 'unknown', 'online status unknown'],
  ])('scores url_status %j as 80', (urlStatus, expected, words) => {
    const r = normalizeUrlhaus({ ...fixture('url-online'), url_status: urlStatus }, { ioc: ioc(BAD_URL) });
    expect(r).toMatchObject({ verdict: 'malicious', score: 80 });
    expect(r.details.urlStatus).toBe(expected);
    expect(r.summary).toContain(words);
  });
});

describe('normalizeUrlhaus: domain and IP', () => {
  const host = ioc('bad-example.test');

  it('scores a host with an online link as suspicious only (50)', () => {
    const r = normalizeUrlhaus(fixture('host-listed'), { ioc: host });
    expect(r).toMatchObject({ verdict: 'suspicious', score: 50, summary: 'Hosts 3 malware links (1 online)' });
    expect(r.details).toMatchObject({ kind: 'host', urlCount: 3, onlineCount: 1, tags: ['emotet', 'exe', 'doc'] });
  });

  it('scores a host with only offline links as 30', () => {
    const body = fixture('host-listed');
    body.urls.forEach((u) => (u.url_status = 'offline'));
    expect(normalizeUrlhaus(body, { ioc: host })).toMatchObject({ verdict: 'suspicious', score: 30 });
  });

  it('says so when URLhaus knows more links than it sent', () => {
    const r = normalizeUrlhaus({ ...fixture('host-listed'), url_count: 4200 }, { ioc: host });
    expect(r.summary).toBe('Hosts 4200 malware links (1 of 3 checked online)');
  });

  it('does not copy live malware links into the result', () => {
    expect(JSON.stringify(normalizeUrlhaus(fixture('host-listed'), { ioc: host }))).not.toContain('invoice.exe');
  });

  it('accepts the misspelled "query_staus" from the docs example', () => {
    const { query_status: status, ...rest } = fixture('host-listed');
    expect(normalizeUrlhaus({ ...rest, query_staus: status }, { ioc: host }).status).toBe('ok');
  });
});

describe('normalizeUrlhaus: file hash', () => {
  it('scores a listed file as malicious (90) and names the family', () => {
    const r = normalizeUrlhaus(fixture('payload-listed'), { ioc: ioc(SHA256) });
    expect(r).toMatchObject({
      verdict: 'malicious',
      score: 90,
      summary: 'Known malware file (Heodo), spread by 1 malware link',
    });
    expect(r.details).toMatchObject({ kind: 'file', urlCount: 1, malwareFamilies: ['Heodo'], fileType: 'exe' });
  });

  it('works without a family name', () => {
    const r = normalizeUrlhaus({ ...fixture('payload-listed'), signature: null }, { ioc: ioc(MD5) });
    expect(r.summary).toBe('Known malware file, spread by 1 malware link');
    expect(r.details.malwareFamilies).toEqual([]);
  });
});

describe('normalizeUrlhaus: no data and bad data', () => {
  it.each([BAD_URL, 'example.com', '8.8.8.8', MD5])('"no_results" for %s is unknown, not clean', (input) => {
    const r = normalizeUrlhaus({ query_status: 'no_results' }, { ioc: ioc(input) });
    expect(r).toMatchObject({ status: 'not_found', verdict: 'unknown', score: null, summary: 'Not listed on URLhaus', error: null });
  });

  it.each(['invalid_url', 'invalid_host', 'invalid_md5', 'invalid_sha256'])('reports %s as an error', (status) => {
    const r = normalizeUrlhaus({ query_status: status }, { ioc: ioc('example.com') });
    expect(r).toMatchObject({ status: 'error', verdict: 'unknown', error: { code: 'UPSTREAM_ERROR' } });
  });

  it.each([null, {}, [], 'text', { query_status: 'surprise' }, { query_status: 'ok' }, { query_status: 'ok', url_count: 'x', urls: 'x' }])(
    'reports an unexpected format (%j)',
    (body) => {
      const r = normalizeUrlhaus(body, { ioc: ioc('example.com') });
      expect(r).toMatchObject({ status: 'error', verdict: 'unknown', score: null, error: { code: 'BAD_RESPONSE' } });
    },
  );

  it('treats text as untrusted: long strings are cut, wrong types dropped', () => {
    const body = { ...fixture('url-online'), threat: 'x'.repeat(5000), tags: ['ok', 42, null, { evil: true }], payloads: [null, 'nope'] };
    const r = normalizeUrlhaus(body, { ioc: ioc(BAD_URL) });
    expect(r.details.threat).toHaveLength(80);
    expect(r.details.tags).toEqual(['ok']);
    expect(r.details.malwareFamilies).toEqual([]);
  });
});

describe('lookup', () => {
  it('sends a POST form with the key in the Auth-Key header only', async () => {
    const fetchMock = stubFetch(200, fixture('url-online'));
    const r = await lookup(ioc(BAD_URL), OPTS);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe(`${API}/url/`);
    expect(init.method).toBe('POST');
    expect(init.headers['Auth-Key']).toBe('urlhaus-test-key');
    expect([...init.body]).toEqual([['url', BAD_URL]]);
    expect(r).toMatchObject({ status: 'ok', verdict: 'malicious', score: 95 });
  });

  it.each(['192.168.1.10', 'http://10.0.0.5/admin'])('never sends the private address %s', async (input) => {
    const fetchMock = stubFetch(200);
    const r = await lookup(ioc(input), OPTS);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r).toMatchObject({ status: 'skipped', error: { code: 'PRIVATE_ADDRESS' } });
  });

  it.each(['2001:4860:4860::8888', '3395856ce81f2b7382dee72602f798b642f14140'])('does not support %s (IPv6, SHA1)', async (input) => {
    const fetchMock = stubFetch(200);
    const r = await lookup(ioc(input), OPTS);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.status).toBe('unsupported');
  });

  it('skips without calling the API when no key is set', async () => {
    const fetchMock = stubFetch(200);
    const r = await lookup(ioc('example.com'), { apiKey: null });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.error.code).toBe('NO_API_KEY');
    expect(r.summary).toContain('URLHAUS_API_KEY');
  });

  it.each([
    [403, { query_status: 'unknown_auth_key' }], // URLhaus's real answer to a wrong key
    [401, { error: 'Unauthorized' }], //            ...and to a missing one
    [403, { detail: 'bad key urlhaus-test-key' }],
  ])('passes an auth error through safely (HTTP %i %j)', async (status, body) => {
    stubFetch(status, body);
    const r = await lookup(ioc('example.com'), OPTS);
    expect(r).toMatchObject({ status: 'auth_error', verdict: 'unknown' });
    expect(JSON.stringify(r)).not.toContain('urlhaus-test-key');
  });

  it('reports HTTP 404 as a problem, not as "not listed"', async () => {
    stubFetch(404);
    const r = await lookup(ioc('example.com'), OPTS);
    expect(r).toMatchObject({ status: 'error', error: { code: 'UPSTREAM_ERROR' } });
  });
});
