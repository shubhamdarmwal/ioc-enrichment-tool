import { describe, it, expect, vi, afterEach } from 'vitest';
import { fetchJson, parseRetryAfter } from '../../src/lib/http.js';

const URL_OK = 'https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8';
const OPTS = { sourceLabel: 'VirusTotal', keyEnvName: 'VIRUSTOTAL_API_KEY', retryBaseMs: 0 };
const SECRET = 'super-secret-key-123';

/** A fake Response, so the tests never touch the network. */
function reply(status, body = {}, headers = {}) {
  return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers });
}

function stubFetch(...responses) {
  const fn = vi.fn();
  for (const r of responses) {
    if (r instanceof Error) fn.mockRejectedValueOnce(r);
    else fn.mockResolvedValueOnce(r);
  }
  vi.stubGlobal('fetch', fn);
  return fn;
}

function namedError(name) {
  const err = new Error(name);
  err.name = name;
  return err;
}

afterEach(() => vi.unstubAllGlobals());

describe('fetchJson', () => {
  it('returns parsed JSON on 200 and sends safe request options', async () => {
    const fetchMock = stubFetch(reply(200, { hello: 'world' }));
    const res = await fetchJson(URL_OK, { ...OPTS, headers: { 'x-apikey': SECRET } });

    expect(res.ok).toBe(true);
    expect(res.data).toEqual({ hello: 'world' });
    expect(typeof res.latencyMs).toBe('number');

    const [, init] = fetchMock.mock.calls[0];
    expect(init.redirect).toBe('error');
    expect(init.headers['x-apikey']).toBe(SECRET);
    expect(init.headers.Accept).toBe('application/json');
    expect(init.signal).toBeInstanceOf(AbortSignal);
  });

  it('sends a GET without a body by default', async () => {
    const fetchMock = stubFetch(reply(200));
    await fetchJson(URL_OK, OPTS);
    const [, init] = fetchMock.mock.calls[0];
    expect(init.method).toBe('GET');
    expect(init.body).toBeUndefined();
  });

  it('sends form fields as an encoded POST body, and again on a retry', async () => {
    const fetchMock = stubFetch(reply(503), reply(200, { ok: 1 }));
    const value = 'http://bad.test/?a=1&host=other';
    const res = await fetchJson('https://urlhaus-api.abuse.ch/v1/url/', { ...OPTS, form: { url: value } });
    expect(res.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    for (const [, init] of fetchMock.mock.calls) {
      expect(init.method).toBe('POST');
      expect(init.redirect).toBe('error');
      // One field only: the & inside the value did not create a second one.
      expect([...new URLSearchParams(String(init.body))]).toEqual([['url', value]]);
    }
  });

  it.each([401, 403])('maps HTTP %i to auth_error and names the env variable', async (code) => {
    stubFetch(reply(code));
    const res = await fetchJson(URL_OK, { ...OPTS, headers: { 'x-apikey': SECRET } });
    expect(res).toMatchObject({ ok: false, status: 'auth_error', httpStatus: code });
    expect(res.error.code).toBe('AUTH_FAILED');
    expect(res.error.message).toContain('VIRUSTOTAL_API_KEY');
    expect(JSON.stringify(res)).not.toContain(SECRET);
  });

  it('maps 404 to not_found with no error', async () => {
    stubFetch(reply(404));
    const res = await fetchJson(URL_OK, OPTS);
    expect(res).toMatchObject({ ok: false, status: 'not_found', error: null });
  });

  it('maps 429 to rate_limited and reads Retry-After seconds', async () => {
    stubFetch(reply(429, {}, { 'retry-after': '60' }));
    const res = await fetchJson(URL_OK, OPTS);
    expect(res.status).toBe('rate_limited');
    expect(res.error).toMatchObject({ code: 'RATE_LIMITED', retryAfterSec: 60 });
  });

  it('does not retry 4xx errors', async () => {
    const fetchMock = stubFetch(reply(429), reply(200));
    await fetchJson(URL_OK, OPTS);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('retries once after a 5xx and returns the second answer', async () => {
    const fetchMock = stubFetch(reply(503), reply(200, { ok: 1 }));
    const res = await fetchJson(URL_OK, OPTS);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(res.ok).toBe(true);
  });

  it('gives up after one retry when the 5xx continues', async () => {
    const fetchMock = stubFetch(reply(500), reply(502));
    const res = await fetchJson(URL_OK, OPTS);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(res).toMatchObject({ ok: false, status: 'error', httpStatus: 502 });
    expect(res.error.code).toBe('UPSTREAM_ERROR');
  });

  it('retries once after a network error', async () => {
    const fetchMock = stubFetch(new TypeError('fetch failed'), reply(200, {}));
    const res = await fetchJson(URL_OK, OPTS);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(res.ok).toBe(true);
  });

  it('reports a network error safely, without the original error text', async () => {
    stubFetch(new TypeError(`boom ${SECRET}`), new TypeError(`boom ${SECRET}`));
    const res = await fetchJson(URL_OK, OPTS);
    expect(res).toMatchObject({ ok: false, status: 'error' });
    expect(res.error.code).toBe('NETWORK_ERROR');
    expect(JSON.stringify(res)).not.toContain(SECRET);
  });

  it('maps a timeout to timeout and does not retry it', async () => {
    const fetchMock = stubFetch(namedError('TimeoutError'), reply(200));
    const res = await fetchJson(URL_OK, { ...OPTS, timeoutMs: 1234 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(res.status).toBe('timeout');
    expect(res.error.message).toContain('1234 ms');
  });

  it('reports invalid JSON as an error', async () => {
    stubFetch(reply(200, '<html>not json</html>'));
    const res = await fetchJson(URL_OK, OPTS);
    expect(res).toMatchObject({ ok: false, status: 'error' });
    expect(res.error.code).toBe('BAD_RESPONSE');
  });

  it.each([
    'https://evil.example.com/steal',
    'http://www.virustotal.com/api/v3/ip_addresses/8.8.8.8', // not https
    'https://www.virustotal.com.evil.com/',
    'https://169.254.169.254/latest/meta-data/',
  ])('refuses %s without calling fetch', async (url) => {
    const fetchMock = stubFetch(reply(200));
    const res = await fetchJson(url, OPTS);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(res.error.code).toBe('HOST_NOT_ALLOWED');
  });
});

describe('parseRetryAfter', () => {
  const now = Date.parse('2026-12-23T10:00:00Z');

  it.each([
    ['60', 60],
    ['0', 0],
    ['1.5', 2],
    ['Wed, 23 Dec 2026 10:01:00 GMT', 60],
    ['Wed, 23 Dec 2026 09:00:00 GMT', 0], // in the past
    [null, null],
    ['', null],
    ['soon', null],
  ])('reads %j as %j', (value, expected) => {
    expect(parseRetryAfter(value, now)).toBe(expected);
  });
});
