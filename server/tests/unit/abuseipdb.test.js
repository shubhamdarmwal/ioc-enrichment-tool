import { describe, it, expect, vi, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { checkIp, lookup, normalizeAbuseIpdb, describeAbuseScore } from '../../src/sources/abuseipdb.js';
import { detectIoc } from '../../src/ioc/detect.js';

const fixture = (name) =>
  JSON.parse(readFileSync(new URL(`../fixtures/abuseipdb/${name}.json`, import.meta.url), 'utf8'));

/** Every SourceResult must have exactly these fields (docs/PLAN.md section 4). */
const SOURCE_RESULT_KEYS = [
  'source', 'status', 'verdict', 'score', 'summary', 'details',
  'link', 'cached', 'latencyMs', 'fetchedAt', 'error',
].sort();

afterEach(() => vi.unstubAllGlobals());

describe('normalizeAbuseIpdb', () => {
  it('turns a whitelisted IP into a clean result that explains the 0 score', () => {
    const r = normalizeAbuseIpdb(fixture('whitelisted'), { ip: '8.8.8.8', latencyMs: 42 });
    expect(Object.keys(r).sort()).toEqual(SOURCE_RESULT_KEYS);
    expect(r).toMatchObject({
      source: 'abuseipdb',
      status: 'ok',
      verdict: 'clean',
      score: 0,
      summary: '0/100 - whitelisted, low risk',
      link: 'https://www.abuseipdb.com/check/8.8.8.8',
      cached: false,
      latencyMs: 42,
      error: null,
    });
    expect(r.details).toMatchObject({ totalReports: 275, distinctReporters: 57, isWhitelisted: true, isp: 'Google LLC' });
    expect(Number.isNaN(Date.parse(r.fetchedAt))).toBe(false);
  });

  it('turns a heavily reported IP into a malicious result', () => {
    const r = normalizeAbuseIpdb(fixture('abusive'), { ip: '203.0.113.200' });
    expect(r).toMatchObject({ verdict: 'malicious', score: 100, summary: '100/100 - high, likely abusive' });
    expect(r.details.isTor).toBe(true);
  });

  it('says "no abuse reports" when there are none', () => {
    const r = normalizeAbuseIpdb(fixture('no-reports'), { ip: '198.51.100.77' });
    expect(r).toMatchObject({ verdict: 'clean', summary: '0/100 - no abuse reports' });
  });

  it('builds the link from our own template, ignoring anything in the response', () => {
    const body = fixture('abusive');
    body.data.link = 'javascript:alert(1)';
    const r = normalizeAbuseIpdb(body, { ip: '203.0.113.200' });
    expect(r.link).toBe('https://www.abuseipdb.com/check/203.0.113.200');
  });

  it.each([null, {}, { data: {} }, { data: { abuseConfidenceScore: '50' } }])(
    'reports an unexpected format (%j) as an error',
    (body) => {
      const r = normalizeAbuseIpdb(body, { ip: '8.8.8.8' });
      expect(r).toMatchObject({ status: 'error', verdict: 'unknown', score: null });
      expect(r.error.code).toBe('BAD_RESPONSE');
    },
  );
});

describe('describeAbuseScore', () => {
  it.each([
    [0, { isWhitelisted: false, totalReports: 3 }, 'clean', 0, '0/100 - low risk'],
    [10, {}, 'clean', 10, '10/100 - low'],
    [24, {}, 'clean', 24, '24/100 - low'],
    [25, {}, 'suspicious', 25, '25/100 - medium, worth a closer look'],
    [59, {}, 'suspicious', 59, '59/100 - medium, worth a closer look'],
    [60, {}, 'malicious', 60, '60/100 - high, likely abusive'],
    [100, {}, 'malicious', 100, '100/100 - high, likely abusive'],
    [40, { isWhitelisted: true }, 'clean', 0, '40/100, but whitelisted by AbuseIPDB'],
  ])('confidence %i (%j) -> %s, sub-score %i', (confidence, extra, verdict, score, summary) => {
    expect(describeAbuseScore(confidence, extra)).toEqual({ verdict, score, summary });
  });
});

describe('checkIp', () => {
  it('skips without calling the API when no key is set', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const r = await checkIp('8.8.8.8', { apiKey: null });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r).toMatchObject({ status: 'skipped', verdict: 'unknown' });
    expect(r.error.code).toBe('NO_API_KEY');
  });

  it('sends the key in a header (never the URL) and reads the quota header', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(fixture('whitelisted')), {
        status: 200,
        headers: { 'x-ratelimit-remaining': '0' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const r = await checkIp('8.8.8.8', { apiKey: 'test-key', retryBaseMs: 0 });

    const [url, init] = fetchMock.mock.calls[0];
    expect(url.hostname).toBe('api.abuseipdb.com');
    expect(url.searchParams.get('ipAddress')).toBe('8.8.8.8');
    expect(String(url)).not.toContain('test-key');
    expect(init.headers.Key).toBe('test-key');
    expect(r.status).toBe('ok');
    expect(r.details.quotaRemaining).toBe(0); // 0 left is real information, not "unknown"
  });

  it('passes a failed request through as a safe failed result', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}', { status: 401 })));
    const r = await checkIp('8.8.8.8', { apiKey: 'test-key', retryBaseMs: 0 });
    expect(r).toMatchObject({ source: 'abuseipdb', status: 'auth_error', verdict: 'unknown', score: null });
    expect(r.summary).toContain('ABUSEIPDB_API_KEY');
    expect(JSON.stringify(r)).not.toContain('test-key');
  });
});

describe('lookup', () => {
  it('only checks IP addresses', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const r = await lookup(detectIoc('example.com'), { apiKey: 'test-key' });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r).toMatchObject({ status: 'unsupported', summary: 'AbuseIPDB only checks IP addresses.' });
  });

  it('never sends a private IP', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const r = await lookup(detectIoc('172.16.0.1'), { apiKey: 'test-key' });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(r.error.code).toBe('PRIVATE_ADDRESS');
  });
});
