import { describe, it, expect, vi } from 'vitest';
import { lookup, detect, jobCsvUrl, ApiError } from '../api/client.js';
import { stubFetch, jsonResponse } from './fakeApi.js';

describe('api/client', () => {
  it('posts JSON and returns the answer', async () => {
    const fake = stubFetch({ 'POST /api/lookup': (body) => ({ echoed: body }) });
    await expect(lookup('8.8.8.8')).resolves.toEqual({ echoed: { ioc: '8.8.8.8' } });
    expect(fake.mock.calls[0][1].headers).toEqual({ 'Content-Type': 'application/json' });
  });

  it("turns the server's error JSON into an ApiError with the server's message", async () => {
    stubFetch({ 'POST /api/lookup': () => [429, { error: { code: 'RATE_LIMITED', message: 'Too many requests. Try again in 20 seconds.', retryAfterSec: 20 } }] });
    const err = await lookup('8.8.8.8').catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ code: 'RATE_LIMITED', status: 429, retryAfterSec: 20, message: 'Too many requests. Try again in 20 seconds.' });
  });

  it('gives a clear message when the server is not running', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch'); }));
    const err = await detect('x').catch((e) => e);
    expect(err).toMatchObject({ code: 'NETWORK_ERROR' });
    expect(err.message).toContain('npm run dev');
  });

  it('handles an error answer that is not JSON', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, status: 502, json: async () => { throw new SyntaxError('x'); } })));
    const err = await lookup('x').catch((e) => e);
    expect(err).toMatchObject({ code: 'HTTP_ERROR', status: 502 });
  });

  it('passes a cancelled request on as an AbortError, not as an ApiError', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new DOMException('aborted', 'AbortError'); }));
    const err = await detect('x').catch((e) => e);
    expect(err.name).toBe('AbortError');
  });

  it('builds the CSV link with an encoded job id', () => {
    expect(jobCsvUrl('a/b')).toBe('/api/jobs/a%2Fb/export.csv');
    expect(jsonResponse({}).ok).toBe(true);
  });
});
