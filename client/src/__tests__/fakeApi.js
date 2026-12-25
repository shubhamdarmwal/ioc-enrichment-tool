// fakeApi.js - a fake fetch() for tests, so they never need a running server.
import { vi } from 'vitest';

export function jsonResponse(body, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

/**
 * routes: { 'POST /api/lookup': (body) => [status, json] | json, ... }
 * Returns the fake, so tests can check which calls were made.
 */
export function stubFetch(routes) {
  const fake = vi.fn(async (url, options = {}) => {
    const key = `${options.method ?? 'GET'} ${url}`;
    const handler = routes[key];
    if (!handler) throw new Error(`no fake route for ${key}`);
    const body = options.body ? JSON.parse(options.body) : undefined;
    const answer = await handler(body);
    return Array.isArray(answer) ? jsonResponse(answer[1], answer[0]) : jsonResponse(answer);
  });
  vi.stubGlobal('fetch', fake);
  return fake;
}

/** A LookupResult like the server's, for EICAR. */
export function eicarResult(overrides = {}) {
  return {
    ioc: {
      original: '44d88612fea8a8f36de82e1278abb02f',
      value: '44d88612fea8a8f36de82e1278abb02f',
      type: 'md5',
      defanged: '44d88612fea8a8f36de82e1278abb02f',
      notes: [],
      reservedRange: null,
    },
    verdict: 'malicious',
    riskScore: 68,
    confidence: 'medium',
    reasons: ['VirusTotal: 66/68 engines: malicious (sub-score 95, weight 0.5)', 'Confidence medium: the sources disagree.'],
    breakdown: [
      { source: 'virustotal', subScore: 95, weight: 0.71 },
      { source: 'otx', subScore: 0, weight: 0.29 },
    ],
    sources: [
      { source: 'virustotal', status: 'ok', verdict: 'malicious', score: 95, summary: '66/68 engines: malicious', link: 'https://www.virustotal.com/gui/file/44d88612fea8a8f36de82e1278abb02f', cached: false },
      { source: 'abuseipdb', status: 'unsupported', verdict: 'unknown', score: null, summary: 'AbuseIPDB does not check md5 indicators.', link: null, cached: false },
      { source: 'otx', status: 'ok', verdict: 'clean', score: 0, summary: 'In 50+ pulses, but allow-listed by OTX', link: 'https://otx.alienvault.com/indicator/file/44d88612fea8a8f36de82e1278abb02f', cached: true },
    ],
    generatedAt: '2026-12-25T07:00:00.000Z',
    ...overrides,
  };
}
