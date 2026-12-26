import { describe, it, expect } from 'vitest';
import {
  scoreResults,
  verdictForScore,
  virustotalSubScore,
  otxSubScore,
  abuseipdbSubScore,
  urlhausSubScore,
} from '../../src/scoring/score.js';
import { okResult, notFoundResult, failedResult } from '../../src/sources/sourceResult.js';
import { safeError } from '../../src/lib/errors.js';

// Small builders for SourceResults, so each test reads like a scenario.
const vt = (malicious, score, extra = {}) =>
  okResult({
    source: 'virustotal',
    verdict: verdictForScore(score),
    score,
    summary: `${malicious}/70 engines: malicious`,
    details: { malicious, suspicious: 0, totalEngines: 70, ...extra },
  });
const abuse = (score, { isWhitelisted = false } = {}) =>
  okResult({
    source: 'abuseipdb',
    verdict: verdictForScore(score),
    score,
    summary: `${score}/100`,
    details: { abuseConfidenceScore: score, isWhitelisted },
  });
const otx = (score, { allowListed = false, pulseCount = 5 } = {}) =>
  okResult({
    source: 'otx',
    verdict: score === null ? 'unknown' : verdictForScore(score),
    score,
    summary: allowListed ? 'Allow-listed by OTX' : `Referenced in ${pulseCount} pulses`,
    details: { pulseCount, allowListed },
  });
const urlhaus = (kind, urlStatus) => {
  const score = urlhausSubScore({ kind, online: urlStatus === 'online' });
  return okResult({ source: 'urlhaus', verdict: verdictForScore(score), score, summary: 'listed', details: { kind, urlStatus } });
};
const failed = (source, status, code = 'X') =>
  failedResult({ source, status, error: safeError(code, `${source} ${status}`) });
const unsupported = (source) => failed(source, 'unsupported', 'UNSUPPORTED_TYPE');

describe('sub-scores and bands (docs/PLAN.md section 5)', () => {
  it.each([
    [0, 'clean'], [24, 'clean'], [25, 'suspicious'], [59, 'suspicious'], [60, 'malicious'], [100, 'malicious'],
  ])('score %i -> %s', (score, verdict) => {
    expect(verdictForScore(score)).toBe(verdict);
  });

  it.each([
    [{ malicious: 0, suspicious: 0, totalEngines: 70 }, 0],
    [{ malicious: 0, suspicious: 1, totalEngines: 70 }, 20],
    [{ malicious: 2, suspicious: 0, totalEngines: 70 }, 40],
    [{ malicious: 3, suspicious: 0, totalEngines: 70 }, 70],
    [{ malicious: 10, suspicious: 0, totalEngines: 70 }, 95],
    [{ malicious: 0, suspicious: 0, totalEngines: 0 }, null],
  ])('VirusTotal %j -> %j', (stats, expected) => {
    expect(virustotalSubScore(stats)).toBe(expected);
  });

  it.each([
    [{ pulseCount: 0, allowListed: false }, null], // no data, not clean
    [{ pulseCount: 1, allowListed: false }, 30],
    [{ pulseCount: 3, allowListed: false }, 60],
    [{ pulseCount: 10, allowListed: false }, 80],
    [{ pulseCount: 50, allowListed: true }, 0],
  ])('OTX %j -> %j', (input, expected) => {
    expect(otxSubScore(input)).toBe(expected);
  });

  it.each([
    [{ kind: 'url', online: true }, 95],
    [{ kind: 'url', online: false }, 80],
    [{ kind: 'file' }, 90],
    [{ kind: 'host', online: true }, 50],
    [{ kind: 'host', online: false }, 30],
  ])('URLhaus %j -> %i', (listing, expected) => {
    expect(urlhausSubScore(listing)).toBe(expected);
  });

  it('AbuseIPDB uses the confidence score, or 0 when whitelisted', () => {
    expect(abuseipdbSubScore({ abuseConfidenceScore: 73, isWhitelisted: false })).toBe(73);
    expect(abuseipdbSubScore({ abuseConfidenceScore: 73, isWhitelisted: true })).toBe(0);
  });
});

describe('scoreResults with URLhaus', () => {
  const OVERRIDE = 'Override: URLhaus lists this exact link as spreading malware right now -> at least Malicious.';

  it('an exact link that is online is Malicious even when VirusTotal sees nothing yet', () => {
    const r = scoreResults([vt(0, 0), unsupported('abuseipdb'), otx(null, { pulseCount: 0 }), urlhaus('url', 'online')]);
    // (0 x 0.5 + 95 x 0.3) / 0.8 = 36 -> raised to 60
    expect(r).toMatchObject({ verdict: 'malicious', riskScore: 60, confidence: 'medium' });
    expect(r.reasons).toContain(OVERRIDE);
  });

  it('beats an allow-list: a bad file on a well-known site is still bad', () => {
    const r = scoreResults([vt(0, 0), otx(0, { allowListed: true }), urlhaus('url', 'online')]);
    expect(r).toMatchObject({ verdict: 'malicious', riskScore: 60 });
  });

  it('an offline link does not trigger the override', () => {
    const r = scoreResults([vt(0, 0), urlhaus('url', 'offline')]);
    // 80 x 0.3 / 0.8 = 30
    expect(r).toMatchObject({ verdict: 'suspicious', riskScore: 30 });
    expect(r.reasons).not.toContain(OVERRIDE);
  });

  it('a clean site that hosts someone\'s bad file stays Clean', () => {
    const r = scoreResults([vt(0, 0), otx(0, { allowListed: true }), urlhaus('host', 'online')]);
    // 50 x 0.3 / 1.0 = 15
    expect(r).toMatchObject({ verdict: 'clean', riskScore: 15, confidence: 'medium' });
    expect(r.reasons).not.toContain(OVERRIDE);
  });

  it('"not listed" does not change the score or the confidence', () => {
    const others = [vt(12, 95), abuse(40), otx(30)];
    const before = scoreResults(others);
    const after = scoreResults([...others, notFoundResult({ source: 'urlhaus', summary: 'Not listed on URLhaus' })]);
    expect(after).toMatchObject({
      verdict: before.verdict, riskScore: before.riskScore, confidence: before.confidence, breakdown: before.breakdown,
    });
  });
});

describe('scoreResults', () => {
  it('EICAR: VirusTotal outweighs the OTX allow-list and the 10+ engines rule fires', () => {
    const r = scoreResults([vt(62, 95), unsupported('abuseipdb'), otx(0, { allowListed: true, pulseCount: 50 })]);
    // (95 x 0.5 + 0 x 0.2) / 0.7 = 67.9
    expect(r).toMatchObject({ verdict: 'malicious', riskScore: 68, confidence: 'medium' });
    expect(r.breakdown).toEqual([
      { source: 'virustotal', subScore: 95, weight: 0.71 },
      { source: 'otx', subScore: 0, weight: 0.29 },
    ]);
    expect(r.reasons).toContain('VirusTotal: 62/70 engines: malicious (sub-score 95, weight 0.5)');
    expect(r.reasons).toContain('AbuseIPDB: not applicable to this indicator type');
    expect(r.reasons).toContain('Weighted score 68 from 2 sources: VirusTotal 95 x 0.71 + AlienVault OTX 0 x 0.29.');
    expect(r.reasons).toContain('Override: 62 VirusTotal engines flag it (10+) -> at least Malicious.');
    expect(r.reasons).toContain('Confidence medium: the sources disagree.');
  });

  it('raises to Malicious when VirusTotal has 10+ engines even if the average is lower', () => {
    const r = scoreResults([vt(12, 95), abuse(0), otx(0, { allowListed: true })]);
    // (95 x 0.5 + 0 + 0) / 1.0 = 47.5 -> raised to 60
    expect(r).toMatchObject({ verdict: 'malicious', riskScore: 60 });
  });

  it('8.8.8.8: all three agree it is clean -> high confidence', () => {
    const r = scoreResults([vt(0, 0), abuse(0, { isWhitelisted: true }), otx(0, { allowListed: true })]);
    expect(r).toMatchObject({ verdict: 'clean', riskScore: 0, confidence: 'high' });
    expect(r.reasons.some((s) => s.startsWith('Override'))).toBe(false); // the cap changed nothing, so no noise
  });

  it('a hash nobody knows is Unknown, not Clean', () => {
    const r = scoreResults([
      notFoundResult({ source: 'virustotal', summary: 'VirusTotal has never seen this file' }),
      unsupported('abuseipdb'),
      otx(null, { pulseCount: 0 }),
    ]);
    expect(r).toEqual({
      verdict: 'unknown',
      riskScore: null,
      confidence: 'none',
      breakdown: [],
      reasons: [
        'VirusTotal: VirusTotal has never seen this file (no data - not the same as clean)',
        'AbuseIPDB: not applicable to this indicator type',
        'AlienVault OTX: Referenced in 0 pulses (no data - not the same as clean)',
        'No source returned data, so the verdict is Unknown (no data is not the same as clean).',
      ],
    });
  });

  it('two sources in the malicious band -> Malicious, even if the average says Suspicious', () => {
    const r = scoreResults([vt(0, 0), abuse(60), otx(60)]);
    // (0 x 0.5 + 60 x 0.3 + 60 x 0.2) / 1.0 = 30 -> raised to 60
    expect(r).toMatchObject({ verdict: 'malicious', riskScore: 60, confidence: 'medium' });
    expect(r.reasons).toContain('Override: AbuseIPDB and AlienVault OTX are all in the malicious band -> Malicious.');
  });

  // With today's weights the cap rarely binds, so these two tests use made-up
  // inputs (a VirusTotal row scoring 70 with 0 malicious engines) to prove
  // the rule works if the weights or bands are changed later.
  it('allow-listed with 0 VirusTotal engines is capped at Suspicious', () => {
    // VirusTotal is the only source with data; OTX allow-lists the IOC.
    const r = scoreResults([{ ...vt(0, 0), score: 70 }, unsupported('abuseipdb'), { ...otx(0, { allowListed: true }), score: null }]);
    expect(r).toMatchObject({ riskScore: 59, verdict: 'suspicious' });
    expect(r.reasons).toContain('Override: allow-listed by AlienVault OTX and 0 VirusTotal engines flag it -> at most Suspicious.');
  });

  it('two malicious sources beat the allow-list cap (real evidence wins)', () => {
    const r = scoreResults([{ ...vt(0, 0), score: 70 }, abuse(100), otx(80, { allowListed: true })]);
    // average 81 -> capped to 59 -> raised back to 60 by the two-sources rule
    expect(r).toMatchObject({ riskScore: 60, verdict: 'malicious' });
  });

  it('one source only -> low confidence', () => {
    const r = scoreResults([failed('virustotal', 'timeout'), abuse(80), otx(null, { pulseCount: 0 })]);
    expect(r).toMatchObject({ verdict: 'malicious', riskScore: 80, confidence: 'low' });
    expect(r.reasons).toContain('Score 80 from 1 source (AbuseIPDB).');
    expect(r.reasons).toContain('VirusTotal: no answer (timeout)');
  });

  it('a source that could not answer lowers the confidence one step', () => {
    const r = scoreResults([failed('virustotal', 'skipped', 'NO_API_KEY'), abuse(0, { isWhitelisted: true }), otx(0, { allowListed: true })]);
    expect(r.confidence).toBe('medium'); // would be high: both agree
    expect(r.reasons).toContain('Confidence lowered: VirusTotal (skipped) could not answer.');
  });

  it('partial failure with disagreement drops to low', () => {
    const r = scoreResults([vt(0, 0), abuse(100), failed('otx', 'auth_error')]);
    // (0 x 0.5 + 100 x 0.3) / 0.8 = 37.5 -> 38
    expect(r).toMatchObject({ verdict: 'suspicious', riskScore: 38, confidence: 'low' });
  });

  it('a private address (never sent) is Unknown without blaming the sources', () => {
    const skipped = (source) => failed(source, 'skipped', 'PRIVATE_ADDRESS');
    const r = scoreResults([skipped('virustotal'), skipped('abuseipdb'), skipped('otx')]);
    expect(r).toMatchObject({ verdict: 'unknown', confidence: 'none' });
    expect(r.reasons.some((s) => s.startsWith('Confidence lowered'))).toBe(false);
  });

  it('never returns a score outside 0-100', () => {
    for (const s of [0, 1, 24, 25, 59, 60, 99, 100]) {
      const { riskScore } = scoreResults([vt(s >= 60 ? 12 : 0, s), abuse(s), otx(s)]);
      expect(riskScore).toBeGreaterThanOrEqual(0);
      expect(riskScore).toBeLessThanOrEqual(100);
    }
  });
});
