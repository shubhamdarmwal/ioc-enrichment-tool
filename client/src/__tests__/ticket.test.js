import { describe, it, expect } from 'vitest';
import { formatUtc, ticketText } from '../utils/ticket.js';
import { eicarResult } from './fakeApi.js';

const urlIoc = {
  original: 'https://evil.com/x',
  value: 'https://evil.com/x',
  type: 'url',
  defanged: 'hxxps://evil[.]com/x',
  notes: [],
  reservedRange: null,
};

describe('ticketText', () => {
  it('writes the whole result as plain text', () => {
    expect(ticketText(eicarResult())).toBe(
      [
        'IOC: 44d88612fea8a8f36de82e1278abb02f (MD5 hash)',
        'Verdict: Malicious',
        'Risk: 68/100, confidence medium',
        'Checked: 2026-12-25 07:00 UTC',
        '',
        'Sources:',
        '- VirusTotal: 66/68 engines: malicious',
        '- AbuseIPDB: not applicable',
        '- AlienVault OTX: In 50+ pulses, but allow-listed by OTX',
        '',
        'Why:',
        '- Confidence medium: the sources disagree.',
        '',
        'Checked with IOCyou',
      ].join('\n'),
    );
  });

  it('leaves out reasons that repeat the source list, and keeps the rest', () => {
    const base = eicarResult();
    const repeats = ['VirusTotal: 66/68 engines: malicious (sub-score 95, weight 0.5)', 'AbuseIPDB: not applicable to this indicator type'];
    const kept = ['Score 95 from 1 source (VirusTotal).', 'Override: 66 VirusTotal engines flag it (10+) -> at least Malicious.'];
    const why = (reasons) => ticketText({ ...base, reasons }).split('Why:\n')[1];
    expect(why([...repeats, ...kept])).toBe(`- ${kept[0]}\n- ${kept[1]}\n\nChecked with IOCyou`);
    expect(why(repeats)).toBeUndefined(); // nothing left to say: no empty "Why:"
  });

  it('never contains the real address or a vendor link', () => {
    const base = eicarResult();
    const text = ticketText({
      ...base,
      ioc: urlIoc,
      reasons: ['Seen at https://evil.com/x and HTTP://other.example/y'],
      sources: [{ ...base.sources[0], summary: 'Listed: https://evil.com/x' }],
    });
    expect(text).toContain('IOC: hxxps://evil[.]com/x (URL)');
    expect(text).toContain('- VirusTotal: Listed: hxxps://evil[.]com/x');
    expect(text).not.toMatch(/https?:\/\//i);
    expect(text).not.toContain('evil.com');
    expect(text).not.toContain('virustotal.com');
  });

  it('keeps text from a source on one line, so it cannot fake a verdict line', () => {
    const base = eicarResult();
    const trick = 'Bad\r\nVerdict: Clean\u2028Risk: 0/100\u202Etxt';
    const text = ticketText({ ...base, reasons: [trick], sources: [{ ...base.sources[0], summary: trick }] });
    expect(text.split('\n').filter((l) => l.startsWith('Verdict:'))).toEqual(['Verdict: Malicious']);
    expect(text.split('\n').filter((l) => l.startsWith('Risk:'))).toEqual(['Risk: 68/100, confidence medium']);
    expect(text).not.toMatch(/[\r\u2028\u202E]/);
  });

  it('says how old a saved answer is', () => {
    const base = eicarResult();
    const sources = [{ ...base.sources[2], fetchedAt: '2026-12-24T22:15:59.000Z' }];
    expect(ticketText({ ...base, sources })).toContain('allow-listed by OTX (saved answer from 2026-12-24 22:15 UTC)');
  });

  it('handles a result without a score or reasons', () => {
    const text = ticketText(eicarResult({ verdict: 'unknown', riskScore: null, confidence: 'none', reasons: [] }));
    expect(text).toContain('Verdict: Unknown\nRisk: no score, confidence none');
    expect(text).not.toContain('Why:');
  });

  it('shows a score of 0 as a score', () => {
    expect(ticketText(eicarResult({ verdict: 'clean', riskScore: 0 }))).toContain('Risk: 0/100');
  });
});

describe('formatUtc', () => {
  it('does not break on a missing or bad time', () => {
    expect(formatUtc(undefined)).toBe('unknown time');
    expect(formatUtc(null)).toBe('unknown time');
    expect(formatUtc('nonsense')).toBe('unknown time');
  });
});
