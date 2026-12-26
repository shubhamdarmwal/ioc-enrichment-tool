import { describe, it, expect } from 'vitest';
import { csvCell, toCsv, jobCsvHeader, jobToCsv, UTF8_BOM, MAX_REASONS } from '../../src/services/csv.js';

const SOURCES = [{ id: 'virustotal' }, { id: 'otx' }];

/** Split our CSV back into rows of cells (good enough for our own output). */
function parse(csv) {
  return csv
    .slice(UTF8_BOM.length)
    .trimEnd()
    .split('\r\n')
    .map((line) => [...line.matchAll(/"((?:[^"]|"")*)"/g)].map((m) => m[1].replace(/""/g, '"')));
}

describe('csvCell', () => {
  it('quotes every field, and doubles quotes inside it', () => {
    expect(csvCell('abc')).toBe('"abc"');
    expect(csvCell('say "hi", then go')).toBe('"say ""hi"", then go"');
    expect(csvCell(42)).toBe('"42"');
    expect(csvCell(0)).toBe('"0"');
  });

  it('writes null and undefined as an empty cell', () => {
    expect(csvCell(null)).toBe('""');
    expect(csvCell(undefined)).toBe('""');
  });

  it.each(['=1+1', '+1', '-1', '@SUM(A1)', '\t=1', '\r=1', '=HYPERLINK("http://evil.com","click")'])(
    'neutralises a formula: %j',
    (value) => {
      const cell = csvCell(value);
      expect(cell.startsWith(`"'`)).toBe(true);
    },
  );

  it('leaves = + - @ alone when they are not the first character', () => {
    expect(csvCell('a=b')).toBe('"a=b"');
    expect(csvCell('evil-domain.com')).toBe('"evil-domain.com"');
  });

  it('keeps line breaks inside the quoted cell', () => {
    expect(csvCell('line 1\nline 2')).toBe('"line 1\nline 2"');
  });
});

describe('toCsv', () => {
  it('starts with a UTF-8 BOM and ends every line with \\r\\n', () => {
    expect(toCsv([['a', 'b'], ['c', null]])).toBe(`${UTF8_BOM}"a","b"\r\n"c",""\r\n`);
  });
});

describe('jobToCsv', () => {
  const job = {
    items: [
      {
        input: 'evil[.]com',
        status: 'done',
        result: {
          ioc: { value: 'evil.com', type: 'domain' },
          verdict: 'malicious',
          riskScore: 82,
          confidence: 'high',
          reasons: ['VirusTotal: 12 engines flag it', 'OTX: in 3 pulses', 'third', 'fourth'],
          sources: [
            { source: 'virustotal', status: 'ok', score: 90 },
            { source: 'otx', status: 'timeout', score: null },
          ],
          generatedAt: '2026-12-25T07:00:00.000Z',
        },
      },
      { input: '=cmd|calc', status: 'invalid', error: { code: 'INVALID_IOC', message: 'Not an IOC.' } },
      { input: '8.8.8.8', status: 'pending' },
    ],
  };

  it('includes URLhaus in the real export, after the older sources', () => {
    expect(jobCsvHeader().slice(8, -3)).toEqual([
      'virustotal_status', 'virustotal_score', 'abuseipdb_status', 'abuseipdb_score',
      'otx_status', 'otx_score', 'urlhaus_status', 'urlhaus_score',
    ]);
  });

  it('has one status and one score column per source', () => {
    expect(jobCsvHeader(SOURCES)).toEqual([
      'input', 'ioc', 'ioc_defanged', 'type', 'row_status', 'verdict', 'risk_score', 'confidence',
      'virustotal_status', 'virustotal_score', 'otx_status', 'otx_score', 'reasons', 'error', 'checked_at',
    ]);
  });

  it('writes one row per item, in order, with the IOC also defanged', () => {
    const rows = parse(jobToCsv(job, SOURCES));
    expect(rows).toHaveLength(4);
    expect(rows[1]).toEqual([
      'evil[.]com', 'evil.com', 'evil[.]com', 'domain', 'done', 'malicious', '82', 'high',
      'ok', '90', 'timeout', '',
      'VirusTotal: 12 engines flag it | OTX: in 3 pulses | third', '', '2026-12-25T07:00:00.000Z',
    ]);
    expect(rows[1][12].split(' | ')).toHaveLength(MAX_REASONS);
  });

  it('neutralises a pasted formula and shows the error for an invalid row', () => {
    const rows = parse(jobToCsv(job, SOURCES));
    expect(rows[2][0]).toBe("'=cmd|calc");
    expect(rows[2][4]).toBe('invalid');
    expect(rows[2][13]).toBe('Not an IOC.');
  });

  it('marks rows that are not looked up yet as pending', () => {
    const rows = parse(jobToCsv(job, SOURCES));
    expect(rows[3].slice(0, 6)).toEqual(['8.8.8.8', '', '', '', 'pending', '']);
  });
});
