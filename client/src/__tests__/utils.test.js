import { describe, it, expect } from 'vitest';
import { splitEntries, countEntries } from '../utils/split.js';
import { formatSeconds, safeLink, sourceLabel, typeLabel } from '../utils/format.js';

describe('splitEntries / countEntries (same rules as the server)', () => {
  it('splits on newlines, commas and spaces', () => {
    expect(splitEntries('8.8.8.8, 1.1.1.1\nevil[.]com\t x')).toEqual(['8.8.8.8', '1.1.1.1', 'evil[.]com', 'x']);
  });

  it('keeps "evil dot com" and "evil[ . ]com" in one piece', () => {
    expect(splitEntries('evil dot com evil[ . ]com')).toEqual(['evil.com', 'evil[.]com']);
  });

  it('counts exact repeats once', () => {
    expect(countEntries('8.8.8.8\n8.8.8.8\n1.1.1.1')).toBe(2);
    expect(countEntries('   ')).toBe(0);
  });
});

describe('format helpers', () => {
  it('only lets https links through', () => {
    expect(safeLink('https://www.virustotal.com/x')).toBe('https://www.virustotal.com/x');
    expect(safeLink('http://evil.com')).toBeNull();
    expect(safeLink('javascript:alert(1)')).toBeNull();
    expect(safeLink(null)).toBeNull();
  });

  it('formats seconds', () => {
    expect(formatSeconds(0)).toBe('0 s');
    expect(formatSeconds(30)).toBe('30 s');
    expect(formatSeconds(120)).toBe('2 min');
    expect(formatSeconds(75)).toBe('1 min 15 s');
  });

  it('names sources and types, and falls back to the raw id', () => {
    expect(sourceLabel('otx')).toBe('AlienVault OTX');
    expect(sourceLabel('urlhaus')).toBe('URLhaus');
    expect(sourceLabel('shodan')).toBe('shodan');
    expect(typeLabel('sha256')).toBe('SHA256 hash');
  });
});
