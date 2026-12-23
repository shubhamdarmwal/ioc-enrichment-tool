import { describe, it, expect } from 'vitest';
import { refang } from '../../src/ioc/refang.js';

describe('refang', () => {
  it.each([
    ['hxxp://evil[.]com', 'http://evil.com'],
    ['hxxps://evil[.]com/login', 'https://evil.com/login'],
    ['hXXps://evil[.]com', 'https://evil.com'],
    ['1[.]2[.]3[.]4', '1.2.3.4'],
    ['1(.)2(.)3(.)4', '1.2.3.4'],
    ['evil{.}com', 'evil.com'],
    ['evil[dot]com', 'evil.com'],
    ['evil(DOT)com', 'evil.com'],
    ['evil dot com', 'evil.com'],
    ['evil\\.com', 'evil.com'],
    ['http[:]//evil.com', 'http://evil.com'],
    ['http[://]evil.com', 'http://evil.com'],
    ['hxxp[:]//evil[.]com[/]path', 'http://evil.com/path'],
    ['fxp://files[.]evil[.]com', 'ftp://files.evil.com'],
  ])('refangs %s -> %s', (input, expected) => {
    const result = refang(input);
    expect(result.value).toBe(expected);
    expect(result.wasDefanged).toBe(true);
  });

  it.each([
    ['  8.8.8.8  ', '8.8.8.8'],
    ['"example.com"', 'example.com'],
    ['<https://example.com>', 'https://example.com'],
    ['example.com,', 'example.com'],
    ['example.com.', 'example.com'],
  ])('strips wrapping characters from %j', (input, expected) => {
    const result = refang(input);
    expect(result.value).toBe(expected);
    expect(result.wasDefanged).toBe(false);
  });

  it('leaves normal indicators unchanged', () => {
    expect(refang('https://example.com/a.b')).toEqual({
      value: 'https://example.com/a.b',
      wasDefanged: false,
    });
  });

  it('handles null and undefined without crashing', () => {
    expect(refang(undefined).value).toBe('');
    expect(refang(null).value).toBe('');
  });
});
