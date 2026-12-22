import { describe, it, expect } from 'vitest';
import { detectIoc } from '../../src/ioc/detect.js';

// EICAR is a harmless, industry-standard antivirus test file.
const EICAR = {
  md5: '44d88612fea8a8f36de82e1278abb02f',
  sha1: '3395856ce81f2b7382dee72602f798b642f14140',
  sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
};

describe('detectIoc - hashes', () => {
  it.each(Object.entries(EICAR))('detects the EICAR %s hash', (type, hash) => {
    const result = detectIoc(hash);
    expect(result).toMatchObject({ valid: true, type, value: hash });
  });

  it('lowercases hashes', () => {
    expect(detectIoc(EICAR.md5.toUpperCase()).value).toBe(EICAR.md5);
  });

  it('explains a hash with the wrong length', () => {
    const result = detectIoc(EICAR.md5.slice(0, 31));
    expect(result.valid).toBe(false);
    expect(result.reason).toMatch(/31 characters/);
  });
});

describe('detectIoc - IPv4', () => {
  it.each(['8.8.8.8', '1.1.1.1', '255.255.255.254', '0.0.0.1'])('accepts %s', (ip) => {
    expect(detectIoc(ip)).toMatchObject({ valid: true, type: 'ipv4', value: ip });
  });

  it.each(['256.1.1.1', '1.2.3', '1.2.3.4.5', '01.2.3.4', '1.2.3.04'])('rejects %s', (ip) => {
    expect(detectIoc(ip).valid).toBe(false);
  });

  it('refangs and notes it', () => {
    const result = detectIoc('8[.]8[.]8[.]8');
    expect(result).toMatchObject({ valid: true, type: 'ipv4', value: '8.8.8.8' });
    expect(result.notes[0]).toMatch(/Defanged/);
  });

  it('marks public IPs with reservedRange = null', () => {
    expect(detectIoc('8.8.8.8').reservedRange).toBeNull();
  });

  it.each([
    ['10.1.2.3', /RFC 1918/],
    ['172.16.0.1', /RFC 1918/],
    ['172.31.255.255', /RFC 1918/],
    ['192.168.1.1', /RFC 1918/],
    ['127.0.0.1', /Loopback/],
    ['169.254.10.10', /Link-local/],
    ['100.64.0.1', /Carrier-grade/],
    ['192.0.2.10', /Documentation/],
    ['198.51.100.7', /Documentation/],
    ['203.0.113.5', /Documentation/],
    ['224.0.0.1', /Multicast/],
  ])('flags %s as reserved', (ip, label) => {
    expect(detectIoc(ip).reservedRange).toMatch(label);
  });

  it('does not flag 172.32.0.1 (just outside the private 172.16/12 range)', () => {
    expect(detectIoc('172.32.0.1').reservedRange).toBeNull();
  });
});

describe('detectIoc - IPv6', () => {
  it('accepts a public IPv6 address and lowercases it', () => {
    expect(detectIoc('2606:4700:4700::1111')).toMatchObject({ valid: true, type: 'ipv6' });
    expect(detectIoc('2606:4700:4700::ABCD').value).toBe('2606:4700:4700::abcd');
  });

  it('accepts brackets around IPv6', () => {
    expect(detectIoc('[2606:4700:4700::1111]').value).toBe('2606:4700:4700::1111');
  });

  it.each([
    ['::1', /Loopback/],
    ['fe80::1', /Link-local/],
    ['fd12:3456::1', /Unique local/],
    ['2001:db8::1', /Documentation/],
  ])('flags %s as reserved', (ip, label) => {
    expect(detectIoc(ip).reservedRange).toMatch(label);
  });

  it('rejects zone IDs', () => {
    expect(detectIoc('fe80::1%eth0').valid).toBe(false);
  });
});

describe('detectIoc - domains', () => {
  it.each(['example.com', 'sub.example.co.uk', 'a-b.example.org', 'xn--bcher-kva.de'])(
    'accepts %s',
    (domain) => {
      expect(detectIoc(domain)).toMatchObject({ valid: true, type: 'domain', value: domain });
    },
  );

  it('lowercases and removes a trailing dot', () => {
    expect(detectIoc('Example.COM.').value).toBe('example.com');
  });

  it('converts international names to punycode', () => {
    expect(detectIoc('bücher.de').value).toBe('xn--bcher-kva.de');
  });

  it('refangs defanged domains', () => {
    expect(detectIoc('evil[.]example[.]com').value).toBe('evil.example.com');
  });

  it.each(['-bad.com', 'bad-.com', 'localhost', 'example', 'exa_mple.com', 'example.c0m'])(
    'rejects %s',
    (domain) => {
      expect(detectIoc(domain).valid).toBe(false);
    },
  );
});

describe('detectIoc - URLs', () => {
  it('accepts http and https URLs', () => {
    expect(detectIoc('https://example.com/login?x=1')).toMatchObject({
      valid: true,
      type: 'url',
      value: 'https://example.com/login?x=1',
      host: 'example.com',
      hostType: 'domain',
    });
  });

  it('refangs hxxp URLs', () => {
    expect(detectIoc('hxxp://evil[.]example[.]com/a').value).toBe('http://evil.example.com/a');
  });

  it('normalises the host to lowercase', () => {
    expect(detectIoc('HTTPS://EXAMPLE.COM/Path').value).toBe('https://example.com/Path');
  });

  it('assumes http:// for domain + path without a scheme', () => {
    const result = detectIoc('example.com/login');
    expect(result).toMatchObject({ valid: true, type: 'url', value: 'http://example.com/login' });
    expect(result.notes.join(' ')).toMatch(/http:\/\/ was assumed/);
  });

  it('accepts URLs with an IP host and flags private ones', () => {
    expect(detectIoc('http://8.8.8.8/x')).toMatchObject({ hostType: 'ipv4', reservedRange: null });
    expect(detectIoc('http://192.168.0.1/admin').reservedRange).toMatch(/RFC 1918/);
    expect(detectIoc('http://[::1]/').reservedRange).toMatch(/Loopback/);
  });

  it.each(['ftp://example.com/file', 'javascript://alert(1)', 'file:///etc/passwd'])(
    'rejects unsupported scheme in %s',
    (url) => {
      expect(detectIoc(url).valid).toBe(false);
    },
  );

  it('rejects a URL without a valid host', () => {
    expect(detectIoc('http://not_a_host/').valid).toBe(false);
  });
});

describe('detectIoc - bad input', () => {
  it.each(['', '   ', 'hello world', 'not-an-ioc', '!!!'])('rejects %j', (input) => {
    const result = detectIoc(input);
    expect(result.valid).toBe(false);
    expect(typeof result.reason).toBe('string');
  });

  it('rejects input longer than 2048 characters', () => {
    expect(detectIoc(`https://example.com/${'a'.repeat(2100)}`).valid).toBe(false);
  });

  it('handles non-string input without crashing', () => {
    expect(detectIoc(undefined).valid).toBe(false);
    expect(detectIoc(12345).valid).toBe(false);
  });
});
