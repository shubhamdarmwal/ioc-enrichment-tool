// detect.js - figure out WHAT KIND of indicator the user typed.
//
// Flow:  raw input -> refang -> check each type in a fixed order -> result
//
// Order matters:
//   1. Hashes first  - a 32/40/64-char hex string can only be a hash.
//   2. URLs          - anything starting with "scheme://".
//   3. IPv4, IPv6    - checked before domains.
//   4. domain + path - "evil.com/login" is treated as a URL (http:// assumed).
//   5. Domains       - last, because the domain pattern is the loosest.

import { isIPv4, isIPv6 } from 'node:net';
import { domainToASCII } from 'node:url';
import { refang } from './refang.js';
import { getReservedRange } from './ipRanges.js';
import { MD5, SHA1, SHA256, IPV4, DOMAIN, URL_SCHEME, MAX_INPUT_LENGTH } from './patterns.js';

/** All indicator types this tool understands. */
export const IOC_TYPES = Object.freeze({
  IPV4: 'ipv4',
  IPV6: 'ipv6',
  DOMAIN: 'domain',
  URL: 'url',
  MD5: 'md5',
  SHA1: 'sha1',
  SHA256: 'sha256',
});

// ---------- small helpers that build the result objects ----------

/**
 * Successful detection.
 * reservedRange is a label like "Private network (RFC 1918)" for IPs that must
 * not be sent to threat-intel APIs, otherwise null.
 */
function valid(original, type, value, notes, extra = {}) {
  return { valid: true, type, value, original, notes, reservedRange: null, ...extra };
}

/** Failed detection, with a message the analyst can act on. */
function invalid(original, reason) {
  return { valid: false, original, reason };
}

/**
 * Normalise a domain: lowercase, drop a trailing dot ("example.com."),
 * convert international names to punycode ("bücher.de" -> "xn--bcher-kva.de"),
 * then check it against the DOMAIN pattern.
 * @returns {string|null} the normalised domain, or null if it isn't one
 */
function toAsciiDomain(text) {
  const withoutTrailingDot = text.replace(/\.$/, '');
  const ascii = domainToASCII(withoutTrailingDot); // returns '' when invalid
  return ascii && DOMAIN.test(ascii) ? ascii : null;
}

/** Validate a URL. We only PARSE it here - this tool never visits user URLs. */
function detectUrl(original, text, notes) {
  const scheme = text.match(URL_SCHEME)?.[1].toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return invalid(original, `Only http:// and https:// URLs are supported (got "${scheme}://").`);
  }

  let url;
  try {
    url = new URL(text); // the built-in WHATWG URL parser, same one browsers use
  } catch {
    return invalid(original, 'This is not a valid URL.');
  }

  // The URL must point at a real-looking host: a domain or an IP address.
  // Note: url.hostname puts IPv6 addresses inside [brackets].
  const host = url.hostname;
  let hostType = null;
  if (IPV4.test(host)) hostType = IOC_TYPES.IPV4;
  else if (host.startsWith('[') && isIPv6(host.slice(1, -1))) hostType = IOC_TYPES.IPV6;
  else if (toAsciiDomain(host)) hostType = IOC_TYPES.DOMAIN;

  if (!hostType) {
    return invalid(original, 'The URL does not contain a valid domain or IP address.');
  }
  if (url.href.length > MAX_INPUT_LENGTH) {
    return invalid(original, `URL is longer than ${MAX_INPUT_LENGTH} characters.`);
  }

  const reservedRange =
    hostType === IOC_TYPES.DOMAIN ? null : getReservedRange(host.replace(/^\[|\]$/g, ''), hostType);

  // url.href is the normalised form (lowercase host, default path "/", etc.)
  return valid(original, IOC_TYPES.URL, url.href, notes, { host, hostType, reservedRange });
}

// ---------- the main function ----------

/**
 * Detect the type of a single indicator.
 *
 * @param {string} input  e.g. "8[.]8[.]8[.]8" or "hxxps://evil[.]com/login"
 * @returns {object} On success:
 *   { valid: true, type, value, original, notes: string[], reservedRange: string|null }
 *   (URLs also get `host` and `hostType`)
 * On failure:
 *   { valid: false, original, reason }
 */
export function detectIoc(input) {
  const original = typeof input === 'string' ? input : String(input ?? '');

  if (original.trim() === '') {
    return invalid(original, 'Input is empty.');
  }
  if (original.length > MAX_INPUT_LENGTH) {
    return invalid(original, `Input is longer than ${MAX_INPUT_LENGTH} characters.`);
  }

  const { value: cleaned, wasDefanged } = refang(original);
  const notes = wasDefanged ? ['Defanged notation was converted back to normal form.'] : [];

  if (cleaned === '') {
    return invalid(original, 'Input is empty after cleaning.');
  }
  if (/\s/.test(cleaned)) {
    return invalid(original, 'Input contains spaces. Enter one indicator at a time.');
  }

  // 1. File hashes (stored lowercase so "ABC..." and "abc..." are the same IOC)
  if (MD5.test(cleaned)) return valid(original, IOC_TYPES.MD5, cleaned.toLowerCase(), notes);
  if (SHA1.test(cleaned)) return valid(original, IOC_TYPES.SHA1, cleaned.toLowerCase(), notes);
  if (SHA256.test(cleaned)) return valid(original, IOC_TYPES.SHA256, cleaned.toLowerCase(), notes);

  // 2. URL with an explicit scheme
  if (URL_SCHEME.test(cleaned)) return detectUrl(original, cleaned, notes);

  // 3a. IPv4 - our strict regex AND Node's own check must both agree
  if (IPV4.test(cleaned) && isIPv4(cleaned)) {
    return valid(original, IOC_TYPES.IPV4, cleaned, notes, {
      reservedRange: getReservedRange(cleaned, IOC_TYPES.IPV4),
    });
  }

  // 3b. IPv6 - allow "[2001:db8::1]" style brackets, reject zone IDs like "%eth0"
  const ipv6Candidate = cleaned.replace(/^\[(.*)\]$/, '$1');
  if (ipv6Candidate.includes('%')) {
    return invalid(original, 'IPv6 zone IDs (the part after "%") are not supported.');
  }
  if (isIPv6(ipv6Candidate)) {
    const ipv6 = ipv6Candidate.toLowerCase();
    return valid(original, IOC_TYPES.IPV6, ipv6, notes, {
      reservedRange: getReservedRange(ipv6, IOC_TYPES.IPV6),
    });
  }

  // 4. Looks like "domain/path" or "domain?query" without a scheme -> URL
  if (/[/?#]/.test(cleaned)) {
    return detectUrl(original, `http://${cleaned}`, [
      ...notes,
      'No scheme was given, so http:// was assumed.',
    ]);
  }

  // 5. Domain
  const domain = toAsciiDomain(cleaned);
  if (domain) return valid(original, IOC_TYPES.DOMAIN, domain, notes);

  // Nothing matched - give the most helpful message we can.
  if (/^[\d.]+$/.test(cleaned)) {
    return invalid(
      original,
      'Looks like an IPv4 address but is not valid (each part must be 0-255, without leading zeros).',
    );
  }
  if (/^[a-f0-9]+$/i.test(cleaned) && cleaned.length >= 16) {
    return invalid(
      original,
      `Looks like a hash but has ${cleaned.length} characters (MD5 = 32, SHA1 = 40, SHA256 = 64).`,
    );
  }
  return invalid(
    original,
    'Unrecognized indicator. Expected an IP address, domain, URL, or MD5/SHA1/SHA256 hash.',
  );
}
