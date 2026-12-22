// patterns.js - every regular expression used for IOC detection, in one place.
//
// A regular expression ("regex") is a pattern that text can be tested against.
//   ^  = start of the text      $  = end of the text
//   [a-f0-9] = one character from that set     {32} = exactly 32 of them
//   the  i  flag at the end means "ignore upper/lower case"

/** Longest input we accept. Real IOCs are short; huge input is a sign of abuse. */
export const MAX_INPUT_LENGTH = 2048;

// File hashes are hexadecimal (0-9, a-f). Only the LENGTH tells them apart.
export const MD5 = /^[a-f0-9]{32}$/i; //    32 hex chars = 128 bits
export const SHA1 = /^[a-f0-9]{40}$/i; //   40 hex chars = 160 bits
export const SHA256 = /^[a-f0-9]{64}$/i; // 64 hex chars = 256 bits

// One IPv4 "octet" is a number from 0 to 255, written without leading zeros:
//   25[0-5]     -> 250-255
//   2[0-4]\d    -> 200-249
//   1\d\d       -> 100-199
//   [1-9]?\d    -> 0-99   (so "07" or "010" are rejected - they are ambiguous)
const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';

/** Four octets separated by dots, e.g. 8.8.8.8 */
export const IPV4 = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);

// IPv6 has no regex here on purpose: a fully correct IPv6 regex is ~600
// characters long. We use Node's built-in net.isIPv6() instead (see detect.js).

/**
 * Domain name, e.g. "example.com" or "xn--bcher-kva.example" (punycode).
 *   (?=.{1,253}$)              whole name is at most 253 characters
 *   (?!-)[a-z0-9-]{1,63}(?<!-) each label: 1-63 chars, not starting/ending with "-"
 *   \.                         labels are separated by dots
 *   [a-z]{2,63} | xn--...      the last label (TLD) is letters, or a punycode TLD
 * Run this AFTER lowercasing and converting to ASCII.
 */
export const DOMAIN =
  /^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/** Anything that starts like "scheme://". Captures the scheme name. */
export const URL_SCHEME = /^([a-z][a-z0-9+.-]*):\/\//i;
