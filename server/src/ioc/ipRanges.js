// ipRanges.js - recognise private and reserved IP addresses.
//
// Some IP ranges are not on the public internet: home/office networks
// (192.168.x.x), your own machine (127.0.0.1), documentation examples, etc.
// We NEVER send these to threat-intel APIs because:
//   1. Threat feeds have no useful data about them (wasted quota).
//   2. Sending a company's internal IPs to a third party leaks information.
//
// A "CIDR" range like 10.0.0.0/8 means "every address whose first 8 bits
// match 10.x.x.x". Node's built-in net.BlockList can check ranges for us.

import { BlockList } from 'node:net';

// [address, prefix length, family, human-readable label]
const RESERVED_RANGES = [
  // ---- IPv4 ----
  ['0.0.0.0', 8, 'ipv4', '"This network" (RFC 1122)'],
  ['10.0.0.0', 8, 'ipv4', 'Private network (RFC 1918)'],
  ['100.64.0.0', 10, 'ipv4', 'Carrier-grade NAT (RFC 6598)'],
  ['127.0.0.0', 8, 'ipv4', 'Loopback / this computer (RFC 1122)'],
  ['169.254.0.0', 16, 'ipv4', 'Link-local (RFC 3927)'],
  ['172.16.0.0', 12, 'ipv4', 'Private network (RFC 1918)'],
  ['192.0.0.0', 24, 'ipv4', 'IETF protocol assignments (RFC 6890)'],
  ['192.0.2.0', 24, 'ipv4', 'Documentation range TEST-NET-1 (RFC 5737)'],
  ['192.168.0.0', 16, 'ipv4', 'Private network (RFC 1918)'],
  ['198.18.0.0', 15, 'ipv4', 'Benchmark testing (RFC 2544)'],
  ['198.51.100.0', 24, 'ipv4', 'Documentation range TEST-NET-2 (RFC 5737)'],
  ['203.0.113.0', 24, 'ipv4', 'Documentation range TEST-NET-3 (RFC 5737)'],
  ['224.0.0.0', 4, 'ipv4', 'Multicast (RFC 5771)'],
  ['240.0.0.0', 4, 'ipv4', 'Reserved / broadcast (RFC 1112)'],

  // ---- IPv6 ----
  ['::', 128, 'ipv6', 'Unspecified address (RFC 4291)'],
  ['::1', 128, 'ipv6', 'Loopback / this computer (RFC 4291)'],
  ['::ffff:0:0', 96, 'ipv6', 'IPv4-mapped address (RFC 4291)'],
  ['fc00::', 7, 'ipv6', 'Unique local / private network (RFC 4193)'],
  ['fe80::', 10, 'ipv6', 'Link-local (RFC 4291)'],
  ['ff00::', 8, 'ipv6', 'Multicast (RFC 4291)'],
  ['2001:db8::', 32, 'ipv6', 'Documentation range (RFC 3849)'],
];

// Build one BlockList per range so we can report WHICH range matched.
const RANGE_CHECKERS = RESERVED_RANGES.map(([address, prefix, family, label]) => {
  const list = new BlockList();
  list.addSubnet(address, prefix, family);
  return { family, label, list };
});

/**
 * Check whether an IP is private/reserved.
 * @param {string} ip      a VALID IP address (validate first!)
 * @param {'ipv4'|'ipv6'} family
 * @returns {string|null}  a label like "Private network (RFC 1918)", or null if public
 */
export function getReservedRange(ip, family) {
  for (const checker of RANGE_CHECKERS) {
    if (checker.family === family && checker.list.check(ip, family)) {
      return checker.label;
    }
  }
  return null;
}
