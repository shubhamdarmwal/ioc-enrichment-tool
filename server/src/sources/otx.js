// otx.js - look up an IOC on AlienVault OTX (Open Threat Exchange).
//
// OTX is a community where analysts publish "pulses": threat reports that
// group related indicators (IPs, domains, hashes...) with tags, malware
// families and MITRE ATT&CK techniques. We read the "general" section,
// which says how many pulses mention the IOC and whether OTX allow-lists it.
//
// Docs: https://otx.alienvault.com/api
// Free, with generous (undocumented) limits. It can be slow.
//
// WHAT WE LEARNED FROM REAL RESPONSES
// - Pulse counts are noisy. Harmless names like example.com appear in dozens
//   of pulses because people paste them into reports. So OTX's own
//   allow-list ("validation") wins over the pulse count.
// - Popularity ranks (Akamai, Majestic, Alexa) are NOT a safety signal:
//   popular sites get hacked too. We keep them as facts only.
// - For a subdomain (www.example.com) the "domain" section is empty; the
//   "hostname" section has the data.
// - OTX lists at most 50 pulses, and the count stops at 50.
//
// SECURITY NOTES
// - Read-only GET on a fixed host; the IOC is encoded into the path, and
//   lib/http.js refuses any other host (SSRF).
// - Private / reserved IPs (and URLs pointing at them) are never sent.
// - Key in the X-OTX-API-KEY header, never in the URL.
// - Pulses are written by anyone, so every string is untrusted: we keep only
//   what we need, check types, cut lengths, and build links ourselves.

import { fetchJson } from '../lib/http.js';
import { STATUS, ERROR_CODE, safeError } from '../lib/errors.js';
import { IOC_TYPES } from '../ioc/detect.js';
import { VERDICT, okResult, notFoundResult, failedResult } from './sourceResult.js';

export const SOURCE = 'otx';
const LABEL = 'AlienVault OTX';
const API = 'https://otx.alienvault.com/api/v1/indicators';
const WEB = 'https://otx.alienvault.com';

export const SUPPORTED_TYPES = Object.freeze([
  IOC_TYPES.IPV4,
  IOC_TYPES.IPV6,
  IOC_TYPES.DOMAIN,
  IOC_TYPES.URL,
  IOC_TYPES.MD5,
  IOC_TYPES.SHA1,
  IOC_TYPES.SHA256,
]);

// Per-source score: 20 + 10 points per pulse, capped at 100. Same bands as
// the other sources (suspicious from 25, malicious from 75):
//   1 pulse   -> 30 (suspicious)
//   6 pulses  -> 80 (malicious)
// An allow-listed IOC is clean whatever the count. The combined score
// across all sources is built in Phase 3.
const BASE_POINTS = 20;
const POINTS_PER_PULSE = 10;
const SUSPICIOUS_FROM = 25;
const MALICIOUS_FROM = 75;
const MAX_LISTED = 50;

// "validation" sources that really mean "this is known to be harmless".
const ALLOW_LIST_SOURCES = new Set(['whitelist', 'false_positive']);
// "validation" sources that only say "this is popular".
const POPULARITY_SOURCES = new Set(['akamai', 'majestic', 'alexa']);

const PULSE_ID = /^[a-f0-9]{24}$/;
const ATTACK_ID = /^T\d{4}(?:\.\d{3})?$/;

/** OTX's name for each IOC type, in its URLs. */
export function otxSection(ioc) {
  switch (ioc.type) {
    case IOC_TYPES.IPV4:
      return 'IPv4';
    case IOC_TYPES.IPV6:
      return 'IPv6';
    case IOC_TYPES.DOMAIN:
      // 3+ labels (www.example.com) is a hostname to OTX. This also sends
      // names like example.co.uk to "hostname", which still finds them.
      return ioc.value.split('.').length >= 3 ? 'hostname' : 'domain';
    case IOC_TYPES.URL:
      return 'url';
    default:
      return 'file';
  }
}

/** The API address. The IOC is always encoded, so it can't change the path. */
export function apiUrl(ioc) {
  return `${API}/${otxSection(ioc)}/${encodeURIComponent(ioc.value)}/general`;
}

/** The OTX web page for this IOC, built from OUR template. */
export function webLink(ioc) {
  const section = otxSection(ioc);
  const page = section === 'IPv4' || section === 'IPv6' ? 'ip' : section;
  return `${WEB}/indicator/${page}/${encodeURIComponent(ioc.value)}`;
}

// ---------- small helpers for untrusted response data ----------

function text(value, max = 200) {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim().slice(0, max) : null;
}

function list(value) {
  return Array.isArray(value) ? value : [];
}

/** Unique, non-empty values, at most `max` of them. */
function unique(values, max) {
  return [...new Set(values.filter(Boolean))].slice(0, max);
}

/** Turn the pulse count and allow-list into a verdict, a score and one short line. */
export function describePulses({ pulseCount, allowListed, allowListReasons }) {
  const pulses = pulseCount >= MAX_LISTED ? `${MAX_LISTED}+ pulses` : `${pulseCount} pulse${pulseCount === 1 ? '' : 's'}`;

  if (allowListed) {
    const why = allowListReasons[0] ?? 'allow-listed';
    const summary = pulseCount > 0 ? `In ${pulses}, but allow-listed by OTX (${why})` : `Allow-listed by OTX (${why})`;
    return { verdict: VERDICT.CLEAN, score: 0, summary };
  }
  if (pulseCount === 0) {
    // No reports is "no opinion", not "clean".
    return { verdict: VERDICT.UNKNOWN, score: null, summary: 'Not in any OTX threat pulse' };
  }

  const score = Math.min(100, BASE_POINTS + pulseCount * POINTS_PER_PULSE);
  let verdict = VERDICT.CLEAN;
  if (score >= MALICIOUS_FROM) verdict = VERDICT.MALICIOUS;
  else if (score >= SUSPICIOUS_FROM) verdict = VERDICT.SUSPICIOUS;
  return { verdict, score, summary: `Referenced in ${pulses}` };
}

/**
 * Turn OTX's JSON into a SourceResult. Kept separate from the network call
 * so tests can feed it saved sample responses.
 */
export function normalizeOtx(body, { ioc, latencyMs = null }) {
  const info = body?.pulse_info;
  if (!info || typeof info !== 'object' || !Number.isInteger(info.count) || info.count < 0) {
    return failedResult({
      source: SOURCE,
      status: STATUS.ERROR,
      error: safeError(ERROR_CODE.BAD_RESPONSE, `${LABEL} response did not have the expected format.`),
      link: webLink(ioc),
      latencyMs,
    });
  }

  const validation = list(body.validation).filter((v) => v && typeof v === 'object');
  const allowList = validation.filter((v) => ALLOW_LIST_SOURCES.has(v.source));
  const pulses = list(info.pulses).filter((p) => p && typeof p === 'object');

  const details = {
    pulseCount: info.count,
    allowListed: allowList.length > 0,
    allowListReasons: unique(allowList.map((v) => text(v.name, 80)), 3),
    popularity: unique(
      validation.filter((v) => POPULARITY_SOURCES.has(v.source)).map((v) => text(v.message, 80)),
      3,
    ),
    topPulses: pulses.slice(0, 5).map((p) => ({
      name: text(p.name, 120),
      created: text(p.created, 40),
      tags: unique(list(p.tags).map((t) => text(t, 40)), 5),
      link: PULSE_ID.test(p.id ?? '') ? `${WEB}/pulse/${p.id}` : null,
    })),
    malwareFamilies: unique(
      pulses.flatMap((p) => list(p.malware_families).map((m) => text(m?.display_name, 60))),
      10,
    ),
    attackIds: unique(
      pulses.flatMap((p) => list(p.attack_ids).map((a) => (ATTACK_ID.test(a?.id ?? '') ? a.id : null))),
      10,
    ),
    adversaries: unique(pulses.map((p) => text(p.adversary, 80)), 5),
    country: text(body.country_name, 60),
    asn: text(body.asn, 80),
  };

  const { verdict, score, summary } = describePulses(details);
  return okResult({ source: SOURCE, verdict, score, summary, details, link: webLink(ioc), latencyMs });
}

/**
 * Look up one IOC on OTX.
 *
 * @param {object} ioc  a valid result from detectIoc()
 * @param {object} options
 * @param {string|null} options.apiKey
 * @param {number} [options.timeoutMs=8000]
 * @param {number} [options.retryBaseMs]   passed to fetchJson (tests use 0)
 * @returns {Promise<import('./sourceResult.js').SourceResult>}
 */
export async function lookup(ioc, { apiKey, timeoutMs = 8000, retryBaseMs }) {
  if (!SUPPORTED_TYPES.includes(ioc.type)) {
    return failedResult({
      source: SOURCE,
      status: STATUS.UNSUPPORTED,
      error: safeError(ERROR_CODE.UNSUPPORTED_TYPE, `${LABEL} does not check ${ioc.type} indicators.`),
    });
  }
  if (ioc.reservedRange) {
    // Second line of defence: the caller should already have stopped this.
    return failedResult({
      source: SOURCE,
      status: STATUS.SKIPPED,
      error: safeError(ERROR_CODE.PRIVATE_ADDRESS, 'Private or reserved address - not sent to third-party APIs.'),
    });
  }
  if (!apiKey) {
    return failedResult({
      source: SOURCE,
      status: STATUS.SKIPPED,
      error: safeError(ERROR_CODE.NO_API_KEY, `No ${LABEL} API key configured (set OTX_API_KEY in server/.env).`),
    });
  }

  const res = await fetchJson(apiUrl(ioc), {
    sourceLabel: LABEL,
    keyEnvName: 'OTX_API_KEY',
    headers: { 'X-OTX-API-KEY': apiKey },
    timeoutMs,
    retryBaseMs,
  });

  if (!res.ok) {
    if (res.status === STATUS.NOT_FOUND) {
      return notFoundResult({ source: SOURCE, summary: `${LABEL} has no record of this indicator`, link: webLink(ioc), latencyMs: res.latencyMs });
    }
    return failedResult({ source: SOURCE, status: res.status, error: res.error, link: webLink(ioc), latencyMs: res.latencyMs });
  }

  return normalizeOtx(res.data, { ioc, latencyMs: res.latencyMs });
}
