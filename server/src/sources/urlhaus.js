// urlhaus.js - look up an IOC on URLhaus (by abuse.ch).
//
// URLhaus is a public list of links that are, or were, used to spread
// malware. We can ask it three questions:
//   - a URL:             is this exact link listed?
//   - a domain or IPv4:  are any listed links hosted there?
//   - an MD5 or SHA256:  was this file spread by a listed link?
//
// Docs: https://urlhaus-api.abuse.ch/
// Free for not-for-profit use. Needs a free Auth-Key from https://auth.abuse.ch/
//
// GOOD TO KNOW
// - URLhaus only lists BAD things. "Not listed" means "no data", never "clean".
// - A listed domain is not always a bad domain: anyone can upload a bad file
//   to GitHub. So a host match scores lower than an exact link match.
// - The docs only mention IPv4, domains, MD5 and SHA256, so IPv6 and SHA1
//   are reported as unsupported.
// - It answers HTTP 200 even when it knows nothing; the real result is in
//   the "query_status" field ("ok", "no_results", "invalid_url"...).
// - It returns at most 100 links per host or file, and sometimes fewer than
//   its own count (example.com: count 6, 1 link returned).
// - A wrong key gets HTTP 403, a missing key HTTP 401 (checked 2026-12-26).
//
// SECURITY NOTES
// - Lookups use POST, but they only READ. Nothing is submitted for listing.
// - The IOC goes in the form body, encoded, to one of three fixed addresses.
//   lib/http.js refuses any other host (SSRF).
// - Private / reserved IPs (and URLs pointing at them) are never sent.
// - Key in the Auth-Key header, never in the URL.
// - The answer is untrusted: we check types, cut lengths and never use a
//   link from it. It contains live malware addresses, so we don't keep those.

import { fetchJson } from '../lib/http.js';
import { STATUS, ERROR_CODE, safeError } from '../lib/errors.js';
import { IOC_TYPES } from '../ioc/detect.js';
import { okResult, notFoundResult, failedResult } from './sourceResult.js';
import { urlhausSubScore, verdictForScore } from '../scoring/score.js';

export const SOURCE = 'urlhaus';
const LABEL = 'URLhaus';
const API = 'https://urlhaus-api.abuse.ch/v1';
const WEB = 'https://urlhaus.abuse.ch';

export const SUPPORTED_TYPES = Object.freeze([
  IOC_TYPES.IPV4,
  IOC_TYPES.DOMAIN,
  IOC_TYPES.URL,
  IOC_TYPES.MD5,
  IOC_TYPES.SHA256,
]);

/** Which question to ask for each IOC type: the address and the form field. */
export function apiRequest(ioc) {
  switch (ioc.type) {
    case IOC_TYPES.URL:
      return { kind: 'url', url: `${API}/url/`, form: { url: ioc.value } };
    case IOC_TYPES.MD5:
      return { kind: 'file', url: `${API}/payload/`, form: { md5_hash: ioc.value } };
    case IOC_TYPES.SHA256:
      return { kind: 'file', url: `${API}/payload/`, form: { sha256_hash: ioc.value } };
    default: // IPv4 or domain
      return { kind: 'host', url: `${API}/host/`, form: { host: ioc.value } };
  }
}

/** The URLhaus search page for this IOC, built from OUR template. */
export function webLink(ioc) {
  return `${WEB}/browse.php?search=${encodeURIComponent(ioc.value)}`;
}

// ---------- small helpers for untrusted response data ----------

function text(value, max = 80) {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim().slice(0, max) : null;
}

/** Only the objects in a list. Anything else becomes an empty list. */
function objects(value) {
  return Array.isArray(value) ? value.filter((v) => v && typeof v === 'object') : [];
}

/** Unique, non-empty values, at most `max` of them. */
function unique(values, max) {
  return [...new Set(values.filter(Boolean))].slice(0, max);
}

function tagsOf(entry) {
  return Array.isArray(entry.tags) ? entry.tags.map((t) => text(t, 40)) : [];
}

/** url_count can arrive as a number or as text ("12"). Anything else -> null. */
function wholeNumber(value) {
  if (typeof value === 'string' && /^\d{1,9}$/.test(value)) return Number(value);
  return Number.isInteger(value) && value >= 0 ? value : null;
}

/** "1 malware link", "12 malware links" */
function links(count) {
  return `${count} malware link${count === 1 ? '' : 's'}`;
}

// ---------- one reader per question ----------

function readUrl(body) {
  const urlStatus = ['online', 'offline'].includes(body.url_status) ? body.url_status : 'unknown';
  const details = {
    kind: 'url',
    urlStatus,
    threat: text(body.threat),
    tags: unique(tagsOf(body), 10),
    malwareFamilies: unique(objects(body.payloads).map((p) => text(p.signature, 60)), 10),
    firstSeen: text(body.date_added, 40),
  };
  const state = urlStatus === 'unknown' ? 'online status unknown' : `currently ${urlStatus}`;
  return { details, online: urlStatus === 'online', summary: `This exact link is listed as spreading malware (${state})` };
}

function readHost(body) {
  const listed = objects(body.urls);
  const urlCount = wholeNumber(body.url_count) ?? listed.length;
  if (urlCount === 0) return null; // "ok" without any link makes no sense
  const onlineCount = listed.filter((u) => u.url_status === 'online').length;
  const details = {
    kind: 'host',
    urlCount,
    onlineCount,
    tags: unique(listed.flatMap(tagsOf), 10),
    firstSeen: text(body.firstseen, 40),
  };
  // We may only get some of the links, so say how many we could check.
  const checked = urlCount > listed.length ? ` of ${listed.length} checked` : '';
  return { details, online: onlineCount > 0, summary: `Hosts ${links(urlCount)} (${onlineCount}${checked} online)` };
}

function readFile(body) {
  const signature = text(body.signature, 60);
  const urlCount = wholeNumber(body.url_count) ?? objects(body.urls).length;
  const details = {
    kind: 'file',
    urlCount,
    malwareFamilies: signature ? [signature] : [],
    fileType: text(body.file_type, 20),
    firstSeen: text(body.firstseen, 40),
  };
  const family = signature ? ` (${signature})` : '';
  return { details, online: false, summary: `Known malware file${family}, spread by ${links(urlCount)}` };
}

const READERS = { url: readUrl, host: readHost, file: readFile };

/**
 * Turn URLhaus's JSON into a SourceResult. Kept separate from the network
 * call so tests can feed it saved sample responses.
 */
export function normalizeUrlhaus(body, { ioc, latencyMs = null }) {
  const link = webLink(ioc);
  const failed = (code, message) =>
    failedResult({ source: SOURCE, status: STATUS.ERROR, error: safeError(code, message), link, latencyMs });

  // The docs' own host example spells the field "query_staus", so accept both.
  const queryStatus = body?.query_status ?? body?.query_staus;

  if (queryStatus === 'no_results') {
    return notFoundResult({ source: SOURCE, summary: 'Not listed on URLhaus', link, latencyMs });
  }
  if (['invalid_url', 'invalid_host', 'invalid_md5', 'invalid_sha256'].includes(queryStatus)) {
    return failed(ERROR_CODE.UPSTREAM_ERROR, `${LABEL} could not read this indicator.`);
  }

  const { kind } = apiRequest(ioc);
  const reading = queryStatus === 'ok' ? READERS[kind](body) : null;
  if (!reading) {
    return failed(ERROR_CODE.BAD_RESPONSE, `${LABEL} response did not have the expected format.`);
  }

  const score = urlhausSubScore({ kind, online: reading.online });
  return okResult({
    source: SOURCE,
    verdict: verdictForScore(score),
    score,
    summary: reading.summary,
    details: reading.details,
    link,
    latencyMs,
  });
}

/**
 * Look up one IOC on URLhaus.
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
      error: safeError(ERROR_CODE.NO_API_KEY, `No ${LABEL} API key configured (set URLHAUS_API_KEY in server/.env).`),
    });
  }

  const { url, form } = apiRequest(ioc);
  const res = await fetchJson(url, {
    sourceLabel: LABEL,
    keyEnvName: 'URLHAUS_API_KEY',
    headers: { 'Auth-Key': apiKey },
    form,
    timeoutMs,
    retryBaseMs,
  });

  if (!res.ok) {
    // URLhaus says "not listed" with no_results, not with HTTP 404. A 404
    // means the address itself is gone, so report a problem, not "no data".
    const gone = res.status === STATUS.NOT_FOUND;
    return failedResult({
      source: SOURCE,
      status: gone ? STATUS.ERROR : res.status,
      error: gone ? safeError(ERROR_CODE.UPSTREAM_ERROR, `${LABEL} returned HTTP 404.`) : res.error,
      link: webLink(ioc),
      latencyMs: res.latencyMs,
    });
  }

  return normalizeUrlhaus(res.data, { ioc, latencyMs: res.latencyMs });
}
