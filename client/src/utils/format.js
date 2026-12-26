// format.js - small helpers for showing data.

/** Names people see. The API sends ids; unknown ids are shown as they are. */
export const SOURCE_LABELS = Object.freeze({
  virustotal: 'VirusTotal',
  abuseipdb: 'AbuseIPDB',
  otx: 'AlienVault OTX',
  urlhaus: 'URLhaus',
});

export function sourceLabel(id) {
  return SOURCE_LABELS[id] ?? id;
}

/** Names for IOC types. */
const TYPE_LABELS = Object.freeze({
  ipv4: 'IPv4 address',
  ipv6: 'IPv6 address',
  domain: 'Domain',
  url: 'URL',
  md5: 'MD5 hash',
  sha1: 'SHA1 hash',
  sha256: 'SHA256 hash',
});

export function typeLabel(type) {
  return TYPE_LABELS[type] ?? type;
}

/** "clean" -> "Clean" */
export function capitalize(text) {
  return text ? text[0].toUpperCase() + text.slice(1) : '';
}

const VERDICTS = new Set(['clean', 'suspicious', 'malicious', 'unknown']);

/** The verdict if we know it, otherwise "unknown". Safe to use in a class name. */
export function knownVerdict(verdict) {
  return VERDICTS.has(verdict) ? verdict : 'unknown';
}

/** What happened when we asked a source, in words. */
const STATUS_TEXT = Object.freeze({
  ok: 'answered',
  not_found: 'never seen it',
  unsupported: 'not applicable',
  rate_limited: 'rate limited',
  timeout: 'timed out',
  auth_error: 'key problem',
  error: 'error',
  skipped: 'skipped',
});

export function statusText(status) {
  return STATUS_TEXT[status] ?? status;
}

/** Did we want an answer, but something went wrong? */
const PROBLEMS = new Set(['rate_limited', 'timeout', 'auth_error', 'error']);
export const isProblem = (status) => PROBLEMS.has(status);

/** Only https links from the API are ever shown as links. */
export function safeLink(url) {
  return typeof url === 'string' && url.startsWith('https://') ? url : null;
}

/** 75 -> "1 min 15 s", 30 -> "30 s" */
export function formatSeconds(seconds) {
  if (!(seconds > 0)) return '0 s';
  const min = Math.floor(seconds / 60);
  const sec = Math.round(seconds % 60);
  if (min === 0) return `${sec} s`;
  return sec === 0 ? `${min} min` : `${min} min ${sec} s`;
}
