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
