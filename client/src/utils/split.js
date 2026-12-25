// split.js - how many IOCs did the user paste?
//
// This is ONLY used to decide the button: one entry -> "Look up", several ->
// "Start bulk job (N IOCs)". The server does the real split, refanging and
// duplicate check (server/src/services/jobs.js splitBulkInput). Keep these
// rules the same as there.

export function splitEntries(text) {
  return String(text ?? '')
    .replace(/([[({])[ \t]*(\.|dot|:\/\/|:|\/)[ \t]*([\])}])/gi, '$1$2$3')
    .replace(/[ \t]+dot[ \t]+/gi, '.')
    .split(/[\s,]+/)
    .filter((part) => part !== '');
}

/** The number of different entries, ignoring exact repeats. */
export function countEntries(text) {
  return new Set(splitEntries(text)).size;
}
