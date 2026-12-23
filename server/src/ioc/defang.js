// defang.js - make an IOC safe to DISPLAY, so nobody clicks it by accident.
//
// The opposite of refang.js: "https://evil.com" -> "hxxps://evil[.]com".
// This is only for showing an IOC to people. The real value is still used
// for lookups.

/** @param {string} value  a normalized IOC value from detectIoc() */
export function defang(value) {
  return value
    .replace(/^http(s?):\/\//i, (_, s) => `hxxp${s}://`)
    .replace(/\./g, '[.]');
}
