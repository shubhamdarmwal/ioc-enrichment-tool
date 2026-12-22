// refang.js - turn "defanged" indicators back into their real form.
//
// Analysts DEFANG indicators in reports and chats so nobody clicks them by
// accident:   http://evil.com/x   is written as   hxxp://evil[.]com/x
// Before we can validate an indicator we must REFANG it (undo the defanging).

// Each rule is [pattern, replacement]. Order matters: the longer "[://]" rule
// must run before the shorter "[:]" rule.
const REFANG_RULES = [
  // hxxp / hXXp / hxxps  ->  http / https
  [/\bhxxp(s?)/gi, 'http$1'],
  // fxp -> ftp (detect.js will then reject it: we only support http/https)
  [/\bfxp\b/gi, 'ftp'],

  // [://]  ->  ://
  [/\[\s*:\/\/\s*\]/g, '://'],
  // [:]  ->  :
  [/\[\s*:\s*\]/g, ':'],
  // [/]  ->  /
  [/\[\s*\/\s*\]/g, '/'],

  // [.]  (.)  {.}  ->  .
  [/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}/g, '.'],
  // [dot]  (dot)  {dot}  ->  .
  [/\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}/gi, '.'],
  // " dot " written with spaces, e.g. "evil dot com"
  [/\s+dot\s+/gi, '.'],
  // backslash-escaped dot, e.g. evil\.com
  [/\\\./g, '.'],
];

/**
 * Remove wrapping characters people often copy along with an indicator:
 * whitespace, quotes, <angle brackets>, and trailing punctuation like , ; .
 */
function stripWrapping(text) {
  return text
    .trim()
    .replace(/^["'`<(]+/, '')
    .replace(/["'`>),;.]+$/, '')
    .trim();
}

/**
 * Refang one indicator.
 * @param {string} input  e.g. "hxxps://evil[.]com/login"
 * @returns {{ value: string, wasDefanged: boolean }}
 *          value       - the cleaned, refanged text, e.g. "https://evil.com/login"
 *          wasDefanged - true if any defang notation was found and replaced
 */
export function refang(input) {
  const stripped = stripWrapping(String(input ?? ''));

  let value = stripped;
  for (const [pattern, replacement] of REFANG_RULES) {
    value = value.replace(pattern, replacement);
  }

  // Refanging can uncover new trailing punctuation (e.g. "evil[.]com[.]")
  value = stripWrapping(value);

  return { value, wasDefanged: value !== stripped };
}
