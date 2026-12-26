// listFile.js - reads a list of IOCs from a text file: one per line.
//
// Unlike text pasted into the page, a line is never split further, so a URL
// with a comma in it stays whole. Empty lines are skipped.

import { readFileSync, statSync } from 'node:fs';

/** Far more than a day of free lookups. Stops someone opening a huge file by mistake. */
export const LIST_MAX_BYTES = 1024 * 1024;

const PROBLEMS = { ENOENT: 'the file does not exist', EACCES: 'no permission to read it', EPERM: 'no permission to read it' };

/** Text files on Windows are often UTF-16 (PowerShell 5's Out-File). The first bytes tell. */
function decode(bytes) {
  const utf16 = bytes[0] === 0xff && bytes[1] === 0xfe;
  return new TextDecoder(utf16 ? 'utf-16le' : 'utf-8').decode(bytes); // also drops the BOM
}

/**
 * @param {string} file
 * @returns {string[]} the lines that are not empty, without spaces around them
 * @throws {Error} with a message that is safe and clear to show
 */
export function readListFile(file) {
  let bytes;
  try {
    const info = statSync(file);
    if (!info.isFile()) throw new Error('it is not a file');
    if (info.size > LIST_MAX_BYTES) throw new Error('it is larger than 1 MB');
    bytes = readFileSync(file);
  } catch (err) {
    throw new Error(`Could not read ${file}: ${PROBLEMS[err.code] ?? err.message}.`);
  }
  const lines = decode(bytes).split(/\r\n|\r|\n/).map((line) => line.trim()).filter((line) => line !== '');
  if (lines.length === 0) throw new Error(`Could not read ${file}: it has no entries.`);
  return lines;
}
