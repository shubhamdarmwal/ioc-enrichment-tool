import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { LIST_MAX_BYTES, readListFile } from '../../src/services/listFile.js';

let dir;
beforeEach(() => { dir = mkdtempSync(path.join(tmpdir(), 'iocyou-test-')); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function write(content, encoding) {
  const file = path.join(dir, 'list.txt');
  writeFileSync(file, content, encoding);
  return file;
}

describe('readListFile', () => {
  it('gives one entry per line, without empty lines or extra spaces', () => {
    expect(readListFile(write('8.8.8.8\r\n\r\n  evil[.]com \n\t\nevil dot com\r1.1.1.1'))).toEqual(['8.8.8.8', 'evil[.]com', 'evil dot com', '1.1.1.1']);
  });

  it('never splits a line, so a URL with a comma stays whole', () => {
    expect(readListFile(write('https://example.com/a,b?x=1'))).toEqual(['https://example.com/a,b?x=1']);
  });

  it.each([['utf8'], ['utf16le']])('reads a %s file that starts with a byte order mark', (encoding) => {
    expect(readListFile(write('\uFEFF8.8.8.8\r\n1.1.1.1\r\n', encoding))).toEqual(['8.8.8.8', '1.1.1.1']);
  });

  it('explains what is wrong with a file it cannot use', () => {
    expect(() => readListFile(path.join(dir, 'nope.txt'))).toThrow(/nope\.txt: the file does not exist\.$/);
    expect(() => readListFile(dir)).toThrow(/it is not a file\.$/);
    expect(() => readListFile(write('\n \n'))).toThrow(/it has no entries\.$/);
    expect(() => readListFile(write('x'.repeat(LIST_MAX_BYTES + 1)))).toThrow(/larger than 1 MB\.$/);
  });
});
