// Runs the real command line as a separate program. Without API keys no
// source is asked, so these tests never touch the network.
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const CLI = fileURLToPath(new URL('../../scripts/lookup-cli.js', import.meta.url));
// Values that start with "your_" count as "no key", and win over server/.env.
const NO_KEYS = Object.fromEntries(['ABUSEIPDB', 'VIRUSTOTAL', 'OTX', 'URLHAUS'].map((s) => [`${s}_API_KEY`, 'your_key']));

let dir;
beforeAll(() => { dir = mkdtempSync(path.join(tmpdir(), 'iocyou-test-')); });
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function cli(...args) {
  return new Promise((resolve) => {
    const env = { ...process.env, INIT_CWD: dir, ...NO_KEYS, SAVE_RESULTS: 'off', NO_COLOR: '1' };
    execFile(process.execPath, [CLI, ...args], { env }, (err, stdout, stderr) => resolve({ code: err?.code ?? 0, stdout, stderr }));
  });
}

describe('lookup --json', () => {
  it('prints only JSON, one item per input, and keeps going after a bad one', async () => {
    const { code, stdout, stderr } = await cli('--json', 'not-an-ioc', '192.168.1.10', '8[.]8[.]8[.]8');
    expect(code).toBe(0);
    const items = JSON.parse(stdout);
    expect(items.map((i) => [i.input, i.status])).toEqual([
      ['not-an-ioc', 'invalid'],
      ['192.168.1.10', 'done'],
      ['8[.]8[.]8[.]8', 'done'],
    ]);
    expect(items[0].error.code).toBe('INVALID_IOC');
    expect(items[1].result).toMatchObject({ verdict: 'unknown', ioc: { reservedRange: expect.stringContaining('Private') } });
    expect(items[2].result).toMatchObject({ verdict: 'unknown', riskScore: null, ioc: { value: '8.8.8.8', defanged: '8[.]8[.]8[.]8' } });
    expect(items[2].result.sources.map((s) => s.status)).toEqual(['skipped', 'skipped', 'skipped', 'skipped']);
    expect(stderr).toContain('no API keys found'); // messages never mix with the JSON
  });

  it('is a list even for one input', async () => {
    expect(JSON.parse((await cli('--json', '10.0.0.1')).stdout)).toHaveLength(1);
  });

  it('with --detect-only gives just the type', async () => {
    const { stdout, stderr } = await cli('--json', '--detect-only', 'hxxps://evil[.]com/x');
    expect(JSON.parse(stdout)).toEqual([
      {
        input: 'hxxps://evil[.]com/x',
        status: 'done',
        result: { ioc: expect.objectContaining({ type: 'url', value: 'https://evil.com/x', defanged: 'hxxps://evil[.]com/x' }) },
      },
    ]);
    expect(stderr).toBe('');
  });
});

describe('lookup --file', () => {
  beforeAll(() => writeFileSync(path.join(dir, 'list.txt'), '192.168.1.10\n\nnot-an-ioc\n8[.]8[.]8[.]8\n8.8.8.8\n'));

  it('checks every line once, in order, and sums up at the end', async () => {
    const { code, stdout, stderr } = await cli('--file', 'list.txt'); // found in the folder npm was started in
    expect(code).toBe(0);
    expect(stdout.match(/^▶.*$/gm)).toEqual(['▶ [1/3] 192.168.1.10', '▶ [2/3] not-an-ioc', '▶ [3/3] 8[.]8[.]8[.]8']);
    expect(stderr).toContain('Checking 3 entries (1 duplicate skipped).');
    expect(stderr).toContain('Done: 2 unknown, 1 invalid');
  });

  it('works with --json: progress goes to the error output', async () => {
    const { stdout, stderr } = await cli('--json', '--detect-only', '--file', path.join(dir, 'list.txt'), '10.0.0.1');
    expect(JSON.parse(stdout).map((i) => i.input)).toEqual(['10.0.0.1', '192.168.1.10', 'not-an-ioc', '8[.]8[.]8[.]8']);
    expect(stderr).toContain('4 of 4 checked');
    expect(stderr).toContain('Done: 3 detected, 1 invalid');
  });

  it('stops with a clear message when the file is missing', async () => {
    const { code, stdout, stderr } = await cli('--file', 'nope.txt');
    expect(code).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toMatch(/nope\.txt: the file does not exist\./);
    expect(stderr).not.toContain('Usage:');
  });

  it('does not let a line control the terminal', async () => {
    writeFileSync(path.join(dir, 'evil.txt'), '\u001b[2Jhidden\u202Etxt\n');
    const { stdout } = await cli('--detect-only', '--file', 'evil.txt');
    expect(stdout).toContain('?[2Jhidden?txt');
    expect(stdout).not.toMatch(/[\u001b\u202e]/);
  });
});

describe('lookup options', () => {
  it.each([[['--jsn', '8.8.8.8'], "Unknown option '--jsn'"], [[], 'Usage:']])('%j: explains the problem on the error output', async (args, text) => {
    const { code, stdout, stderr } = await cli(...args);
    expect(code).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toContain(text);
  });

  it('--help prints the usage and is not an error', async () => {
    const { code, stdout } = await cli('--help');
    expect(code).toBe(0);
    expect(stdout).toContain('--json');
  });

  it('still prints text without --json', async () => {
    const { stdout } = await cli('--detect-only', '1[.]1[.]1[.]1');
    expect(stdout).toMatch(/Type\s+ipv4/);
    expect(stdout).toMatch(/Normalized\s+1\.1\.1\.1/);
  });
});
