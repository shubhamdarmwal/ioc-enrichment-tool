// Runs the real command line as a separate program. Without API keys no
// source is asked, so these tests never touch the network.
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const CLI = fileURLToPath(new URL('../../scripts/lookup-cli.js', import.meta.url));
// Values that start with "your_" count as "no key", and win over server/.env.
const NO_KEYS = Object.fromEntries(['ABUSEIPDB', 'VIRUSTOTAL', 'OTX', 'URLHAUS'].map((s) => [`${s}_API_KEY`, 'your_key']));

function cli(...args) {
  return new Promise((resolve) => {
    const env = { ...process.env, ...NO_KEYS, SAVE_RESULTS: 'off', NO_COLOR: '1' };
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
