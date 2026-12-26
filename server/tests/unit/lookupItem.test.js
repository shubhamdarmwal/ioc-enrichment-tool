import { describe, expect, it } from 'vitest';
import { lookupItem, toSafeJson } from '../../src/services/lookupItem.js';

describe('lookupItem', () => {
  it('turns a crash into a generic error that leaks nothing', async () => {
    const item = await lookupItem('8.8.8.8', {}, async () => { throw new Error('secret request details'); });
    expect(item).toEqual({ input: '8.8.8.8', status: 'error', error: { code: 'INTERNAL_ERROR', message: 'This lookup failed unexpectedly.' } });
  });
});

describe('toSafeJson', () => {
  it('writes only plain ASCII, and reads back the same', () => {
    const value = { a: 'Größe \u202Etxt \u009b31m 😀 "quoted"\n' };
    const json = toSafeJson(value);
    expect(json).toMatch(/^[\n\x20-\x7e]*$/);
    expect(JSON.parse(json)).toEqual(value);
  });
});
