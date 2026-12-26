import { describe, expect, it } from 'vitest';
import { createCache } from '../../src/services/cache.js';
import { uniqueItems } from '../../src/services/jobs.js';
import { dailyLimitWarnings, describeList, summarize } from '../../src/services/listSummary.js';
import { createThrottles } from '../../src/services/throttle.js';

const sources = [
  { id: 'vt', label: 'VT', keyName: 'vtKey', supports: ['ipv4', 'domain'], limits: { perMinute: 4, perDay: 3 } },
  { id: 'ab', label: 'AB', keyName: 'abKey', supports: ['ipv4'], limits: { perDay: 100 } },
];
const keys = { vtKey: 'k', abKey: 'k' };
const { items } = uniqueItems(['8.8.8.8', '1.1.1.1', 'example.com', '9.9.9.9', 'example.org', '10.0.0.1', 'not-an-ioc']);

describe('describeList', () => {
  it('counts the entries, and the time for the ones that need asking', () => {
    // 5 lookups at 4 a minute
    expect(describeList(items, 2, { sources, keys })).toBe("Checking 7 entries (2 duplicates skipped). This can take up to about 2 minutes, because of the sources' limits.");
  });

  it('gives no time when nothing has to wait', () => {
    expect(describeList(uniqueItems(['10.0.0.1']).items, 0, { sources, keys })).toBe('Checking 1 entry.');
    expect(describeList(items, 0, { sources, keys: {} })).toBe('Checking 7 entries.');
  });
});

describe('dailyLimitWarnings', () => {
  it('warns about a source without enough lookups left, counting what was used', async () => {
    const throttles = createThrottles(sources);
    await throttles.vt.schedule(async () => {});
    expect(dailyLimitWarnings(items, { sources, keys, throttles })).toEqual([
      'VT: 5 lookups needed, but only 2 left today. The rest get no VT answer. Run the list again after midnight UTC to add them.',
    ]);
  });

  it('does not count saved answers', () => {
    const cache = createCache();
    for (const key of ['ipv4:8.8.8.8', 'domain:example.com']) cache.set(`vt:${key}`, {}, 1000);
    expect(dailyLimitWarnings(items, { sources, keys, cache, throttles: createThrottles(sources) })).toEqual([]);
  });
});

describe('summarize', () => {
  it('puts the worst first and leaves out zeros', () => {
    expect(summarize(['clean', 'invalid', 'malicious', 'clean'])).toBe('Done: 1 malicious, 2 clean, 1 invalid');
  });
});
