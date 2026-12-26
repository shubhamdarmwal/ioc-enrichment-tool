import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, within, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../App.jsx';
import { POLL_INTERVAL_MS } from '../hooks/useBulkJob.js';
import { stubFetch, eicarResult } from './fakeApi.js';

const JOB_ID = '0b5e7c1a-1111-4222-8333-444455556666';

const ipResult = (ip, verdict = 'clean', riskScore = 0) =>
  eicarResult({ ioc: { original: ip, value: ip, type: 'ipv4', defanged: ip.replaceAll('.', '[.]'), notes: [], reservedRange: null }, verdict, riskScore });

const started = { jobId: JOB_ID, status: 'running', total: 3, invalid: 1, duplicatesRemoved: 1, estimatedSeconds: 60 };

function jobView(step) {
  const items = [
    step >= 1 ? { input: '8.8.8.8', status: 'done', result: ipResult('8.8.8.8') } : { input: '8.8.8.8', status: 'running' },
    { input: 'not-an-ioc', status: 'invalid', error: { code: 'INVALID_IOC', message: 'Unrecognized indicator.' } },
    step >= 2 ? { input: '1[.]1[.]1[.]1', status: 'done', result: ipResult('1.1.1.1', 'suspicious', 40) } : { input: '1[.]1[.]1[.]1', status: 'pending' },
  ];
  const done = step >= 2;
  return {
    ...started,
    status: done ? 'done' : 'running',
    done: items.filter((i) => i.status !== 'pending' && i.status !== 'running').length,
    estimatedSecondsLeft: done ? 0 : 60,
    items,
  };
}

/** A fake API whose job moves one step further on every check. */
function fakeJobApi(extra = {}) {
  let step = 0;
  return stubFetch({
    'POST /api/jobs': () => [202, started],
    [`GET /api/jobs/${JOB_ID}`]: () => jobView(step++),
    ...extra,
  });
}

const user = () => userEvent.setup({ advanceTimers: vi.advanceTimersByTime });

async function startBulk(u) {
  await u.click(screen.getByRole('textbox'));
  await u.paste('8.8.8.8\nnot-an-ioc\n1[.]1[.]1[.]1\n8.8.8.8 x');
  await u.click(screen.getByRole('button', { name: /Start bulk job/ }));
}

const jobGets = (fake) => fake.mock.calls.filter(([url]) => url === `/api/jobs/${JOB_ID}`).length;

describe('App: bulk jobs', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
  });

  it('starts a job, checks every 2 seconds, fills the table and stops when done', async () => {
    const fake = fakeJobApi();
    const u = user();
    render(<App />);
    await startBulk(u);

    expect(JSON.parse(fake.mock.calls.find(([url]) => url === '/api/jobs')[1].body)).toEqual({ input: '8.8.8.8\nnot-an-ioc\n1[.]1[.]1[.]1\n8.8.8.8 x' });
    const section = await screen.findByRole('region', { name: 'Bulk job' });
    expect(await within(section).findByText(/1 of 3 done/)).toBeInTheDocument();
    expect(within(section).getByText(/1 not an IOC, 1 duplicate removed/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Bulk job running…' })).toBeDisabled();

    await act(() => vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS));
    expect(await within(section).findByText(/2 of 3 done/)).toBeInTheDocument();
    await act(() => vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS));
    expect(await within(section).findByText('Done: 3 of 3.')).toBeInTheDocument();

    const rows = within(section).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);
    expect(within(rows[0]).getByText('8[.]8[.]8[.]8')).toBeInTheDocument();
    expect(within(rows[1]).getByText('Unrecognized indicator.')).toBeInTheDocument();
    expect(within(rows[1]).queryByRole('button')).toBeNull();
    expect(within(rows[2]).getByText('Suspicious')).toBeInTheDocument();

    // no more checks once the job is done
    const checks = jobGets(fake);
    await act(() => vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS * 3));
    expect(jobGets(fake)).toBe(checks);
  });

  it('offers the CSV download, also while the job is running', async () => {
    fakeJobApi();
    const u = user();
    render(<App />);
    await startBulk(u);
    const link = await screen.findByRole('link', { name: 'Export CSV (so far)' });
    expect(link).toHaveAttribute('href', `/api/jobs/${JOB_ID}/export.csv`);
    expect(link).toHaveAttribute('download');
  });

  it('opens the verdict card of a clicked row', async () => {
    fakeJobApi();
    const u = user();
    render(<App />);
    await startBulk(u);
    // the first check still shows 8.8.8.8 running; the next one has its result
    await screen.findByText(/1 of 3 done/);
    await act(() => vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS));
    await u.click(await screen.findByRole('button', { name: 'Show details for 8[.]8[.]8[.]8' }));
    const card = screen.getByRole('article', { name: 'Lookup result' });
    expect(within(card).getAllByText('8[.]8[.]8[.]8').length).toBeGreaterThan(0);
  });

  it("shows the server's message when the job can't start", async () => {
    stubFetch({
      'POST /api/jobs': () => [429, { error: { code: 'TOO_MANY_JOBS', message: '3 jobs are already running. Try again when one has finished.', retryAfterSec: 30 } }],
    });
    const u = user();
    render(<App />);
    await startBulk(u);
    expect(await screen.findByRole('alert')).toHaveTextContent('3 jobs are already running');
    expect(screen.getByRole('button', { name: /Start bulk job/ })).toBeEnabled();
  });

  it('keeps the job on screen during a single lookup', async () => {
    fakeJobApi({
      'POST /api/detect': (b) => ({ valid: true, original: b.ioc, type: 'md5', value: b.ioc, defanged: b.ioc, notes: [], reservedRange: null, sources: [] }),
      'POST /api/lookup': () => eicarResult(),
    });
    const u = user();
    render(<App />);
    await startBulk(u);
    await screen.findByRole('region', { name: 'Bulk job' });

    await u.clear(screen.getByRole('textbox'));
    await u.type(screen.getByRole('textbox'), '44d88612fea8a8f36de82e1278abb02f');
    await u.click(screen.getByRole('button', { name: 'Look up' }));
    expect(await screen.findByRole('article', { name: 'Lookup result' })).toHaveTextContent('68/100');
    expect(screen.getByRole('region', { name: 'Bulk job' })).toBeInTheDocument();
  });

  it('stops checking when the page is closed', async () => {
    const fake = fakeJobApi();
    const u = user();
    const { unmount } = render(<App />);
    await startBulk(u);
    await screen.findByText(/1 of 3 done/);
    const checks = jobGets(fake);
    unmount();
    await act(() => vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS * 3));
    expect(jobGets(fake)).toBe(checks);
  });
});
