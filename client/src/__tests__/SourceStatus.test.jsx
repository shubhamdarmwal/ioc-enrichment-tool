import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { SourceStatus } from '../components/SourceStatus.jsx';
import { App } from '../App.jsx';
import { stubFetch } from './fakeApi.js';

const vt = (throttle, configured = true) => ({
  id: 'virustotal',
  label: 'VirusTotal',
  configured,
  throttle: { perMinute: 4, perDay: 500, usedLastMinute: 0, waiting: 0, usedToday: 0, pausedForSec: 0, ...throttle },
});
const otx = { id: 'otx', label: 'AlienVault OTX', configured: true, throttle: null };

const lines = () => screen.getAllByRole('listitem').map((li) => li.textContent);

describe('SourceStatus', () => {
  it('shows how much of each limit is used, and nothing for sources without limits', () => {
    render(<SourceStatus sources={[vt({ usedLastMinute: 3, usedToday: 120 }), otx]} />);
    expect(lines()).toEqual(['VirusTotal 3 of 4 this minute, 120 of 500 today']);
  });

  it('fills the bar with the limit that is closest to full', () => {
    const width = () => document.querySelector('.limit-fill').style.width;
    const { rerender } = render(<SourceStatus sources={[vt({ usedLastMinute: 1, usedToday: 5 })]} />);
    expect(width()).toBe('25%'); // 1 of 4 this minute
    rerender(<SourceStatus sources={[vt({ usedLastMinute: 0, usedToday: 450 })]} />);
    expect(width()).toBe('90%'); // 450 of 500 today
    rerender(<SourceStatus sources={[vt({ waiting: 2 })]} />);
    expect(width()).toBe('100%');
  });

  it('says VirusTotal is busy while lookups wait, with the bulk job time left', () => {
    render(<SourceStatus sources={[vt({ usedLastMinute: 4, waiting: 6 })]} bulkSecondsLeft={95} />);
    expect(lines()).toEqual(['VirusTotal 6 lookups waiting (bulk job, about 1 min 35 s left)']);
    expect(screen.getByRole('listitem')).toHaveClass('warn');
  });

  it('explains a pause, a used-up day and a missing key', () => {
    const { rerender } = render(<SourceStatus sources={[vt({ pausedForSec: 30 })]} />);
    expect(lines()).toEqual(['VirusTotal asked us to slow down, paused for 30 s']);
    rerender(<SourceStatus sources={[vt({ usedToday: 500 })]} />);
    expect(lines()[0]).toContain("today's 500 lookups are used up");
    rerender(<SourceStatus sources={[vt({}, false)]} />);
    expect(lines()).toEqual(['VirusTotal no API key, skipped']);
  });

  it('shows nothing before the status has loaded', () => {
    const { container } = render(<SourceStatus sources={null} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('is loaded by the page when it opens', async () => {
    stubFetch({ 'GET /api/sources/status': () => ({ sources: [vt({ usedToday: 7 }), otx] }) });
    render(<App />);
    expect(await screen.findByText('0 of 4 this minute, 7 of 500 today')).toBeInTheDocument();
  });

  it('the page still works when the status call fails', async () => {
    stubFetch({ 'GET /api/sources/status': () => [500, { error: { code: 'INTERNAL_ERROR', message: 'x' } }] });
    render(<App />);
    expect(screen.getByRole('textbox')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
