import { describe, it, expect } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { VerdictCard } from '../components/VerdictCard.jsx';
import { eicarResult } from './fakeApi.js';

describe('VerdictCard', () => {
  it('shows the verdict, risk, confidence and reasons', () => {
    render(<VerdictCard result={eicarResult()} />);
    const card = screen.getByRole('article', { name: 'Lookup result' });
    expect(card).toHaveClass('tone-malicious');
    expect(within(card).getAllByText('Malicious')[0]).toHaveClass('verdict-word');
    expect(card).toHaveTextContent('68/100');
    expect(screen.getByRole('meter', { name: 'Risk score' })).toHaveAttribute('aria-valuenow', '68');
    expect(card).toHaveTextContent('MD5 hash · Confidence: medium');
    expect(screen.getByRole('heading', { name: 'Why?' })).toBeInTheDocument();
    expect(screen.getByText('Confidence medium: the sources disagree.')).toBeInTheDocument();
  });

  it('shows the IOC defanged, never as a link', () => {
    const result = eicarResult({ ioc: { ...eicarResult().ioc, value: 'https://evil.com/x', type: 'url', defanged: 'hxxps://evil[.]com/x' } });
    render(<VerdictCard result={result} />);
    expect(screen.getByText('hxxps://evil[.]com/x')).toBeInTheDocument();
    expect(screen.queryByText('https://evil.com/x')).toBeNull();
    expect(screen.queryByRole('link', { name: /evil/ })).toBeNull();
  });

  it('shows one card per source with its answer in words', () => {
    render(<VerdictCard result={eicarResult()} />);
    const cards = within(screen.getByRole('list', { name: 'Answer from each source' })).getAllByRole('listitem');
    expect(cards.map((c) => c.querySelector('.source-answer').textContent)).toEqual(['Malicious', 'Not applicable', 'Clean']);
    expect(cards[0]).toHaveTextContent('66/68 engines: malicious');
    expect(cards[2]).toHaveTextContent('cached');
  });

  it('never shows a failed or silent source as clean', () => {
    const answers = [
      ['timeout', 'Timed out', true],
      ['auth_error', 'Key problem', true],
      ['rate_limited', 'Rate limited', true],
      ['error', 'Error', true],
      ['skipped', 'Skipped', false],
      ['not_found', 'Never seen it', false],
      ['ok', 'No data', false], // answered, but knows nothing about it
    ];
    for (const [status, word, problem] of answers) {
      const sources = [{ source: 'virustotal', status, verdict: 'unknown', score: null, summary: 'A message', link: null, cached: false }];
      const { unmount } = render(<VerdictCard result={eicarResult({ sources })} />);
      const card = screen.getByText(word).closest('li');
      expect(card).toHaveClass('tone-unknown');
      expect(card.classList.contains('source-problem')).toBe(problem);
      unmount();
    }
  });

  it('warns at the top when a source could not answer, and only then', () => {
    const { unmount } = render(<VerdictCard result={eicarResult()} />);
    expect(screen.queryByText(/could not answer/)).toBeNull();
    unmount();
    const sources = eicarResult().sources.map((s, i) => (i === 0 ? { ...s, status: 'timeout', verdict: 'unknown', score: null } : s));
    render(<VerdictCard result={eicarResult({ verdict: 'clean', riskScore: 0, sources })} />);
    expect(screen.getByText('1 of 3 sources could not answer, so this may be incomplete.')).toBeInTheDocument();
  });

  it('shows an unexpected verdict as Unknown', () => {
    render(<VerdictCard result={eicarResult({ verdict: 'x" onclick' })} />);
    expect(screen.getByRole('article', { name: 'Lookup result' })).toHaveClass('tone-unknown');
    expect(screen.getByText('Unknown', { selector: '.verdict-word' })).toBeInTheDocument();
  });

  it('keeps the full table closed until you open it', async () => {
    render(<VerdictCard result={eicarResult()} />);
    const summary = screen.getByText('Full source table');
    expect(summary.closest('details')).not.toHaveAttribute('open');
    await userEvent.click(summary);
    expect(summary.closest('details')).toHaveAttribute('open');
  });

  it('lists every source, with weights, cached tags and safe vendor links', async () => {
    render(<VerdictCard result={eicarResult()} />);
    await userEvent.click(screen.getByText('Full source table'));
    const rows = screen.getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).getByRole('rowheader').textContent)).toEqual(['VirusTotal', 'AbuseIPDB', 'AlienVault OTX']);
    expect(within(rows[0]).getByText('0.71')).toBeInTheDocument();
    expect(within(rows[1]).getByText('not applicable')).toBeInTheDocument();
    expect(within(rows[2]).getByText('cached')).toBeInTheDocument();

    const vt = screen.getByRole('link', { name: 'VirusTotal' });
    expect(vt).toHaveAttribute('href', 'https://www.virustotal.com/gui/file/44d88612fea8a8f36de82e1278abb02f');
    expect(vt).toHaveAttribute('rel', 'noopener noreferrer');
    expect(vt).toHaveAttribute('target', '_blank');
  });

  it('never turns a non-https link into a link', () => {
    const base = eicarResult();
    const sources = base.sources.map((s, i) => (i === 0 ? { ...s, link: 'javascript:alert(1)' } : s));
    render(<VerdictCard result={{ ...base, sources }} />);
    expect(screen.queryByRole('link', { name: 'VirusTotal' })).toBeNull();
  });

  it('shows text from the API as text, never as HTML', () => {
    const result = eicarResult({ reasons: ['<img src=x onerror=alert(1)>'] });
    const { container } = render(<VerdictCard result={result} />);
    expect(screen.getByText('<img src=x onerror=alert(1)>')).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
  });

  it('says there is no score when no source had data', () => {
    render(<VerdictCard result={eicarResult({ verdict: 'unknown', riskScore: null, confidence: 'none', breakdown: [] })} />);
    expect(screen.getByText('No score')).toBeInTheDocument();
    expect(screen.queryByRole('meter')).toBeNull();
  });
});
