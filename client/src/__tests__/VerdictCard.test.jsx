import { describe, it, expect } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { VerdictCard } from '../components/VerdictCard.jsx';
import { eicarResult } from './fakeApi.js';

describe('VerdictCard', () => {
  it('shows the verdict, risk, confidence and reasons', () => {
    render(<VerdictCard result={eicarResult()} />);
    const card = screen.getByRole('article', { name: 'Lookup result' });
    expect(within(card).getAllByText('Malicious')[0]).toHaveClass('badge-malicious');
    expect(screen.getByRole('meter', { name: 'Risk score' })).toHaveAttribute('aria-valuenow', '68');
    expect(screen.getByText('68/100')).toBeInTheDocument();
    expect(screen.getByText('Confidence: medium')).toBeInTheDocument();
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

  it('lists every source, with weights, cached tags and safe vendor links', () => {
    render(<VerdictCard result={eicarResult()} />);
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
    expect(screen.getByText(/no score/)).toBeInTheDocument();
    expect(screen.queryByRole('meter')).toBeNull();
  });
});
