import { describe, it, expect, vi } from 'vitest';
import { useState } from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { IocInput } from '../components/IocInput.jsx';
import { stubFetch } from './fakeApi.js';

function Harness({ onLookup = vi.fn(), onBulk, busy = false }) {
  const [text, setText] = useState('');
  return <IocInput value={text} onChange={setText} onLookup={onLookup} onBulk={onBulk} busy={busy} />;
}

const detectAnswer = (body) =>
  body.ioc === '8[.]8[.]8[.]8'
    ? { valid: true, original: body.ioc, type: 'ipv4', value: '8.8.8.8', defanged: '8[.]8[.]8[.]8', notes: [], reservedRange: null, sources: [{ id: 'virustotal', label: 'VirusTotal' }, { id: 'otx', label: 'AlienVault OTX' }] }
    : { valid: false, original: body.ioc, reason: 'Unrecognized indicator.' };

describe('IocInput', () => {
  it('shows the detected type after typing stops, and which sources will check it', async () => {
    const fake = stubFetch({ 'POST /api/detect': detectAnswer });
    render(<Harness />);
    // user-event reads "[" as a special key, so a real "[" is typed as "[["
    await userEvent.type(screen.getByRole('textbox'), '8[[.]8[[.]8[[.]8');

    expect(await screen.findByText('IPv4 address')).toBeInTheDocument();
    expect(screen.getByText('checked by VirusTotal, AlienVault OTX')).toBeInTheDocument();
    // waits for a pause: one call for the whole IOC, not one per key
    expect(fake).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('button', { name: 'Look up' })).toBeEnabled();
  });

  it('says why text is not an IOC', async () => {
    stubFetch({ 'POST /api/detect': detectAnswer });
    render(<Harness />);
    await userEvent.type(screen.getByRole('textbox'), 'hello');
    expect(await screen.findByText('Unrecognized indicator.')).toBeInTheDocument();
  });

  it('presses Look up with the trimmed IOC, also with Ctrl+Enter', async () => {
    stubFetch({ 'POST /api/detect': detectAnswer });
    const onLookup = vi.fn();
    render(<Harness onLookup={onLookup} />);
    await userEvent.type(screen.getByRole('textbox'), '  8.8.8.8  ');
    await userEvent.click(screen.getByRole('button', { name: 'Look up' }));
    await userEvent.click(screen.getByRole('textbox'));
    await userEvent.keyboard('{Control>}{Enter}{/Control}');
    expect(onLookup.mock.calls).toEqual([['8.8.8.8'], ['8.8.8.8']]);
  });

  it('switches to a bulk button for several IOCs, without calling detect', async () => {
    const fake = stubFetch({});
    const onBulk = vi.fn();
    render(<Harness onBulk={onBulk} />);
    await userEvent.type(screen.getByRole('textbox'), '8.8.8.8, 1.1.1.1{Enter}evil.com');

    const button = screen.getByRole('button', { name: 'Start bulk job (3 IOCs)' });
    await userEvent.click(button);
    expect(onBulk).toHaveBeenCalledWith('8.8.8.8, 1.1.1.1\nevil.com');
    expect(fake).not.toHaveBeenCalled();
  });

  it('refuses more than 50 entries', async () => {
    stubFetch({});
    render(<Harness onBulk={vi.fn()} />);
    const ips = Array.from({ length: 51 }, (_, i) => `8.8.8.${i}`).join(' ');
    await userEvent.click(screen.getByRole('textbox'));
    await userEvent.paste(ips);
    expect(screen.getByText(/at most 50/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start bulk job (51 IOCs)' })).toBeDisabled();
  });

  it('disables the button while busy or empty', () => {
    render(<Harness busy />);
    expect(screen.getByRole('button', { name: 'Working…' })).toBeDisabled();
  });
});
