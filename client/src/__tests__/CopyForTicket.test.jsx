import { describe, it, expect, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { VerdictCard } from '../components/VerdictCard.jsx';
import { ticketText } from '../utils/ticket.js';
import { eicarResult } from './fakeApi.js';

/** Replace only navigator.clipboard. undefined = the browser has none (plain http). */
function stubClipboard(clipboard) {
  vi.stubGlobal('navigator', Object.create(window.navigator, { clipboard: { value: clipboard } }));
}

async function clickCopy() {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Copy for ticket' }));
  });
}

describe('Copy for ticket', () => {
  it('copies the text and says so for a moment', async () => {
    vi.useFakeTimers();
    const writeText = vi.fn().mockResolvedValue();
    stubClipboard({ writeText });
    const result = eicarResult();
    render(<VerdictCard result={result} />);
    expect(screen.getByRole('status')).toBeEmptyDOMElement();

    await clickCopy();
    expect(writeText).toHaveBeenCalledExactlyOnceWith(ticketText(result));
    expect(screen.getByRole('status')).toHaveTextContent('Copied');

    act(() => vi.advanceTimersByTime(3000));
    expect(screen.getByRole('status')).toBeEmptyDOMElement();
  });

  it.each([
    ['refuses', { writeText: () => Promise.reject(new Error('NotAllowedError')) }],
    ['has no clipboard', undefined],
  ])('shows the text to copy by hand when the browser %s', async (_, clipboard) => {
    stubClipboard(clipboard);
    const result = eicarResult();
    render(<VerdictCard result={result} />);
    await clickCopy();
    expect(screen.getByRole('status')).toHaveTextContent('blocked copying');
    expect(screen.getByRole('textbox', { name: 'Text for the ticket' })).toHaveValue(ticketText(result));
  });

  it('forgets the "Copied" message when a new result arrives', async () => {
    stubClipboard({ writeText: vi.fn().mockResolvedValue() });
    const { rerender } = render(<VerdictCard result={eicarResult()} />);
    await clickCopy();
    expect(screen.getByRole('status')).toHaveTextContent('Copied');
    rerender(<VerdictCard result={eicarResult({ generatedAt: '2026-12-25T08:00:00.000Z' })} />);
    expect(screen.getByRole('status')).toBeEmptyDOMElement();
  });
});
