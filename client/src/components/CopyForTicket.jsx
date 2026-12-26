// CopyForTicket.jsx - copies the result as plain text, ready for a ticket.
//
// Browsers only allow copying on https or on this computer (localhost), and
// can refuse it. Then we show the text in a box, so it can be copied by hand.

import { useEffect, useRef, useState } from 'react';
import { ticketText } from '../utils/ticket.js';

const MESSAGE_MS = 2500;

export function CopyForTicket({ result }) {
  const [state, setState] = useState('idle'); // idle | copied | blocked
  const timer = useRef(null);
  useEffect(() => () => clearTimeout(timer.current), []);

  async function copy() {
    clearTimeout(timer.current);
    try {
      await navigator.clipboard.writeText(ticketText(result));
      setState('copied');
      timer.current = setTimeout(() => setState('idle'), MESSAGE_MS);
    } catch {
      setState('blocked');
    }
  }

  return (
    <div className="copy-ticket">
      <button type="button" className="secondary" onClick={copy}>
        Copy for ticket
      </button>
      {/* Always on the page, so screen readers announce the text when it changes. */}
      <span role="status" className="muted small">
        {state === 'copied' && '✓ Copied'}
        {state === 'blocked' && 'Your browser blocked copying. Select the text below and copy it.'}
      </span>
      {state === 'blocked' && (
        <textarea
          readOnly
          rows={10}
          aria-label="Text for the ticket"
          value={ticketText(result)}
          onFocus={(e) => e.target.select()}
        />
      )}
    </div>
  );
}
