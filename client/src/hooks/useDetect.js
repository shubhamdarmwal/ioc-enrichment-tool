// useDetect.js - live type detection while the user types.
//
// Waits until typing pauses for 300 ms, then asks POST /api/detect (which
// calls no threat-intel API). A newer keystroke cancels the older request, so
// an old answer can never overwrite a newer one.

import { useEffect, useState } from 'react';
import { detect } from '../api/client.js';

export const DETECT_DELAY_MS = 300;

/**
 * @param {string} text      the text in the box
 * @param {boolean} enabled  false when there is more than one entry (bulk mode)
 * @returns {{ status: 'idle' | 'checking' | 'done' | 'error', result: object | null }}
 */
export function useDetect(text, enabled) {
  const [state, setState] = useState({ status: 'idle', result: null });
  const value = text.trim();

  useEffect(() => {
    if (!enabled || value === '') {
      setState({ status: 'idle', result: null });
      return undefined;
    }
    const controller = new AbortController();
    setState((s) => ({ status: 'checking', result: s.result }));
    const timer = setTimeout(() => {
      detect(value, { signal: controller.signal })
        .then((result) => setState({ status: 'done', result }))
        .catch((err) => {
          if (err?.name !== 'AbortError') setState({ status: 'error', result: null });
        });
    }, DETECT_DELAY_MS);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [value, enabled]);

  return state;
}
