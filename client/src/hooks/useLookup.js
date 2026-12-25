// useLookup.js - one full lookup (POST /api/lookup) and its state.

import { useCallback, useEffect, useRef, useState } from 'react';
import { lookup } from '../api/client.js';

/**
 * @returns {{
 *   status: 'idle' | 'loading' | 'done' | 'error',
 *   result: object | null,
 *   error: import('../api/client.js').ApiError | null,
 *   run: (ioc: string) => void,
 *   reset: () => void,
 * }}
 */
export function useLookup() {
  const [state, setState] = useState({ status: 'idle', result: null, error: null });
  const controllerRef = useRef(null);

  // Leaving the page cancels a lookup that is still running.
  useEffect(() => () => controllerRef.current?.abort(), []);

  const run = useCallback((ioc) => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setState({ status: 'loading', result: null, error: null });
    lookup(ioc, { signal: controller.signal })
      .then((result) => setState({ status: 'done', result, error: null }))
      .catch((error) => {
        if (error?.name !== 'AbortError') setState({ status: 'error', result: null, error });
      });
  }, []);

  const reset = useCallback(() => {
    controllerRef.current?.abort();
    setState({ status: 'idle', result: null, error: null });
  }, []);

  return { ...state, run, reset };
}
