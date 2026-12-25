// useBulkJob.js - start a bulk job, then ask for its progress every 2 seconds.
//
// The next check is only planned AFTER the previous answer arrived, so checks
// never pile up on a slow connection. Checking stops when the job is done,
// when something goes wrong, or when the page is closed.

import { useCallback, useEffect, useRef, useState } from 'react';
import { getJob, startJob } from '../api/client.js';

export const POLL_INTERVAL_MS = 2000;

/**
 * @returns {{
 *   status: 'idle' | 'starting' | 'running' | 'done' | 'error',
 *   job: object | null,      the latest GET /api/jobs/:id answer
 *   error: import('../api/client.js').ApiError | null,
 *   start: (text: string) => void,
 *   reset: () => void,
 * }}
 */
export function useBulkJob() {
  const [state, setState] = useState({ status: 'idle', job: null, error: null });
  const timerRef = useRef(null);
  const controllerRef = useRef(null);
  // Every start() gets a new number; answers for an older job are ignored.
  const runRef = useRef(0);

  const stop = useCallback(() => {
    runRef.current += 1;
    clearTimeout(timerRef.current);
    controllerRef.current?.abort();
  }, []);

  useEffect(() => stop, [stop]);

  const start = useCallback(
    (text) => {
      stop();
      const run = runRef.current;
      setState({ status: 'starting', job: null, error: null });

      const fail = (error) => {
        if (error?.name === 'AbortError' || run !== runRef.current) return;
        setState((s) => ({ status: 'error', job: s.job, error }));
      };

      const poll = (jobId) => {
        const controller = new AbortController();
        controllerRef.current = controller;
        getJob(jobId, { signal: controller.signal })
          .then((job) => {
            if (run !== runRef.current) return;
            const done = job.status === 'done';
            setState({ status: done ? 'done' : 'running', job, error: null });
            if (!done) timerRef.current = setTimeout(() => poll(jobId), POLL_INTERVAL_MS);
          })
          .catch(fail);
      };

      startJob(text)
        .then((started) => {
          if (run !== runRef.current) return;
          // Show the job at once; the first check follows right away.
          setState({ status: 'running', job: { ...started, done: 0, items: [], estimatedSecondsLeft: started.estimatedSeconds }, error: null });
          poll(started.jobId);
        })
        .catch(fail);
    },
    [stop],
  );

  const reset = useCallback(() => {
    stop();
    setState({ status: 'idle', job: null, error: null });
  }, [stop]);

  return { ...state, start, reset };
}
