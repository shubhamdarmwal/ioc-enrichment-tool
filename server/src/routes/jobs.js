// jobs.js - bulk lookups.
//
//   POST /api/jobs      { "input": "8.8.8.8, evil[.]com\n44d88612fea8a8f36de82e1278abb02f" }
//     202  the job has started: { jobId, status, total, invalid, duplicatesRemoved, estimatedSeconds }
//     400  the request is wrong (no "input", over 50 IOCs...)
//     422  none of the entries is an IOC we recognise
//     429  too many jobs already running (or too many started from this IP)
//
//   GET /api/jobs/:id
//     200  progress and every result so far (see services/jobs.js view())
//     404  no such job, or it finished more than 1 hour ago
//
// The job logic itself lives in services/jobs.js.

import { Router } from 'express';
import { z } from 'zod';

/** The text box can hold 50 IOCs; the 50 kB body limit applies first anyway. */
export const BULK_INPUT_MAX_LENGTH = 50_000;

/** How long to tell a client to wait when all job slots are busy. */
const BUSY_RETRY_AFTER_SEC = 30;

export const jobSchema = z.strictObject({
  input: z.string().trim().min(1, 'input must not be empty').max(BULK_INPUT_MAX_LENGTH, `input must be at most ${BULK_INPUT_MAX_LENGTH} characters`),
});

const STATUS_FOR = { TOO_MANY_IOCS: 400, NO_VALID_IOCS: 422, TOO_MANY_JOBS: 429 };

export function jobsRouter({ jobs }) {
  const router = Router();

  router.post('/', (req, res) => {
    const parsed = jobSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      const message = parsed.error.issues[0]?.message ?? 'Invalid request body.';
      return res.status(400).json({ error: { code: 'INVALID_REQUEST', message: `Expected { "input": "..." }: ${message}` } });
    }

    const outcome = jobs.create(parsed.data.input);
    if (!outcome.ok) {
      const error = { code: outcome.code, message: outcome.message };
      if (outcome.code === 'TOO_MANY_JOBS') {
        res.set('Retry-After', String(BUSY_RETRY_AFTER_SEC));
        error.retryAfterSec = BUSY_RETRY_AFTER_SEC;
      }
      return res.status(STATUS_FOR[outcome.code]).json({ error });
    }

    const { jobId, status, total, invalid, duplicatesRemoved, estimatedSecondsLeft } = outcome.job;
    res.location(`/api/jobs/${jobId}`);
    return res.status(202).json({ jobId, status, total, invalid, duplicatesRemoved, estimatedSeconds: estimatedSecondsLeft });
  });

  router.get('/:id', (req, res) => {
    const job = jobs.get(req.params.id);
    if (!job) {
      return res.status(404).json({ error: { code: 'JOB_NOT_FOUND', message: 'No such job. Finished jobs are deleted after 1 hour.' } });
    }
    // Progress changes all the time: never let a browser or proxy keep a copy.
    res.set('Cache-Control', 'no-store');
    return res.json(job);
  });

  return router;
}
