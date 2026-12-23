// lookup.js - POST /api/lookup  { "ioc": "8.8.8.8" }  ->  one LookupResult.
//
// Status codes:
//   200  a verdict, INCLUDING "unknown" or partial failures (that is a real
//        answer, not a server error)
//   400  the request itself is wrong (not JSON, no "ioc", too long...)
//   422  the request is fine, but the text is not an IOC we recognise
// 5xx is only ever for bugs in our own code (see errorHandler.js).

import { Router } from 'express';
import { z } from 'zod';
import { enrich as realEnrich } from '../services/enrich.js';
import { MAX_INPUT_LENGTH } from '../ioc/patterns.js';

/**
 * A single lookup waits at most this long for a source's turn (e.g. VirusTotal
 * after 4 lookups in a minute). Past that, that source answers rate_limited
 * with a 'try again in N seconds' message, so the page never hangs.
 */
export const LOOKUP_MAX_WAIT_MS = 10_000;

/** What a lookup request must look like. Unknown fields are refused. */
export const lookupSchema = z.strictObject({
  ioc: z.string().trim().min(1, 'ioc must not be empty').max(MAX_INPUT_LENGTH, `ioc must be at most ${MAX_INPUT_LENGTH} characters`),
});

export function lookupRouter({ enrich = realEnrich, keys, timeoutMs, sources, cache, throttles, maxWaitMs = LOOKUP_MAX_WAIT_MS } = {}) {
  const router = Router();

  router.post('/', async (req, res) => {
    const parsed = lookupSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      // Our own short message from the schema, not zod's full error object.
      const message = parsed.error.issues[0]?.message ?? 'Invalid request body.';
      return res.status(400).json({ error: { code: 'INVALID_REQUEST', message: `Expected { "ioc": "..." }: ${message}` } });
    }

    const outcome = await enrich(parsed.data.ioc, { keys, timeoutMs, sources, cache, throttles, maxWaitMs });
    if (!outcome.ok) return res.status(422).json({ error: outcome.error });
    return res.json(outcome.result);
  });

  return router;
}
