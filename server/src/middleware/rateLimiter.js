// rateLimiter.js - limits how often one IP address can call an endpoint.
//
// Each lookup can cost up to three upstream API calls, and VirusTotal's free
// tier allows only 4 a minute, so a client sending requests in a loop would
// use up our quota fast. Over the limit, we answer 429 in our usual JSON
// error shape and say how long to wait.

import { rateLimit } from 'express-rate-limit';

/** Lookups allowed per IP per minute (PLAN section 7). */
export const LOOKUP_LIMIT_PER_MINUTE = 30;

/**
 * @param {object} [options]
 * @param {number} [options.limit]     requests allowed per window
 * @param {number} [options.windowMs]  window length in milliseconds
 */
export function createRateLimiter({ limit = LOOKUP_LIMIT_PER_MINUTE, windowMs = 60_000 } = {}) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-8', // RateLimit-Policy and RateLimit headers
    legacyHeaders: false, // no old X-RateLimit-* headers
    handler(req, res) {
      const resetTime = req.rateLimit?.resetTime;
      const retryAfterSec = resetTime
        ? Math.max(1, Math.ceil((resetTime.getTime() - Date.now()) / 1000))
        : Math.ceil(windowMs / 1000);
      res.set('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: {
          code: 'RATE_LIMITED',
          message: `Too many requests. Try again in ${retryAfterSec} seconds.`,
          retryAfterSec,
        },
      });
    },
  });
}
