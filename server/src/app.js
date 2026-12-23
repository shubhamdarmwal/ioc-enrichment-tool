// app.js - builds the Express app, WITHOUT starting it.
//
// Keeping "build" (here) apart from "start" (index.js) lets the tests load
// the app and send it requests with supertest, without opening a real port.

import express from 'express';
import { healthRouter } from './routes/health.js';
import { lookupRouter } from './routes/lookup.js';
import { notFound } from './middleware/notFound.js';
import { errorHandler } from './middleware/errorHandler.js';
import { securityHeaders } from './middleware/security.js';
import { createRateLimiter } from './middleware/rateLimiter.js';
import { createCache } from './services/cache.js';
import { createThrottles } from './services/throttle.js';
import { SOURCES } from './sources/index.js';
import { sourcesStatusRouter } from './routes/sources.js';

/** The largest request body we accept. One IOC is at most 2048 characters. */
export const BODY_LIMIT = '50kb';

/**
 * @param {object} [options]
 * @param {object} [options.keys]        API keys, e.g. config
 * @param {number} [options.timeoutMs]
 * @param {Function} [options.enrich]    tests can swap in a fake
 * @param {readonly object[]} [options.sources]  tests can swap in fake sources
 * @param {number} [options.lookupRateLimit]   lookups per IP per minute (default 30)
 * @param {boolean} [options.production]       turns on HSTS (default: NODE_ENV)
 * @param {object|null} [options.cache]        result cache; a new one by default, null turns it off
 * @param {object|null} [options.throttles]    per-source limiters; built from the sources by default, null turns them off
 */
export function createApp(options = {}) {
  const app = express();
  // One cache and one set of throttles for the whole app, shared by every request.
  const routeOptions = {
    ...options,
    cache: options.cache === undefined ? createCache() : options.cache,
    throttles: options.throttles === undefined ? createThrottles(options.sources ?? SOURCES) : options.throttles,
  };

  // Don't advertise "X-Powered-By: Express": it only helps attackers pick exploits.
  app.disable('x-powered-by');

  // Security headers (CSP, nosniff, no framing, ...) on every response.
  app.use(securityHeaders({ production: options.production }));

  // Rate limit lookups before we even parse the body.
  app.use('/api/lookup', createRateLimiter({ limit: options.lookupRateLimit }));

  // Parse JSON bodies, refusing anything over the limit.
  app.use(express.json({ limit: BODY_LIMIT }));

  app.use('/api/health', healthRouter(routeOptions));
  app.use('/api/lookup', lookupRouter(routeOptions));
  app.use('/api/sources/status', sourcesStatusRouter(routeOptions));

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
