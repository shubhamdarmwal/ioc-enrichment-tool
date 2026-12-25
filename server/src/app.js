// app.js - builds the Express app, WITHOUT starting it.
//
// Keeping "build" (here) apart from "start" (index.js) lets the tests load
// the app and send it requests with supertest, without opening a real port.

import { existsSync } from 'node:fs';
import path from 'node:path';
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
import { jobsRouter } from './routes/jobs.js';
import { detectRouter } from './routes/detect.js';
import { createJobStore } from './services/jobs.js';

/** New bulk jobs allowed per IP per minute (PLAN section 7). Polling is not limited. */
export const JOBS_LIMIT_PER_MINUTE = 5;

/**
 * Detect calls per IP per minute. Detection costs no API quota, but the page
 * calls it while you type, so the limit is high; it only stops a flood.
 */
export const DETECT_LIMIT_PER_MINUTE = 120;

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
 * @param {number} [options.jobsRateLimit]     new bulk jobs per IP per minute (default 5)
 * @param {object} [options.jobs]              bulk job store; a new one by default
 * @param {number} [options.detectRateLimit]   detect calls per IP per minute (default 120)
 * @param {string|null} [options.clientDir]    folder with the built web page (client/dist); served when it exists
 */
export function createApp(options = {}) {
  const app = express();
  // One cache and one set of throttles for the whole app, shared by every request.
  const routeOptions = {
    ...options,
    cache: options.cache === undefined ? createCache() : options.cache,
    throttles: options.throttles === undefined ? createThrottles(options.sources ?? SOURCES) : options.throttles,
  };
  // Bulk jobs use the same cache and throttles as single lookups, so a job
  // and a single lookup never both spend VirusTotal's 4 a minute.
  routeOptions.jobs =
    options.jobs ??
    createJobStore({
      enrich: options.enrich,
      lookupOptions: {
        keys: options.keys,
        timeoutMs: options.timeoutMs,
        sources: options.sources ?? SOURCES,
        cache: routeOptions.cache,
        throttles: routeOptions.throttles,
      },
    });

  // Don't advertise "X-Powered-By: Express": it only helps attackers pick exploits.
  app.disable('x-powered-by');

  // Security headers (CSP, nosniff, no framing, ...) on every response.
  app.use(securityHeaders({ production: options.production }));

  // Rate limit lookups before we even parse the body.
  app.use('/api/lookup', createRateLimiter({ limit: options.lookupRateLimit }));
  // Only STARTING a job is limited; the page polls GET /api/jobs/:id often.
  app.post('/api/jobs', createRateLimiter({ limit: options.jobsRateLimit ?? JOBS_LIMIT_PER_MINUTE }));
  app.use('/api/detect', createRateLimiter({ limit: options.detectRateLimit ?? DETECT_LIMIT_PER_MINUTE }));

  // Parse JSON bodies, refusing anything over the limit.
  app.use(express.json({ limit: BODY_LIMIT }));

  app.use('/api/health', healthRouter(routeOptions));
  app.use('/api/detect', detectRouter(routeOptions));
  app.use('/api/lookup', lookupRouter(routeOptions));
  app.use('/api/sources/status', sourcesStatusRouter(routeOptions));
  app.use('/api/jobs', jobsRouter(routeOptions));

  // The built React page (npm run build), on the same address as the API.
  // Same address = no CORS setup needed. In development Vite serves the page
  // instead (npm run dev:client), so this folder may not exist.
  const indexHtml = options.clientDir ? path.join(options.clientDir, 'index.html') : null;
  if (indexHtml && existsSync(indexHtml)) {
    app.use(express.static(options.clientDir, { index: 'index.html' }));
    // Any other page address gets the page too; /api/... keeps its JSON 404.
    app.get(/^(?!\/api(\/|$)).*/, (req, res) => res.sendFile(indexHtml));
  }

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
