// app.js - builds the Express app, WITHOUT starting it.
//
// Keeping "build" (here) apart from "start" (index.js) lets the tests load
// the app and send it requests with supertest, without opening a real port.

import express from 'express';
import { healthRouter } from './routes/health.js';
import { lookupRouter } from './routes/lookup.js';
import { notFound } from './middleware/notFound.js';
import { errorHandler } from './middleware/errorHandler.js';

/** The largest request body we accept. One IOC is at most 2048 characters. */
export const BODY_LIMIT = '50kb';

/**
 * @param {object} [options]
 * @param {object} [options.keys]        API keys, e.g. config
 * @param {number} [options.timeoutMs]
 * @param {Function} [options.enrich]    tests can swap in a fake
 * @param {readonly object[]} [options.sources]  tests can swap in fake sources
 */
export function createApp(options = {}) {
  const app = express();

  // Don't advertise "X-Powered-By: Express": it only helps attackers pick exploits.
  app.disable('x-powered-by');

  // Parse JSON bodies, refusing anything over the limit.
  app.use(express.json({ limit: BODY_LIMIT }));

  app.use('/api/health', healthRouter(options));
  app.use('/api/lookup', lookupRouter(options));

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
