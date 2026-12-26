// index.js - starts the REST API.
//
//   npm start          (from the repo root)
//   curl -X POST http://localhost:4000/api/lookup -H "Content-Type: application/json" -d "{\"ioc\":\"8.8.8.8\"}"
//
// It listens on 127.0.0.1 (this computer only) by default, so other devices
// on your network can't use your API keys through it. Set HOST in
// server/.env only if you really want to expose it.

import { config } from './config.js';
import { createApp } from './app.js';
import { SOURCES } from './sources/index.js';
import { createThrottles } from './services/throttle.js';
import { openStore } from './services/store.js';
import { fileURLToPath } from 'node:url';

// The built web page, if `npm run build` has been run.
const CLIENT_DIR = fileURLToPath(new URL('../../client/dist', import.meta.url));

// Saved results and limit counts. null = switched off or not usable: createApp then uses memory.
const store = config.saveResults ? await openStore({ file: config.dataFile, onProblem: console.error }) : null;
const saved = store ? { cache: store.cache, throttles: createThrottles(SOURCES, { stateFor: store.limitState }) } : {};

const app = createApp({ keys: config, timeoutMs: config.requestTimeoutMs, clientDir: CLIENT_DIR, ...saved });

const server = app.listen(config.port, config.host, () => {
  console.log(`IOCyou API listening on http://${config.host}:${config.port}`);
  const missing = SOURCES.filter((s) => !config[s.keyName]).map((s) => s.label);
  if (missing.length > 0) console.log(`No API key for: ${missing.join(', ')} (those sources will be skipped).`);
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`Port ${config.port} is already in use. Stop the other program or set PORT in server/.env.`);
  } else {
    console.error(`Could not start the server: ${err.message}`);
  }
  process.exitCode = 1;
});
