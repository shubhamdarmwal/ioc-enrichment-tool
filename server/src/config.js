// config.js - the ONE place where the app reads environment variables.
//
// Why one place? If every file read process.env directly, it would be hard to
// see which secrets the app needs, and easy to log one by accident.

import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// Load server/.env (if it exists) into process.env.
// process.loadEnvFile is built into Node 20.12+, so we don't need the "dotenv" package.
const ENV_PATH = fileURLToPath(new URL('../.env', import.meta.url));
if (existsSync(ENV_PATH)) {
  process.loadEnvFile(ENV_PATH);
}

/**
 * Read an API key from the environment.
 * Returns null when the key is missing or still the placeholder from .env.example,
 * so the rest of the app can simply check `if (!key)`.
 */
function readApiKey(name) {
  const value = process.env[name]?.trim();
  if (!value || value.startsWith('your_')) return null;
  return value;
}

/** Read a positive whole number, or fall back to a default. */
function readPositiveInt(name, fallback) {
  const parsed = Number.parseInt(process.env[name] ?? '', 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

/** A TCP port (1-65535), or a default. */
function readPort(name, fallback) {
  const port = readPositiveInt(name, fallback);
  return port <= 65535 ? port : fallback;
}

/** true unless the setting is off / false / no / 0. */
function readOnOff(name) {
  return !['off', 'false', 'no', '0'].includes(process.env[name]?.trim().toLowerCase());
}

// Object.freeze stops any other file from changing config at runtime.
export const config = Object.freeze({
  abuseipdbApiKey: readApiKey('ABUSEIPDB_API_KEY'),
  virustotalApiKey: readApiKey('VIRUSTOTAL_API_KEY'),
  otxApiKey: readApiKey('OTX_API_KEY'),
  urlhausApiKey: readApiKey('URLHAUS_API_KEY'),
  requestTimeoutMs: readPositiveInt('REQUEST_TIMEOUT_MS', 8000),
  // REST API (Phase 3). 127.0.0.1 = reachable from this computer only.
  port: readPort('PORT', 4000),
  host: process.env.HOST?.trim() || '127.0.0.1',
  // Saved results and limit counts (services/store.js).
  saveResults: readOnOff('SAVE_RESULTS'),
  dataFile: fileURLToPath(new URL('../data/iocyou.db', import.meta.url)),
});
