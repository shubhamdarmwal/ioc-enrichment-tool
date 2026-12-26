// store.js - keeps lookup results and limit counts in ONE local file, so they
// survive a restart and can be shared by the web server and the command line.
//
// The file is a SQLite database. SQLite is built into Node (node:sqlite), so
// there is nothing to install, and it is safe when two programs use the same
// file: a write waits until the other program's write is finished.
//
// What is in it: the IOCs you looked up, each source's cleaned-up answer, and
// when calls were made. Never an API key. The file is git-ignored.
//
// Rule: saving is a bonus, never a reason to fail. If the file can't be
// opened, we use memory as before. If it breaks later, the cache answers
// "nothing saved" and the limits keep counting in memory.

import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import * as weights from '../scoring/weights.js';
import { CACHE_MAX_ENTRIES } from './cache.js';

/** Raise this when the shape of a SourceResult, or how a sub-score is worked out, changes. */
const SAVED_FORMAT = 1;

/** How long to wait for the other program's write to finish. */
const BUSY_TIMEOUT_MS = 2000;

/**
 * Saved answers include our sub-scores, so they are only valid for the scoring
 * that made them. Any changed number in weights.js gives a new version, and
 * answers saved under another version are ignored.
 */
export function savedVersion(numbers = weights) {
  const hash = createHash('sha256').update(JSON.stringify(numbers)).digest('hex').slice(0, 12);
  return `${SAVED_FORMAT}-${hash}`;
}

/** Load node:sqlite. Node 22 warns that it is "experimental": hide that one warning only. */
async function loadSqlite() {
  const original = process.emitWarning;
  process.emitWarning = (warning, ...rest) => {
    if (!String(warning?.message ?? warning).includes('SQLite is an experimental feature')) {
      original.call(process, warning, ...rest);
    }
  };
  try {
    return await import('node:sqlite');
  } finally {
    process.emitWarning = original;
  }
}

/** Only this computer account may read the file. (Windows uses the folder's own permissions.) */
function openDatabase({ DatabaseSync }, file) {
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(file, { timeout: BUSY_TIMEOUT_MS });
  try {
    chmodSync(file, 0o600);
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      CREATE TABLE IF NOT EXISTS results (
        key TEXT PRIMARY KEY,
        version TEXT NOT NULL,
        value TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS limits (
        source TEXT PRIMARY KEY,
        state TEXT NOT NULL
      ) STRICT;
    `);
    return db;
  } catch (err) {
    db.close();
    throw err;
  }
}

/**
 * @param {object} options
 * @param {string} options.file
 * @param {number} [options.maxEntries]
 * @param {string} [options.version]
 * @param {() => number} [options.now]            tests pass a fake clock
 * @param {(message: string) => void} [options.onProblem]  told once, in plain words
 * @returns {Promise<null | { cache: object, limitState: (sourceId: string) => object, compact: () => void, close: () => void }>}
 *   null when the file can't be used
 */
export async function openStore({ file, maxEntries = CACHE_MAX_ENTRIES, version = savedVersion(), now = Date.now, onProblem = () => {} }) {
  let db;
  try {
    db = openDatabase(await loadSqlite(), file);
  } catch (err) {
    onProblem(`Could not open the saved results file (${err.message}). Results will only be kept in memory.`);
    return null;
  }

  let reported = false;
  /** Run fn. If the file has a problem, say so once and return the fallback. */
  function attempt(fn, fallback) {
    try {
      return fn();
    } catch (err) {
      if (!reported) onProblem(`Problem with the saved results file (${err.message}). Lookups still work.`);
      reported = true;
      return fallback;
    }
  }

  const sql = {
    get: db.prepare('SELECT value FROM results WHERE key = ? AND version = ? AND expires_at > ?'),
    touch: db.prepare('UPDATE results SET used_at = ? WHERE key = ?'),
    set: db.prepare(`INSERT INTO results (key, version, value, expires_at, used_at) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (key) DO UPDATE SET version = excluded.version, value = excluded.value,
        expires_at = excluded.expires_at, used_at = excluded.used_at`),
    dropOld: db.prepare('DELETE FROM results WHERE expires_at <= ? OR version <> ?'),
    // Keep the newest `maxEntries`, drop the ones used longest ago.
    dropExtra: db.prepare('DELETE FROM results WHERE key IN (SELECT key FROM results ORDER BY used_at DESC, rowid DESC LIMIT -1 OFFSET ?)'),
    count: db.prepare('SELECT count(*) AS n FROM results WHERE version = ? AND expires_at > ?'),
    clear: db.prepare('DELETE FROM results'),
    getLimits: db.prepare('SELECT state FROM limits WHERE source = ?'),
    setLimits: db.prepare('INSERT INTO limits (source, state) VALUES (?, ?) ON CONFLICT (source) DO UPDATE SET state = excluded.state'),
  };

  attempt(() => sql.dropOld.run(now(), version));

  let hits = 0;
  let misses = 0;

  /** Same methods as createCache() in cache.js. */
  const cache = {
    get(key) {
      const value = attempt(() => {
        const row = sql.get.get(key, version, now());
        if (!row) return undefined;
        const parsed = JSON.parse(row.value);
        sql.touch.run(now(), key);
        return parsed;
      });
      if (value === undefined) misses += 1;
      else hits += 1;
      return value;
    },
    has(key) {
      return attempt(() => sql.get.get(key, version, now()) !== undefined, false);
    },
    set(key, value, ttlMs) {
      if (!(ttlMs > 0)) return;
      attempt(() => {
        const t = now();
        sql.set.run(key, version, JSON.stringify(value), t + ttlMs, t);
        sql.dropOld.run(t, version);
        sql.dropExtra.run(maxEntries);
      });
    },
    clear() {
      attempt(() => sql.clear.run());
      hits = 0;
      misses = 0;
    },
    stats() {
      const size = attempt(() => sql.count.get(version, now()).n, 0);
      return { size, maxEntries, hits, misses };
    },
  };

  /**
   * Where a throttle keeps its counts (see memoryState() in throttle.js).
   * BEGIN IMMEDIATE lets one program at a time read AND change them, so the
   * web server and the command line can never take the same slot.
   */
  function limitState(sourceId) {
    let latest = null; // our own copy, used if the file stops working

    function load() {
      const row = sql.getLimits.get(sourceId);
      return row ? JSON.parse(row.state) : null;
    }

    return {
      read() {
        latest = attempt(load, latest) ?? latest;
        return latest;
      },
      update(change) {
        const fromFile = attempt(() => {
          db.exec('BEGIN IMMEDIATE');
          try {
            const changed = change(load() ?? latest);
            sql.setLimits.run(sourceId, JSON.stringify(changed.state));
            db.exec('COMMIT');
            return changed;
          } catch (err) {
            db.exec('ROLLBACK');
            throw err;
          }
        }, null);
        const changed = fromFile ?? change(latest);
        latest = changed.state;
        return changed.result;
      },
    };
  }

  return {
    cache,
    limitState,
    /** Rewrite the file without the deleted rows. (DELETE alone leaves their text in unused parts of the file.) */
    compact: () => attempt(() => db.exec('VACUUM; PRAGMA wal_checkpoint(TRUNCATE);')),
    close: () => attempt(() => db.close()),
  };
}
