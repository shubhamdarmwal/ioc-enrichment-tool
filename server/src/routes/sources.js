// sources.js - GET /api/sources/status: how much of each source's limit is used.
//
// Lets the web page say "VirusTotal: 3 of 4 this minute, 120 of 500 today"
// before someone starts a big bulk job. Numbers only: no keys, no IOCs.

import { Router } from 'express';
import { SOURCES } from '../sources/index.js';

export function sourcesStatusRouter({ keys = {}, sources = SOURCES, throttles = null } = {}) {
  const router = Router();
  router.get('/', (req, res) => {
    res.json({
      sources: sources.map((s) => ({
        id: s.id,
        label: s.label,
        configured: Boolean(keys[s.keyName]),
        // null: we keep no limits for this source (e.g. OTX publishes none)
        throttle: throttles?.[s.id]?.status() ?? null,
      })),
    });
  });
  return router;
}
