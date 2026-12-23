// health.js - GET /api/health: "is the server up, and which sources have a key?"
//
// It says only WHETHER each key is set (true/false), never the key itself.

import { Router } from 'express';
import { SOURCES } from '../sources/index.js';

export function healthRouter({ keys = {}, sources = SOURCES } = {}) {
  const router = Router();
  router.get('/', (req, res) => {
    res.json({
      status: 'ok',
      sources: sources.map((s) => ({ id: s.id, label: s.label, configured: Boolean(keys[s.keyName]) })),
    });
  });
  return router;
}
