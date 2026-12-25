// detect.js - POST /api/detect  { "ioc": "hxxp://evil[.]com" }
//
// Refang + type detection ONLY. No threat-intel API is ever called, so this
// costs no quota. The web page calls it while you type, to show
// "URL - will be checked by VirusTotal and OTX" before you press Look up.
//
// Status codes:
//   200  always for a well-formed request, INCLUDING text that is not an IOC
//        ({ valid: false, reason }). While someone is typing, "not an IOC yet"
//        is a normal answer, not an error.
//   400  the request itself is wrong (not JSON, no "ioc", too long...)

import { Router } from 'express';
import { detectIoc } from '../ioc/detect.js';
import { defang } from '../ioc/defang.js';
import { SOURCES, sourcesFor } from '../sources/index.js';
import { lookupSchema } from './lookup.js';

export function detectRouter({ sources = SOURCES } = {}) {
  const router = Router();

  router.post('/', (req, res) => {
    // Same rules as /api/lookup: { "ioc": "..." }, at most 2048 characters.
    const parsed = lookupSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      const message = parsed.error.issues[0]?.message ?? 'Invalid request body.';
      return res.status(400).json({ error: { code: 'INVALID_REQUEST', message: `Expected { "ioc": "..." }: ${message}` } });
    }

    const ioc = detectIoc(parsed.data.ioc);
    if (!ioc.valid) {
      return res.json({ valid: false, original: ioc.original, reason: ioc.reason });
    }

    return res.json({
      valid: true,
      original: ioc.original,
      type: ioc.type,
      value: ioc.value,
      defanged: defang(ioc.value),
      notes: ioc.notes,
      reservedRange: ioc.reservedRange,
      // URLs only: what the URL points at
      ...(ioc.host ? { host: ioc.host, hostType: ioc.hostType } : {}),
      // Which sources a lookup would ask. None for a private address: it is never sent.
      sources: ioc.reservedRange ? [] : sourcesFor(ioc.type, sources).map((s) => ({ id: s.id, label: s.label })),
    });
  });

  return router;
}
