# REST API

The server listens on `http://127.0.0.1:4000` (this computer only). All bodies are JSON. API keys stay on the server and never appear in any response.

| Method | Path | What it does | Rate limit per IP |
|---|---|---|---|
| GET | [`/api/health`](#get-apihealth) | Server status, which sources have a key, cache numbers | – |
| POST | [`/api/detect`](#post-apidetect) | Type detection only, no threat-intel calls | 120 / min |
| POST | [`/api/lookup`](#post-apilookup) | One IOC → one combined verdict | 30 / min |
| POST | [`/api/jobs`](#post-apijobs) | Start a bulk job (≤ 50 IOCs) | 5 / min |
| GET | [`/api/jobs/:id`](#get-apijobsid) | Job progress and results so far | – |
| GET | [`/api/jobs/:id/export.csv`](#get-apijobsidexportcsv) | Job results as CSV | – |
| GET | [`/api/sources/status`](#get-apisourcesstatus) | How much of each source's limit is used | – |

## Errors

Every error has the same shape, with a message written by us (never raw upstream text):

```json
{ "error": { "code": "RATE_LIMITED", "message": "Too many requests. Try again in 20 seconds.", "retryAfterSec": 20 } }
```

| Status | Meaning |
|---|---|
| 200 | An answer, **including** verdict `unknown` and partial failures |
| 202 | Bulk job accepted |
| 400 | The request itself is wrong: not JSON, missing field, too long, over 50 IOCs (`INVALID_REQUEST`, `TOO_MANY_IOCS`) |
| 404 | Unknown endpoint (`NOT_FOUND`) or job (`JOB_NOT_FOUND`) |
| 413 | Body over 50 kB |
| 422 | Not an IOC we recognise (`INVALID_IOC`, `NO_VALID_IOCS`) |
| 429 | Rate limit (`RATE_LIMITED`) or 3 jobs already running (`TOO_MANY_JOBS`); sends `Retry-After` |
| 500 | Only ever a bug in our own code; the details are never sent |

---

## GET /api/health

```json
{
  "status": "ok",
  "sources": [{ "id": "virustotal", "label": "VirusTotal", "configured": true }, "..."],
  "cache": { "size": 12, "maxEntries": 5000, "hits": 4, "misses": 12 }
}
```

## POST /api/detect

Refang + type detection. Calls no threat-intel API and costs no quota; the page calls it while you type.

```jsonc
// request
{ "ioc": "hxxps://evil[.]com/login" }
// 200
{
  "valid": true, "original": "hxxps://evil[.]com/login", "type": "url",
  "value": "https://evil.com/login", "defanged": "hxxps://evil[.]com/login",
  "notes": ["Defanged notation was converted back to normal form."], "reservedRange": null,
  "host": "evil.com", "hostType": "domain",
  "sources": [{ "id": "virustotal", "label": "VirusTotal" }, { "id": "otx", "label": "AlienVault OTX" }, { "id": "urlhaus", "label": "URLhaus" }]
}
```

Text that isn't an IOC also gets `200`: `{ "valid": false, "original": "hello", "reason": "Unrecognized indicator. ..." }`. `sources` is empty for private addresses.

## POST /api/lookup

`{ "ioc": "..." }`, at most 2048 characters, may be defanged. Waits at most 10 s for a source's turn; past that, that source answers `rate_limited`.

```json
{
  "ioc": { "original": "44d88612fea8a8f36de82e1278abb02f", "value": "44d88612fea8a8f36de82e1278abb02f",
           "type": "md5", "defanged": "44d88612fea8a8f36de82e1278abb02f", "notes": [], "reservedRange": null },
  "verdict": "malicious",
  "riskScore": 68,
  "confidence": "medium",
  "reasons": ["VirusTotal: 65/67 engines: malicious (sub-score 95, weight 0.5)", "..."],
  "breakdown": [{ "source": "virustotal", "subScore": 95, "weight": 0.71 }, { "source": "otx", "subScore": 0, "weight": 0.29 }],
  "sources": [
    {
      "source": "virustotal", "status": "ok", "verdict": "malicious", "score": 95,
      "summary": "65/67 engines: malicious", "details": { "malicious": 65, "...": "..." },
      "link": "https://www.virustotal.com/gui/file/44d8...", "cached": false, "latencyMs": 932,
      "fetchedAt": "2026-12-25T07:00:00.000Z", "error": null
    }
  ],
  "generatedAt": "2026-12-25T07:00:00.000Z"
}
```

- `verdict`: `clean` · `suspicious` · `malicious` · `unknown`. `riskScore` is `null` when no source had data. See [scoring](scoring.md).
- Source `status`: `ok` · `not_found` · `unsupported` · `rate_limited` · `timeout` · `auth_error` · `error` · `skipped`. A failed source has `error: { code, message }`.

## POST /api/jobs

```jsonc
// request: one block of text, split on newlines, commas and spaces
{ "input": "8.8.8.8\n1[.]1[.]1[.]1, example.com\nnot-an-ioc" }
// 202, with Location: /api/jobs/<jobId>
{ "jobId": "0b5e7c1a-...", "status": "running", "total": 4, "invalid": 1, "duplicatesRemoved": 0, "estimatedSeconds": 60 }
```

- Duplicates are dropped after refanging (`8[.]8[.]8[.]8` = `8.8.8.8`). Entries that aren't IOCs are listed as `invalid` and the rest still run.
- At most 50 IOCs (`400`), at least one valid (`422`), at most 3 jobs running at once (`429`).
- `estimatedSeconds` counts the lookups still needed (not cached) at each source's limit and uses the slowest source, usually VirusTotal at 4 a minute.
- Job ids are random UUIDs. Finished jobs are deleted after 1 hour; at most 50 are kept.

## GET /api/jobs/:id

```json
{
  "jobId": "0b5e7c1a-...", "status": "running", "total": 4, "done": 2, "invalid": 1, "duplicatesRemoved": 0,
  "estimatedSecondsLeft": 45, "createdAt": "...", "finishedAt": null,
  "items": [
    { "input": "8.8.8.8", "status": "done", "result": { "...": "same shape as POST /api/lookup" } },
    { "input": "not-an-ioc", "status": "invalid", "error": { "code": "INVALID_IOC", "message": "..." } },
    { "input": "1[.]1[.]1[.]1", "status": "running" },
    { "input": "example.com", "status": "pending" }
  ]
}
```

Job `status`: `queued` · `running` · `done`. Item `status`: `pending` · `running` · `done` · `invalid` · `error`. Sent with `Cache-Control: no-store`.

## GET /api/jobs/:id/export.csv

A download (`Content-Disposition: attachment; filename="ioc-job-<id>.csv"`), also while the job runs. Columns:

`input, ioc, ioc_defanged, type, row_status, verdict, risk_score, confidence, <source>_status, <source>_score (per source), reasons (top 3), error, checked_at`

Every cell is quoted, and a cell starting with `= + - @`, a tab or a carriage return gets a `'` prefix (CSV-injection protection). UTF-8 with BOM, CRLF line endings.

## GET /api/sources/status

Numbers only, never keys or IOCs. `throttle` is `null` for sources without limits we track.

```json
{
  "sources": [
    { "id": "virustotal", "label": "VirusTotal", "configured": true,
      "throttle": { "perMinute": 4, "perDay": 500, "usedLastMinute": 3, "waiting": 0, "usedToday": 120, "pausedForSec": 0 } },
    { "id": "otx", "label": "AlienVault OTX", "configured": true, "throttle": null },
    { "id": "urlhaus", "label": "URLhaus", "configured": true,
      "throttle": { "perMinute": 30, "perDay": null, "usedLastMinute": 1, "waiting": 0, "usedToday": 12, "pausedForSec": 0 } }
  ]
}
```
