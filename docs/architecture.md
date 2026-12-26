# Architecture

## Overview

```mermaid
flowchart TD
    UI[React page<br/>single / bulk input] -->|JSON /api/*<br/>no API keys| MW[helmet · body limit 50 kB<br/>rate limiter · zod validation]
    MW --> DET[Refang + type detection]
    DET -->|invalid / private IP| EARLY[Answer without any API call]
    DET --> ORCH[enrich.js<br/>which sources support this type?]
    ORCH --> CACHE{Cached for<br/>this source?}
    CACHE -->|yes| NORM
    CACHE -->|no| Q[Per-source throttle<br/>e.g. VirusTotal 4/min, 500/day]
    Q --> VT[VirusTotal]
    Q --> AB[AbuseIPDB]
    Q --> OTX[AlienVault OTX]
    Q --> UH[URLhaus]
    VT --> NORM[Normalize → SourceResult]
    AB --> NORM
    OTX --> NORM
    UH --> NORM
    NORM --> SCORE[Scoring<br/>verdict · risk · confidence · reasons]
    SCORE --> UI
```

## One lookup, step by step

1. **The page** sends `POST /api/lookup { "ioc": "hxxps://evil[.]com" }`. In development Vite forwards `/api` to the server; in production the server serves the page itself, so it's always the same address and no CORS opening is needed.
2. **Middleware** adds security headers, refuses bodies over 50 kB, rate-limits per IP and validates the body with zod.
3. **Detection** ([`server/src/ioc/`](../server/src/ioc/)) refangs the text and finds the type: IPv4, IPv6, domain, URL or MD5/SHA1/SHA256. Private and reserved addresses are marked and never sent anywhere.
4. **[`enrich.js`](../server/src/services/enrich.js)** calls [`lookupAll()`](../server/src/sources/index.js), which asks every source **at the same time** with `Promise.allSettled`, so one failing source never breaks the others.
5. For each source: a **cached** answer is reused if there is one (6 h, 24 h for hashes). Otherwise the call waits for its turn in that source's **throttle**. A single lookup waits at most 10 s, then answers `rate_limited` with "try again in N seconds".
6. Each source's answer is **normalized** into the same `SourceResult` shape: status, verdict, sub-score, summary, vendor link.
7. **[Scoring](scoring.md)** combines them into one verdict with a risk score, a confidence and the reasons.

## Bulk jobs

`POST /api/jobs` answers `202` at once with a job id and a time estimate; the work happens afterwards in the background ([`jobs.js`](../server/src/services/jobs.js)). Up to 3 lookups run at a time, sharing the same cache and throttles as single lookups, with no wait limit. The page asks `GET /api/jobs/:id` every 2 seconds and fills in its table as results arrive. Results can be downloaded at any time as CSV.

Why not keep the request open? VirusTotal's free tier allows 4 lookups a minute, so 50 new hashes take about 13 minutes. No HTTP request should stay open that long.

## Where things live

| Folder | What it holds |
|---|---|
| `server/src/ioc/` | Refang, defang, regex patterns, type detection, reserved IP ranges |
| `server/src/lib/` | `http.js` (the one fetch helper: timeout, retry, https host allow-list), `errors.js` |
| `server/src/sources/` | One client per source, the source registry and `lookupAll()` |
| `server/src/scoring/` | `weights.js` (all numbers) and `score.js` |
| `server/src/services/` | `enrich.js`, `saved.js` and `store.js` (saved answers and limit counts), `cache.js`, `throttle.js`, `jobs.js`, `csv.js`, and the command line's `listFile.js`, `listSummary.js`, `lookupItem.js` |
| `server/src/routes/`, `middleware/` | The Express API |
| `client/src/` | The React page: `api/client.js` (every API call), hooks, components |

## Design choices

- **One small file for saved data:** answers and limit counts are kept in a SQLite file, `server/data/iocyou.db`. SQLite is built into Node, so setup is still just `npm install`. If the file can't be used, the tool falls back to memory and lookups still work. Bulk jobs are in memory only.
- **The web server and the command line share limits:** taking a turn is one locked step in that file, so together they never go over VirusTotal's 4 a minute.
- **Saved answers know their scoring:** they include our sub-scores, so each one is stored with a version made from the numbers in `weights.js`. When those change, older answers are ignored.
- **Cache per source, not per verdict:** if OTX timed out but VirusTotal answered, the next lookup only asks OTX again.
- **Only real answers are cached:** a timeout or rate limit is retried next time, not remembered for 6 hours.
- **"Unknown" is a real answer:** an IOC no source knows gets `200` with verdict Unknown, never Clean.
- **Build apart from start:** `app.js` builds the Express app and `index.js` starts it, so tests send requests with supertest without opening a port.
