# IOCyou — Project Plan

> The project was called "IOC Enrichment Tool" until v1.1.0.

A SOC-analyst-style web application: paste an indicator of compromise (IOC), or a list of them. The backend detects the indicator type, queries several free threat-intelligence sources, normalizes the results, calculates one combined risk verdict, and the React frontend displays it.

**Stack:** Node.js + Express backend, React (Vite) frontend, plain JavaScript, in-memory cache (MongoDB optional later). Since v1.3.0, results and limit counts are saved in a local SQLite file.
**Sources:** VirusTotal (free tier), AbuseIPDB (free tier), AlienVault OTX, optional Shodan InternetDB.

## Progress

| Phase | Status |
|---|---|
| 1. IOC type detection + AbuseIPDB lookup in the console | ✅ Done |
| 2. VirusTotal + OTX, normalized results | ✅ Done |
| 3. Express API, scoring, caching, bulk jobs, CSV | ✅ Done |
| 4. React UI | ✅ Done |
| 5. Tests, README, screenshots, demo GIF | ✅ Done |

## Default decisions

These choices can be revisited. The reasons are given in the sections below.

| Topic | Decision |
|---|---|
| Repo layout | npm workspaces (`server/`, later `client/`) |
| HTTP client | Node's built-in `fetch` + `AbortSignal.timeout()` |
| Tests | Vitest (backend + frontend), supertest for API tests |
| Styling | Plain CSS with CSS variables |
| Validation | zod |
| Throttling | Bottleneck (one limiter per source) |
| Cache | In-memory, bounded size, TTL per IOC type |
| Bulk mode | Background job + polling |
| Verdicts | Clean / Suspicious / Malicious **+ Unknown** (no data ≠ clean) |
| Private IPs | Never sent to third-party APIs |

---

## 0. Glossary

| Term | Meaning |
|---|---|
| **IOC** (Indicator of Compromise) | A piece of evidence that suggests an attack, such as a malicious IP, domain, URL or file hash. |
| **Threat intelligence (TI)** | Data about known threats, collected by vendors and communities. |
| **Enrichment** | Adding context to a bare IOC: who reported it, how many antivirus engines flag it, and so on. |
| **SOC** | Security Operations Center: the team that watches alerts and investigates them. |
| **Hash** (MD5/SHA1/SHA256) | A fixed-length "fingerprint" of a file. The same file always gives the same hash. |
| **Defanging** | Writing an IOC so it can't be clicked by accident, e.g. `hxxp://evil[.]com`. **Refanging** reverses it. |
| **Normalization** | Converting each API's different response shape into one common shape. |
| **Cache / TTL** | Storing a result so we don't ask the API again. TTL (time-to-live) is how long the stored copy stays valid. |
| **Rate limit / throttling** | A cap on requests per time window. Throttling means *we* slow ourselves down to stay under it. |
| **Middleware** | In Express, a function that runs on every request before your route. |
| **SSRF** | Server-Side Request Forgery: tricking a server into making requests to places the attacker chooses. |
| **XSS** | Cross-Site Scripting: attacker-controlled text gets run as code in the browser. |
| **CORS** | Browser rules for which websites may call your API. |

---

## 1. Architecture and data flow

```mermaid
flowchart TD
    UI[React UI<br/>single / bulk input] -->|JSON /api/*<br/>no API keys| MW[helmet · CORS · body limit<br/>rate limiter · validation]
    MW --> DET[Refang + type detection]
    DET -->|invalid / private IP| EARLY[Early response]
    DET --> ORCH[Enrich orchestrator<br/>which sources support this type?]
    ORCH --> CACHE{Cache hit?}
    CACHE -->|yes| NORM
    CACHE -->|no| Q[Per-source throttled queues]
    Q --> VT[VirusTotal]
    Q --> AB[AbuseIPDB]
    Q --> OTX[AlienVault OTX]
    VT --> NORM[Normalize → SourceResult]
    AB --> NORM
    OTX --> NORM
    NORM --> SCORE[Scoring engine<br/>verdict · riskScore · confidence · reasons]
    SCORE --> STORE[Store successful results in cache]
    STORE --> UI
```

- **Caching per source, not per verdict.** If OTX fails but VirusTotal succeeded, the next lookup reuses the VT result and only retries OTX.
- **`Promise.allSettled`** waits for every source, whether it succeeds or fails. One failing source never breaks the whole lookup.
- **One queue per source**, because each API has its own limits.
- **Bulk lookups run as background jobs.** VT's free tier allows 4 requests a minute, so 50 hashes take about 12 minutes.
- **Only fixed, hard-coded API hostnames** are ever contacted.

---

## 2. Folder and file structure

```
iocyou/
├── .github/workflows/ci.yml      # GitHub Actions: install, test on every push/PR
├── .gitignore                    # Keeps node_modules, .env, builds out of Git
├── .editorconfig                 # Same indentation/line endings in every editor
├── .nvmrc                        # Pins the Node version
├── LICENSE                       # MIT
├── README.md                     # Portfolio front page + "Setup from scratch"
├── package.json                  # Root: npm workspaces + scripts
├── docs/
│   ├── PLAN.md                   # This file
│   ├── architecture.md           # Diagram + data-flow explanation
│   ├── scoring.md                # Scoring rules, weights, worked examples
│   ├── api.md                    # REST API reference
│   ├── security.md               # Threat model: SSRF, XSS, keys, rate limits
│   ├── demo-iocs.md              # Safe public test indicators
│   └── images/                   # Screenshots, demo.gif
├── server/
│   ├── package.json
│   ├── .env.example              # Template of required env vars (no real keys)
│   ├── scripts/lookup-cli.js     # Console tool (Phases 1–2)
│   ├── src/
│   │   ├── index.js              # Starts the HTTP server
│   │   ├── app.js                # Builds the Express app (importable by tests)
│   │   ├── config.js             # Reads + validates env vars
│   │   ├── ioc/
│   │   │   ├── refang.js         # hxxp → http, [.] → .
│   │   │   ├── patterns.js       # All regexes in one place
│   │   │   ├── detect.js         # Returns { type, value, original } or an error
│   │   │   └── ipRanges.js       # Private/reserved IP detection
│   │   ├── sources/
│   │   │   ├── index.js          # Registry: which source supports which IOC types
│   │   │   ├── sourceResult.js   # Builds the common normalized shape
│   │   │   ├── virustotal.js     # VT call + normalize
│   │   │   ├── abuseipdb.js      # AbuseIPDB call + normalize
│   │   │   ├── otx.js            # OTX call + normalize
│   │   │   └── shodan.js         # Optional: Shodan InternetDB (free, no key)
│   │   ├── scoring/
│   │   │   ├── weights.js        # Weights + thresholds (config, not logic)
│   │   │   └── score.js          # Source results → verdict, score, reasons
│   │   ├── services/
│   │   │   ├── enrich.js         # Orchestrator: detect → cache → sources → score
│   │   │   ├── cache.js          # In-memory TTL cache (bounded)
│   │   │   ├── throttle.js       # Per-source limiters
│   │   │   ├── jobs.js           # Bulk job store
│   │   │   └── csv.js            # Safe CSV (CSV-injection protection)
│   │   ├── routes/               # health, detect, lookup, jobs
│   │   ├── middleware/           # security, rateLimiter, validate, notFound, errorHandler
│   │   └── lib/                  # http.js (fetch wrapper), errors.js, logger.js (redacts keys)
│   └── tests/
│       ├── unit/                 # refang, detect, score, normalize, csv
│       ├── integration/          # API endpoints with supertest
│       └── fixtures/             # Saved sample API responses
└── client/
    ├── index.html
    ├── vite.config.js            # Dev proxy: /api → http://localhost:4000
    └── src/
        ├── main.jsx, App.jsx
        ├── api/client.js         # All backend calls in one file
        ├── hooks/                # useLookup, useBulkJob
        ├── components/           # IocInput, VerdictCard, VerdictBadge, RiskMeter,
        │                         # ReasonList, SourceCards, SourceTable, BulkResultsTable,
        │                         # JobProgress, ExportButton, CopyForTicket, ErrorBanner
        ├── utils/                # defang.js (display), format.js
        ├── styles/global.css
        └── __tests__/
```

---

## 3. IOC type detection

### Step A: clean up and refang
1. Trim whitespace, then strip surrounding quotes, `< >`, and trailing `, ; .`
2. Apply the refang rules (case-insensitive):

| Defanged | Becomes |
|---|---|
| `hxxp://`, `hxxps://`, `hXXp://` | `http://`, `https://` |
| `fxp://` | `ftp://` (then rejected: only http/https supported) |
| `[.]` `(.)` `{.}` `[dot]` `(dot)` ` dot ` `\.` | `.` |
| `[:]` | `:` |
| `[://]` | `://` |
| `[/]` | `/` |

3. Keep both `original` and refanged `value`.

### Step B: detect, in this order

| # | Type | Rule |
|---|---|---|
| 1 | MD5 / SHA1 / SHA256 | `^[a-f0-9]{32}$` / `{40}` / `{64}`, case-insensitive, stored lowercase |
| 2 | URL | `^scheme://`, scheme must be http/https, must parse with `new URL()`, host must be a valid domain or IP, ≤ 2048 chars |
| 3 | IPv4 | Strict octet regex (0–255, no leading zeros) **and** `net.isIPv4()` |
| 4 | IPv6 | Optional `[ ]` brackets stripped, then `net.isIPv6()`; zone IDs (`%eth0`) rejected |
| 5 | Domain + path | e.g. `evil.com/login` → URL with `http://` assumed (noted in the result) |
| 6 | Domain | Lowercase, trailing dot removed, punycode via `url.domainToASCII()`, then `^(?=.{1,253}$)((?!-)[a-z0-9-]{1,63}(?<!-)\.)+([a-z]{2,63}\|xn--[a-z0-9-]{1,59})$` |
| — | Unknown | Helpful error message |

### Step C: safety checks
- **Private or reserved IPs** (RFC 1918, loopback, link-local, CGNAT, multicast, documentation ranges 192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32, …) get `reservedRange` set and are **never sent to an API**. This saves quota and avoids leaking internal addresses.
- **Bulk input:** split on newlines, commas and whitespace, de-duplicate after refanging, cap at 50.

---

## 4. Normalized result format

Every source maps into a **SourceResult**. The orchestrator wraps them in a **LookupResult**:

```json
{
  "ioc": { "original": "…", "value": "275a02…fd0f", "type": "sha256", "defanged": "…", "notes": [] },
  "verdict": "malicious",
  "riskScore": 91,
  "confidence": "high",
  "reasons": [
    "VirusTotal: 62 of 71 engines flag this file as malicious (score 95, weight 0.5)",
    "AlienVault OTX: referenced in 12 threat pulses (score 80, weight 0.2)",
    "AbuseIPDB: not applicable to file hashes",
    "Override: 10+ VirusTotal engines → minimum verdict Malicious"
  ],
  "sources": [
    {
      "source": "virustotal",
      "status": "ok",
      "verdict": "malicious",
      "score": 95,
      "summary": "62/71 engines: malicious",
      "details": { "malicious": 62, "suspicious": 0, "harmless": 0, "undetected": 9 },
      "link": "https://www.virustotal.com/gui/file/275a02…fd0f",
      "cached": false,
      "latencyMs": 412,
      "fetchedAt": "2026-12-22T10:15:03Z",
      "error": null
    }
  ],
  "generatedAt": "2026-12-22T10:15:03Z"
}
```

The numbers above are illustrative.

**`status` values:** `ok` · `not_found` · `unsupported` · `rate_limited` · `timeout` · `auth_error` · `error` · `skipped`.
**Errors:** `{ "code": "RATE_LIMITED", "message": "…", "retryAfterSec": 60 }`. These are safe to display and never contain raw upstream text or headers.

---

## 5. Scoring

1. Each source turns its data into a sub-score (0–100) using simple bands.
2. A weighted average is taken over the sources that returned data.
3. Override rules catch obvious cases.
4. The score maps to a verdict. Every rule that fires adds a sentence to `reasons[]`.

| Source | Signal | Sub-score |
|---|---|---|
| VirusTotal | 0 malicious, 0 suspicious | 0 |
| | 0 malicious, 1+ suspicious | 20 |
| | 1–2 malicious (possible false positives) | 40 |
| | 3–9 malicious | 70 |
| | 10+ malicious | 95 |
| | `not_found` | no data (not clean!) |
| AbuseIPDB | `abuseConfidenceScore` | used directly |
| | whitelisted | 0 |
| OTX | 0 pulses | no data (not clean!): OTX answers "0 pulses" for anything it has never heard of |
| | 1–2 / 3–9 / 10+ pulses | 30 / 60 / 80 |
| | whitelisted (validation entries) | 0 |

**Weights:** VirusTotal 0.5, AbuseIPDB 0.3, OTX 0.2, re-normalized over the sources with data. OTX gets the lowest weight because benign infrastructure like `8.8.8.8` appears in many community pulses.

**Overrides:**
- VT 10+ malicious → at least Malicious.
- 2+ sources in the malicious band → Malicious.
- Whitelisted and VT 0 → at most Suspicious. Applied first, so the two raises above win over an allow-list. Its reason is only added when it actually lowers the score.

| Score | Verdict |
|---|---|
| 0–24 | Clean |
| 25–59 | Suspicious |
| 60–100 | Malicious |
| no source returned data | Unknown (confidence: none) |

**Confidence:**
- High: 2+ sources with data that agree.
- Medium: 2+ sources that disagree.
- Low: 1 source.
- A source that should have answered but didn't (timeout, bad key, quota, no key) lowers confidence one step.

**Explainability:** the UI shows a "Why?" list built from `reasons[]` plus a per-source table with sub-score, weight, summary and a link to the vendor's page.

---

## 6. REST API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Uptime + which sources are configured (never the keys) |
| POST | `/api/detect` | Refang + detect only (no external calls) |
| POST | `/api/lookup` | Enrich one IOC |
| POST | `/api/jobs` | Start a bulk job (≤ 50 IOCs) → `202 { jobId, total, estimatedSeconds }` |
| GET | `/api/jobs/:id` | Progress + results so far |
| GET | `/api/jobs/:id/export.csv` | Download results as CSV |
| GET | `/api/sources/status` | Queue length / quota state per source |

**Bulk design: job + polling.** The alternatives were synchronous (it times out) and Server-Sent Events (more moving parts). Jobs live in memory and expire after 1 hour.

**Bulk job details (decided in Phase 3):** input is one block of text (`{ "input": "..." }`) split on newlines, commas and spaces. Duplicates are dropped after refanging; entries that aren't IOCs are listed as `invalid` while the rest run. Up to 3 lookups run at a time per job, sharing the cache and throttles with single lookups. Job ids are random UUIDs. At most 3 jobs run at once (`429` otherwise) and at most 50 are kept. `estimatedSeconds` counts the VirusTotal lookups still needed (not cached) at 4 a minute.

**`/api/detect`** answers `200 { valid: false, reason }` for text that isn't an IOC, because the UI calls it while the user types.

**UI details (decided in Phase 4):** one text box for single and bulk input (the button switches to "Start bulk job (N IOCs)"). Live detection calls `/api/detect` after a 300 ms pause. Bulk progress is checked every 2 s until the job is done or the page closes. A clicked bulk row opens the same verdict card as a single lookup. A line under the input shows each source's limits from `/api/sources/status` ("VirusTotal busy"). The theme follows the system's light or dark setting. Frontend tests use Vitest + React Testing Library + jsdom. No lookup history is stored in the browser. After `npm run build`, Express serves `client/dist` with an `index.html` fallback for non-`/api` paths.

**Polish details (decided in Phase 5):** CI (GitHub Actions) runs `npm ci`, tests with coverage and the page build on Node 22 and 24, with read-only permissions and actions pinned to commits. Dependabot proposes npm and Actions updates monthly. Coverage minimums: 95% (server) and 90% (page) lines. Docs are split into `architecture.md`, `scoring.md`, `api.md` and `security.md`; the demo indicators stay in the README. Screenshots and the demo GIF are recorded from headless Edge with real lookups, in dark theme. Node minimum: 22.22.2 or 24.15 (jsdom).

---

## 7. Application security

| Risk | Control |
|---|---|
| Malformed / huge input | `express.json({ limit: '50kb' })`, zod schemas, IOC ≤ 2048 chars, bulk ≤ 50 |
| SSRF | Never fetch user URLs. Only hard-coded API hosts are contacted. IOCs are encoded into those requests. Use VT **GET `/urls/{id}`** lookups, never POST `/urls` scans. Private IPs are never forwarded. `redirect: 'error'`. |
| API key leakage | Keys only in `server/.env`. **Never use a `VITE_` prefix** (Vite exposes those to the browser). Keys go in headers, not URLs. Logger redaction. Upstream errors are never returned raw. Push protection enabled. |
| Quota abuse | `express-rate-limit`: lookup 30/min, jobs 5/min, detect 120/min per IP |
| Headers | helmet (strict CSP, nosniff, `frame-ancestors 'none'`, HSTS in prod), no `x-powered-by` |
| CORS | Same origin (Vite proxy in dev, Express serves the build in prod); otherwise a single allowed origin |
| XSS from third-party data | React escaping only, no `dangerouslySetInnerHTML`. Vendor links are built from our own templates. `https://` only. `rel="noopener noreferrer"`. |
| Accidental clicks | IOCs are displayed defanged in the UI |
| CSV injection | Cells starting with `= + - @` (or tab/CR) are prefixed with `'`. All fields are quoted. |
| Dependencies | Few dependencies, `npm audit` in CI, Dependabot |
| OPSEC | Submitting an IOC to a third party reveals interest in it. Documented in `security.md`. |

---

## 8. Error handling

**Shared fetch wrapper:**
- 8-second timeout.
- One retry with jitter, only for network errors and 5xx.
- Status mapping: 401/403 → `auth_error`, 404 → `not_found`, 429 → `rate_limited` (honouring `Retry-After`).

| Source | Free limits (verify on signup) | Notes |
|---|---|---|
| VirusTotal v3 | 4/min, 500/day, non-commercial | Header `x-apikey`. 404 = "never seen". Pause the queue on 429. Mark the daily quota as exhausted until UTC midnight. |
| AbuseIPDB v2 | 1,000 checks/day | Headers `Key`, `Accept`. IP only. Read `X-RateLimit-Remaining`. |
| OTX | Generous, undocumented | Header `X-OTX-API-KEY`. Can be slow. |
| Shodan InternetDB | Free, no key | IP only: ports and CVEs |

- **Partial results:** a verdict is returned from whatever succeeded, failed sources are listed with their status, confidence drops, and `reasons[]` explains why.
- **All sources failed:** verdict `unknown` with HTTP 200. 5xx is only for our own bugs.
- **Cache:** only `ok` and `not_found` results. TTL 6 h (IP, domain, URL) and 24 h (hashes). About 5,000 entries maximum.

---

## 9. Roadmap

| Phase | Sessions | Build | Visible result |
|---|---|---|---|
| 1 | 2 | First-day setup, `config.js`, refang, detect, IP ranges, AbuseIPDB client, CLI, detection unit tests | `npm run lookup -- "8[.]8[.]8[.]8"` prints type + AbuseIPDB score |
| 2 | 2–3 | `lib/http.js`, errors, VirusTotal, OTX, `sourceResult.js`, registry, `allSettled` | CLI prints a normalized table of all sources and survives one broken key |
| 3 | 2–3 | Express app, middleware, scoring, cache, throttling, jobs, CSV | curl → verdict + reasons; `cached: true` on the second call; bulk job + CSV |
| 4 | 3 | Vite + React UI: input with live detection, verdict card, source table, bulk mode, CSV button | Working app in the browser |
| 5 | 2–3 | Full tests with fixtures, CI, docs, README, screenshots, demo GIF | Green CI badge, recruiter-ready README |

**Safe demo indicators**

| Indicator | Use |
|---|---|
| EICAR test file MD5 `44d88612fea8a8f36de82e1278abb02f` | Malicious demo (harmless by design) |
| EICAR SHA1 `3395856ce81f2b7382dee72602f798b642f14140` | Malicious demo |
| EICAR SHA256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | Malicious demo |
| `8.8.8.8`, `1.1.1.1` | Clean IPs |
| `example.com` | Clean domain |
| `192.0.2.10`, `198.51.100.7`, `203.0.113.5`, `2001:db8::1` | Detection-only (documentation ranges, never sent to APIs) |
| `malware.wicar.org` | WICAR public test site |

---

## 10. Portfolio polish checklist

**README:**
1. Pitch and badges
2. Demo GIF
3. Features
4. Architecture (Mermaid)
5. Scoring summary
6. Security highlights
7. **Setup from scratch (~10 min)**
8. API reference
9. Testing
10. Limitations / future work
11. License and disclaimer

**Screenshots:**
- Malicious (EICAR), Clean (8.8.8.8) and Unknown verdicts
- Bulk table
- "Why?" panel
- Partial-failure state

**Medium article outline: "I built a SOC-style IOC enrichment tool with free threat-intel APIs"**
1. The analyst problem: five browser tabs for one IP
2. Architecture in one diagram
3. Detecting IOC types and handling defanged input
4. Why "no data" isn't "clean": an explainable score
5. Living within 4 requests a minute: queues and caching
6. Securing a security tool: SSRF, keys, XSS, CSV injection
7. Lessons learned and next steps

**Interview questions this project prepares you for**
1. How do you prevent SSRF in a tool that handles malicious URLs?
2. How do you combine conflicting signals from multiple intel sources?
3. How do you design around third-party rate limits?
4. What happens when a dependency fails mid-request?
5. How do you keep secrets out of the frontend and out of Git?

**Future upgrades**
- AI-generated summary per IOC: feed it normalized JSON only, and treat third-party text as a prompt-injection risk.
- MongoDB history and persistent jobs
- MalwareBazaar / ThreatFox / GreyNoise sources (URLhaus was added in Phase 6, v1.1.0)
- STIX 2.1 / MISP export
- MITRE ATT&CK tags from OTX
- IOC extraction from free text
- User authentication
- Browser extension

---

## 11. Git workflow

- **Branches:** `main` is always working. Work happens on `feat/…`, `fix/…`, `docs/…`, `test/…`, `chore/…`. Open one PR per phase, squash merge, and tag each phase (`v0.1.0` … `v1.0.0`).
- **Commits:** [Conventional Commits](https://www.conventionalcommits.org/), as `type(scope): short imperative summary`. Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`, `style`.

**First-day checklist**
- [x] `.gitignore` (node_modules, `.env`, `.env.*`, `!.env.example`, dist, coverage, logs)
- [x] `server/.env.example` with placeholders
- [x] `LICENSE` (MIT), `.editorconfig`, `.nvmrc`
- [x] Root `package.json` with workspaces
- [x] Push to GitHub. Enable secret scanning + push protection and Dependabot alerts.
- [x] Get free API keys: AbuseIPDB, VirusTotal, OTX
- [x] Confirm `git status` never lists `.env`
