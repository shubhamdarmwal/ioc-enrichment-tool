# IOC Enrichment Tool

[![CI](https://github.com/shubhamdarmwal/ioc-enrichment-tool/actions/workflows/ci.yml/badge.svg)](https://github.com/shubhamdarmwal/ioc-enrichment-tool/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](#license)
[![Node.js 22.22+ or 24.15+](https://img.shields.io/badge/node-22.22%2B%20%7C%2024.15%2B-339933.svg)](https://nodejs.org/)

A SOC-analyst-style tool: paste **indicators of compromise** (IP addresses, domains, URLs, file hashes) and get **one combined, explainable verdict** (Clean, Suspicious, Malicious or Unknown) from four **free threat-intelligence APIs**: VirusTotal, AbuseIPDB, AlienVault OTX and URLhaus. Instead of five browser tabs per IP, one page shows what each source says, how they were weighed, and why.

![Demo: a single lookup, then a bulk job of five IOCs](docs/images/demo.gif)

*Recorded with v1.0.0, before URLhaus was added.*

## Features

- **Paste anything:** IPv4, IPv6, domains (including international names), http/https URLs and MD5 / SHA1 / SHA256 hashes, also **defanged** (`hxxps://evil[.]com`, `1[.]2[.]3[.]4`, `evil dot com`).
- **Four sources, asked in parallel:** VirusTotal (engine counts), AbuseIPDB (abuse reports for IPs), AlienVault OTX (threat pulses, malware families, ATT&CK IDs) and URLhaus (links that spread malware).
- **One explained verdict:** a weighted score, override rules for strong signals, a confidence level and a plain-language "Why?" list. [How scoring works](docs/scoring.md)
- **"No data" is never "clean":** an IOC no source knows is *Unknown*.
- **One broken source never breaks the rest:** a bad key, timeout or used-up quota shows in that source's row, and the others still answer.
- **Private addresses stay private:** internal and reserved IPs are recognised and never sent to any API.
- **Lives within free-tier limits:** results are cached per source, and each source has its own queue (VirusTotal: 4 a minute, 500 a day).
- **Bulk mode:** up to 50 IOCs run as a background job; the table fills in as results arrive, and results download as an Excel-safe CSV.
- **Three ways to use it:** a React web page, a REST API and a command line.
- **483 tests** (server and page) with about 97% line coverage, run by CI on Node 22 and 24.

## Screenshots

| Malicious | Clean |
|---|---|
| ![Malicious verdict for the EICAR test file](docs/images/verdict-malicious.png) | ![Clean verdict for 8.8.8.8](docs/images/verdict-clean.png) |
| **Unknown** (private address, never sent) | **Partial failure** (VirusTotal key rejected) |
| ![Unknown verdict for a private IP](docs/images/verdict-unknown.png) | ![VirusTotal key problem while the other sources answer](docs/images/partial-failure.png) |

**Bulk job:**

![Bulk job table with six results](docs/images/bulk-table.png)

## How it works

```mermaid
flowchart LR
    P[Web page / CLI] --> A[Express API<br/>validation · rate limits]
    A --> D[Refang + detect type]
    D --> C{Cache}
    C --> Q[Per-source throttles]
    Q --> VT[VirusTotal] & AB[AbuseIPDB] & OTX[AlienVault OTX] & UH[URLhaus]
    VT & AB & OTX & UH --> N[Normalize]
    N --> S[Score + reasons]
    S --> P
```

More in [docs/architecture.md](docs/architecture.md).

**Scoring in short:** each source gets a sub-score from 0 to 100. They're averaged with weights VirusTotal 0.5, AbuseIPDB 0.3, OTX 0.2 and URLhaus 0.3, re-normalized over the sources that had data. Overrides catch strong signals: 10+ VirusTotal engines, a link URLhaus lists as online, or 2 malicious sources mean at least Malicious, and an allow-list with 0 VirusTotal detections means at most Suspicious. Bands: Clean 0–24, Suspicious 25–59, Malicious 60+. Full rules and worked examples: [docs/scoring.md](docs/scoring.md).

![The "Why?" panel for the EICAR test file](docs/images/why-panel.png)

## Security highlights

- **No SSRF:** user-supplied URLs are only parsed, never fetched. Only four hard-coded API hosts are contacted, over https, with redirects refused.
- **Read-only:** nothing is ever submitted to a vendor for a new scan.
- **Keys stay on the server:** in git-ignored `server/.env`, sent only in headers, never logged, returned or sent to the browser.
- **Safe display:** IOCs are shown defanged and never as links; third-party text is rendered as text only; vendor links must be https.
- **Hardened API:** helmet headers with a strict CSP, a 50 kB body limit, zod validation, per-IP rate limits, and error messages written by us.
- **CSV-injection protection** in exports, and random UUIDs for bulk jobs.

The full threat model is in [docs/security.md](docs/security.md).

## Setup from scratch

**Prerequisites:** [Node.js](https://nodejs.org/) 24 (recommended, 24.15+) or 22.22+, and Git.

```bash
# 1. Clone and install
git clone https://github.com/shubhamdarmwal/ioc-enrichment-tool.git
cd ioc-enrichment-tool
npm install

# 2. Create your local environment file (it is git-ignored)
cp server/.env.example server/.env        # Windows PowerShell: Copy-Item server/.env.example server/.env
```

3. Get free API keys and paste each into `server/.env` (no quotes, no spaces):

| Source | Sign up | Where the key is | `.env` line |
|---|---|---|---|
| VirusTotal | <https://www.virustotal.com/gui/join-us> | Profile picture → **API key** | `VIRUSTOTAL_API_KEY=...` |
| AbuseIPDB | <https://www.abuseipdb.com/register> | **Account → API → Create Key** | `ABUSEIPDB_API_KEY=...` |
| AlienVault OTX | <https://otx.alienvault.com/> | **Settings → OTX Key** | `OTX_API_KEY=...` |
| URLhaus | <https://auth.abuse.ch/> | Sign in, then create an **Auth-Key** | `URLHAUS_API_KEY=...` |

Each key is optional. A source without a key shows `skipped`.

```bash
# 4. Run the tests
npm test

# 5. Try the command line
npm run lookup -- 8.8.8.8
npm run lookup -- "1[.]1[.]1[.]1" "hxxps://example[.]com/login" 44d88612fea8a8f36de82e1278abb02f
npm run lookup -- --detect-only 192.168.1.1 2001:db8::1

# 6. Use the web page while developing (two terminals)
npm run dev            # terminal 1: the API on http://127.0.0.1:4000
npm run dev:client     # terminal 2: the page on http://localhost:5173 (open this one)

# ...or build the page once and run everything on one address
npm run build
npm start              # page and API on http://127.0.0.1:4000
```

In development, Vite forwards the page's `/api` calls to the API. After `npm run build`, the API server serves the page itself.

Without any key, the tool still runs and performs type detection only.

**Free-tier limits:** VirusTotal allows 4 requests a minute and 500 a day (non-commercial use only), AbuseIPDB 1,000 checks a day, and OTX publishes no hard limit. URLhaus is free for not-for-profit use under a fair-use policy without a published number, so the tool keeps itself to 30 lookups a minute. The API waits for VirusTotal's turn by itself. A single lookup waits at most 10 seconds and otherwise says "try again in N seconds"; a bulk job waits as long as it needs.

> **Tip (Windows):** wrap IOCs in double quotes. Characters such as `&` or `?` in URLs have special meaning in the shell.

## Usage

**Command line**, for the EICAR antivirus test file (recorded on 26 Dec 2026, vendor links left out; engine counts change over time):

```
$ npm run lookup -- 44d88612fea8a8f36de82e1278abb02f
▶ 44d88612fea8a8f36de82e1278abb02f
Type        md5

Source          Verdict        Score  Summary
VirusTotal      malicious         95  66/68 engines: malicious
AbuseIPDB       n/a                -  AbuseIPDB does not check md5 indicators.
AlienVault OTX  clean              0  In 50+ pulses, but allow-listed by OTX (Whitelisted hash)
URLhaus         [not_found]        -  Not listed on URLhaus

Verdict     MALICIOUS  risk 68/100, confidence medium
Why:
  - VirusTotal: 66/68 engines: malicious (sub-score 95, weight 0.5)
  - AbuseIPDB: not applicable to this indicator type
  - AlienVault OTX: In 50+ pulses, but allow-listed by OTX (Whitelisted hash) (sub-score 0, weight 0.2)
  - URLhaus: Not listed on URLhaus (no data - not the same as clean)
  - Weighted score 68 from 2 sources: VirusTotal 95 x 0.71 + AlienVault OTX 0 x 0.29.
  - Override: 66 VirusTotal engines flag it (10+) -> at least Malicious.
  - Confidence medium: the sources disagree.
```

**REST API** (the server must be running):

| Method | Path | What it does |
|---|---|---|
| POST | `/api/lookup` | `{ "ioc": "..." }` → one combined verdict with reasons |
| POST | `/api/detect` | `{ "ioc": "..." }` → type only, no API calls |
| POST | `/api/jobs` | `{ "input": "..." }` → `202` with a job id; check with `GET /api/jobs/:id` |
| GET | `/api/jobs/:id/export.csv` | The job's results as CSV |
| GET | `/api/health`, `/api/sources/status` | Server status and each source's limits |

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:4000/api/lookup -ContentType 'application/json' -Body '{"ioc":"8.8.8.8"}'
```

Full reference with every field and status code: [docs/api.md](docs/api.md).

## Safe demo indicators

| Indicator | What it is |
|---|---|
| `44d88612fea8a8f36de82e1278abb02f` | MD5 of the EICAR antivirus test file (harmless by design; VirusTotal flags it, OTX allow-lists it) |
| `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | SHA256 of the EICAR test file |
| `8.8.8.8`, `1.1.1.1` | Well-known public DNS resolvers (clean) |
| `example.com` | Reserved example domain (RFC 2606) |
| `192.0.2.10`, `198.51.100.7`, `2001:db8::1` | Documentation IP ranges, detected but never sent to APIs |

## Testing

```bash
npm test                # all tests: server (Vitest + supertest) and page (Vitest + React Testing Library)
npm run test:coverage   # the same, with a coverage report; fails below the minimums
```

- The tests never touch the network: sources are tested against saved sample answers, the API with fake sources, and the page with a fake `fetch`.
- About 97% of lines are covered. CI fails below 95% (server) or 90% (page).
- [CI](.github/workflows/ci.yml) runs the tests with coverage and builds the page on Node 22 and 24, for every push and pull request.

## Project structure

```
server/
├── scripts/lookup-cli.js     # Command-line tool
├── src/
│   ├── app.js                # Builds the Express app (middleware + routes)
│   ├── index.js              # Starts the server on 127.0.0.1:4000
│   ├── config.js             # Reads environment variables (API keys)
│   ├── ioc/                  # refang, defang, regex patterns, type detection, reserved IP ranges
│   ├── lib/                  # http.js (shared fetch with timeout, retry, host allow-list), errors.js
│   ├── middleware/           # security headers, rate limiter, 404, error handler
│   ├── routes/               # health, detect, lookup, jobs (+ CSV export), sources status
│   ├── scoring/              # weights.js (all numbers) and score.js (verdict + reasons)
│   ├── services/
│   │   ├── enrich.js         # One lookup: detect → sources → score
│   │   ├── cache.js          # In-memory cache, per source, with a TTL and a size limit
│   │   ├── throttle.js       # Per-source queues that keep us under each API's limits
│   │   ├── jobs.js           # Bulk jobs that run in the background
│   │   └── csv.js            # CSV export with CSV-injection protection
│   └── sources/
│       ├── index.js          # Registry + lookupAll(): asks every source in parallel
│       ├── sourceResult.js   # The one result shape every source returns
│       ├── virustotal.js     # VirusTotal v3 client
│       ├── abuseipdb.js      # AbuseIPDB client
│       ├── otx.js            # AlienVault OTX client
│       └── urlhaus.js        # URLhaus client
└── tests/
    ├── unit/                 # Vitest unit tests
    ├── integration/          # The whole API, tested with supertest and fake sources
    └── fixtures/             # Sample API answers used by the tests
client/
├── index.html
├── vite.config.js            # Dev proxy: /api -> http://127.0.0.1:4000
└── src/
    ├── App.jsx               # The page: input, single result, bulk job
    ├── api/client.js         # Every call to the API, with safe error messages
    ├── hooks/                # useDetect, useLookup, useBulkJob, useSourcesStatus
    ├── components/           # IocInput, VerdictCard, SourceTable, BulkResults, SourceStatus, ...
    ├── utils/                # Labels, formatting, entry counting
    ├── styles/global.css     # CSS variables, light and dark
    └── __tests__/            # React Testing Library tests with a fake API
docs/
├── architecture.md           # Diagram and data flow
├── scoring.md                # Scoring rules with worked examples
├── api.md                    # Full REST API reference
├── security.md               # Threat model
├── PLAN.md                   # Full design plan and roadmap
└── images/                   # Screenshots and demo GIF
.github/
├── workflows/ci.yml          # Tests, coverage and build on Node 22 and 24
└── dependabot.yml            # Monthly dependency updates
```

## Limitations

- **In memory only:** the cache, the throttle counts and bulk jobs are lost when the server restarts.
- **Free-tier speed:** VirusTotal allows 4 lookups a minute, so 50 new hashes take about 13 minutes. VirusTotal's free API is for non-commercial use only.
- **One user, one computer:** there are no accounts, and the server listens on `127.0.0.1` only.
- **Four sources:** no other feeds are checked yet. URLhaus doesn't cover IPv6 or SHA1, and matches links exactly.

## Future work

- More sources: MalwareBazaar, ThreatFox, GreyNoise
- Lookup history and persistent jobs in MongoDB
- STIX 2.1 / MISP export
- Pulling IOCs out of free text, such as a pasted report
- A short AI-written summary per IOC (built from normalized data only, treating third-party text as a prompt-injection risk)

## Disclaimer

For educational and portfolio use. Respect each provider's terms of service; for example, VirusTotal's free public API is for non-commercial use only, and URLhaus is free for not-for-profit use. Use only public test indicators in demos.

## License

This project is released under the MIT License:

```text
Copyright (c) 2026 shubhamdarmwal

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
