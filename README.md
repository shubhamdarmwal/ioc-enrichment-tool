# IOC Enrichment Tool

A SOC-analyst-style tool that takes **indicators of compromise** (IP addresses, domains, URLs, file hashes), enriches them with **free threat-intelligence APIs** (VirusTotal, AbuseIPDB, AlienVault OTX), and returns **one combined, explainable verdict**: Clean, Suspicious, Malicious or Unknown.

> 🚧 **Work in progress: Phase 4 of 5 complete.** A web page, a local REST API and the command line all return one combined verdict with plain-language reasons. Bulk lookups run as background jobs and can be downloaded as CSV. Phase 5 adds CI, screenshots and a demo GIF. See the [project plan](docs/PLAN.md).

## Features (so far)

- **IOC type detection:** IPv4, IPv6, domains (including international names via punycode), http/https URLs, and MD5 / SHA1 / SHA256 hashes.
- **Defanged input support:** `hxxps://evil[.]com`, `1[.]2[.]3[.]4`, `evil(dot)com`, `evil dot com`, `http[:]//…` and similar are converted back automatically.
- **Private and reserved IP protection:** internal addresses (RFC 1918, loopback, link-local, documentation ranges…) are recognised and **never sent to third-party APIs**.
- **Three threat-intel sources, asked in parallel:**
  - **VirusTotal**: IPs, domains, URLs and file hashes, with antivirus engine counts. Read-only: it never submits anything for a new scan.
  - **AbuseIPDB**: community abuse reports for public IPs.
  - **AlienVault OTX**: threat "pulses" with malware families and MITRE ATT&CK IDs. OTX's own allow-list beats its noisy pulse counts.
- **One explained verdict:** a weighted score (VirusTotal 0.5, AbuseIPDB 0.3, OTX 0.2) plus override rules for strong signals, a confidence level, and a list of reasons that shows exactly how the verdict was reached.
- **"No data" is never "clean":** an IOC no source has seen gets the verdict *unknown*.
- **One broken source never breaks the rest:** a bad key, timeout or exhausted quota shows up in that source's row, and the other sources still answer.
- **REST API** (Express) for single lookups, detection only, bulk jobs and CSV export.
- **Saves API quota:** results are cached per source (6 h for IPs, domains and URLs, 24 h for hashes), and each source has its own queue that keeps VirusTotal at 4 lookups a minute.
- **Bulk lookups:** paste up to 50 IOCs. They run as a background job you can check on, and the results download as a CSV that is safe to open in Excel.
- **Web page** (React):
  - One text box for one IOC or up to 50. While you type a single IOC, it shows the detected type and which sources will check it.
  - A verdict card with a risk bar, confidence, the "Why?" list and a per-source table.
  - Bulk mode: a progress bar, a results table that fills in as answers arrive (click a row to see its verdict card), and an Export CSV button.
  - A line showing each source's limits, e.g. "VirusTotal busy: 6 lookups waiting", so a rate-limited answer is never a surprise.
  - Follows your computer's light or dark setting.
- **425 tests** (387 for the server, 38 for the page), using saved sample API answers and fake sources, so they never touch the network.

## Tech stack

Node.js 22+ (24 LTS recommended), plain JavaScript (ES modules). Server: Express 5, zod, helmet, express-rate-limit. Page: React 19 and Vite, plain CSS. Tests: Vitest, supertest and React Testing Library. The project uses no database and no Docker.

## Setup from scratch

**Prerequisites:** [Node.js 22 or newer](https://nodejs.org/) and Git.

```bash
# 1. Clone and install
git clone <your-repo-url> ioc-enrichment-tool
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

**Free-tier limits:** VirusTotal allows 4 requests a minute and 500 a day (non-commercial use only), AbuseIPDB 1,000 checks a day, and OTX publishes no hard limit. The API waits for VirusTotal's turn by itself. A single lookup waits at most 10 seconds and otherwise says "try again in N seconds"; a bulk job waits as long as it needs.

> **Tip (Windows):** wrap IOCs in double quotes. Characters such as `&` or `?` in URLs have special meaning in the shell.

## REST API

The server listens on `127.0.0.1` only, so it can't be reached from other computers. API keys stay on the server and never appear in any response.

| Method | Path | What it does |
|---|---|---|
| GET | `/api/health` | Server status, which sources have a key (never the key itself), cache numbers |
| POST | `/api/detect` | `{ "ioc": "..." }` → type and refanged value only, no API calls |
| POST | `/api/lookup` | `{ "ioc": "..." }` → one combined verdict with reasons |
| POST | `/api/jobs` | `{ "input": "one IOC per line, or separated by commas or spaces" }` → `202` with a job id and a time estimate |
| GET | `/api/jobs/:id` | Job progress and every result so far, in the pasted order |
| GET | `/api/jobs/:id/export.csv` | The job's results as a CSV download |
| GET | `/api/sources/status` | How much of each source's limit is used |

**Status codes:** `200` for a verdict, including `unknown` and partial failures. `400` for a malformed request. `422` when the text isn't an IOC we recognise (`/api/lookup`) or none of the pasted entries is (`/api/jobs`). `429` when a rate limit is reached, with `Retry-After`. Errors always look like `{ "error": { "code": "...", "message": "..." } }`.

**Rate limits per IP address:** 30 lookups a minute, 5 new bulk jobs a minute, 120 detect calls a minute. Checking on a job is not limited.

**Bulk jobs:** up to 50 IOCs after duplicates are removed. Entries that aren't IOCs are listed as `invalid` and the rest still run. At most 3 jobs run at once, and a finished job is deleted after 1 hour. Everything is kept in memory, so a server restart clears the cache and the jobs.

```powershell
# PowerShell examples (the server must be running)
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:4000/api/lookup -ContentType 'application/json' -Body '{"ioc":"8.8.8.8"}'

$job = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:4000/api/jobs -ContentType 'application/json' -Body '{"input":"8.8.8.8\n1[.]1[.]1[.]1\nexample.com"}'
Invoke-RestMethod "http://127.0.0.1:4000/api/jobs/$($job.jobId)"
Invoke-WebRequest "http://127.0.0.1:4000/api/jobs/$($job.jobId)/export.csv" -OutFile results.csv
```

## Example output

The command line, for the EICAR antivirus test file:

```
$ npm run lookup -- 44d88612fea8a8f36de82e1278abb02f
▶ 44d88612fea8a8f36de82e1278abb02f
Type        md5

Source          Verdict        Score  Summary
VirusTotal      malicious         95  66/68 engines: malicious
AbuseIPDB       n/a                -  AbuseIPDB does not check md5 indicators.
AlienVault OTX  clean              0  In 50+ pulses, but allow-listed by OTX (Whitelisted hash)

Verdict     MALICIOUS  risk 68/100, confidence medium
Why:
  - VirusTotal: 66/68 engines: malicious (sub-score 95, weight 0.5)
  - AbuseIPDB: not applicable to this indicator type
  - AlienVault OTX: In 50+ pulses, but allow-listed by OTX (Whitelisted hash) (sub-score 0, weight 0.2)
  - Weighted score 68 from 2 sources: VirusTotal 95 x 0.71 + AlienVault OTX 0 x 0.29.
  - Override: 66 VirusTotal engines flag it (10+) -> at least Malicious.
  - Confidence medium: the sources disagree.
```

The sources disagree here, and both are right: EICAR is a harmless test file that antivirus engines flag on purpose, and OTX allow-lists it for that reason. The reasons show how the verdict was reached, so an analyst can check it.

The same lookup through the API (`POST /api/lookup`), shortened:

```json
{
  "ioc": { "original": "44d88612fea8a8f36de82e1278abb02f", "value": "44d88612fea8a8f36de82e1278abb02f", "type": "md5" },
  "verdict": "malicious",
  "riskScore": 68,
  "confidence": "medium",
  "reasons": ["VirusTotal: 66/68 engines: malicious (sub-score 95, weight 0.5)", "..."],
  "sources": [
    { "source": "virustotal", "status": "ok", "verdict": "malicious", "score": 95, "summary": "66/68 engines: malicious", "cached": false },
    { "source": "abuseipdb", "status": "unsupported", "verdict": "unknown", "score": null, "summary": "AbuseIPDB does not check md5 indicators.", "cached": false },
    { "source": "otx", "status": "ok", "verdict": "clean", "score": 0, "summary": "In 50+ pulses, but allow-listed by OTX (Whitelisted hash)", "cached": false }
  ]
}
```

Run it again and every source shows `"cached": true`.

## Safe demo indicators

| Indicator | What it is |
|---|---|
| `44d88612fea8a8f36de82e1278abb02f` | MD5 of the EICAR antivirus test file (harmless by design; VirusTotal flags it, OTX allow-lists it) |
| `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | SHA256 of the EICAR test file |
| `8.8.8.8`, `1.1.1.1` | Well-known public DNS resolvers (clean) |
| `example.com` | Reserved example domain (RFC 2606) |
| `192.0.2.10`, `198.51.100.7`, `2001:db8::1` | Documentation IP ranges, detected but never sent to APIs |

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
│       └── otx.js            # AlienVault OTX client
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
docs/PLAN.md                  # Full design plan and roadmap
```

## Security notes

- API keys live only in `server/.env`, which is git-ignored. Only `server/.env.example` (with placeholders) is committed.
- Keys are sent in request headers, never in URLs, and are never logged or returned by the API.
- The tool **never visits user-supplied URLs**. It only parses them, and only contacts fixed, hard-coded API hosts (SSRF prevention). A host allow-list in `lib/http.js` refuses any other host, plain `http` and redirects.
- Only existing reports are read. Nothing is submitted for a new scan, which would make a vendor visit an attacker's URL and share it with their customers.
- API answers are treated as untrusted: only the needed fields are kept, types are checked, long text is cut, and vendor links are built from our own templates.
- Error messages are written by us and never include raw API text or stack traces, so a key or internal detail can't leak into the output.
- The API sends security headers (helmet: a strict Content-Security-Policy, no framing, `nosniff`), limits request bodies to 50 kB, checks every request with a zod schema, and rate-limits each IP address.
- **CSV injection protection:** in the CSV export every cell is quoted, and a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a `'` in front, so a spreadsheet shows it as text instead of running it as a formula.
- Bulk job ids are random UUIDs, so one person can't guess another's job.
- **The web page never sees an API key.** Keys stay in `server/.env` (never in a `VITE_` variable, which Vite would send to the browser), and the page only talks to our own API on the same address, so no CORS opening is needed.
- The page shows IOCs **defanged** and never as links. Text from threat-intel sources is shown as text only (no `dangerouslySetInnerHTML`), vendor links must start with `https://` and open with `rel="noopener noreferrer"`.

## Roadmap

1. ✅ IOC type detection + AbuseIPDB lookup in the console
2. ✅ VirusTotal + AlienVault OTX, normalized results
3. ✅ Express REST API with scoring, caching, throttling, bulk jobs and CSV export
4. ✅ React UI with verdict cards and bulk mode
5. ⏳ Full tests, CI, screenshots and demo GIF

## Disclaimer

For educational and portfolio use. Respect each provider's terms of service; for example, VirusTotal's free public API is for non-commercial use only. Use only public test indicators in demos.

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
