# IOC Enrichment Tool

A SOC-analyst-style tool that takes **indicators of compromise** (IP addresses, domains, URLs, file hashes), enriches them with **free threat-intelligence APIs** (VirusTotal, AbuseIPDB, AlienVault OTX), and returns **one combined, explainable verdict**: Clean, Suspicious, Malicious or Unknown.

> 🚧 **Work in progress: Phase 2 of 5 complete.** The command line checks each IOC against VirusTotal, AbuseIPDB and AlienVault OTX at the same time and prints one row per source. The combined verdict arrives in Phase 3 and the web UI in Phase 4. See the [project plan](docs/PLAN.md).

## Features (so far)

- **IOC type detection:** IPv4, IPv6, domains (including international names via punycode), http/https URLs, and MD5 / SHA1 / SHA256 hashes.
- **Defanged input support:** `hxxps://evil[.]com`, `1[.]2[.]3[.]4`, `evil(dot)com`, `http[:]//…` and similar are converted back automatically.
- **Private and reserved IP protection:** internal addresses (RFC 1918, loopback, link-local, documentation ranges…) are recognised and **never sent to third-party APIs**.
- **Three threat-intel sources, asked in parallel:**
  - **VirusTotal**: IPs, domains, URLs and file hashes, with antivirus engine counts. Read-only: it never submits anything for a new scan.
  - **AbuseIPDB**: community abuse reports for public IPs.
  - **AlienVault OTX**: threat "pulses" with malware families and MITRE ATT&CK IDs. OTX's own allow-list beats its noisy pulse counts.
- **One normalized result per source:** status, verdict (clean / suspicious / malicious / unknown), score 0–100, one-line summary and a link to the vendor page.
- **"No data" is never "clean":** an IOC a source has never seen gets the verdict *unknown*.
- **One broken source never breaks the rest:** a bad key, timeout or exhausted quota shows up in that source's row, and the other sources still answer.
- **211 unit tests**, using saved sample API answers, so they never touch the network.

## Tech stack

Node.js 22+ (24 LTS recommended), plain JavaScript (ES modules), Vitest. Phases 3–4 add Express and React (Vite). The project uses no database and no Docker.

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

Each key is optional. A source without a key shows `[skipped]` in its row.

```bash
# 4. Run the tests
npm test

# 5. Try some lookups
npm run lookup -- 8.8.8.8
npm run lookup -- "1[.]1[.]1[.]1" "hxxps://example[.]com/login" 44d88612fea8a8f36de82e1278abb02f
npm run lookup -- --detect-only 192.168.1.1 2001:db8::1
```

Without any key, the CLI still runs and performs type detection only.

**Free-tier limits:** VirusTotal allows 4 requests a minute and 500 a day (non-commercial use only), AbuseIPDB 1,000 checks a day, and OTX publishes no hard limit. When you look up more than 4 IOCs at once, the later VirusTotal rows show `[rate_limited]`. Phase 3 adds a queue for this.

> **Tip (Windows):** wrap IOCs in double quotes. Characters such as `&` or `?` in URLs have special meaning in the shell.

## Example output

```
$ npm run lookup -- 44d88612fea8a8f36de82e1278abb02f
▶ 44d88612fea8a8f36de82e1278abb02f
Type        md5

Source          Verdict        Score  Summary
VirusTotal      malicious        100  66/68 engines: malicious
AbuseIPDB       n/a                -  AbuseIPDB does not check md5 indicators.
AlienVault OTX  clean              0  In 50+ pulses, but allow-listed by OTX (Whitelisted hash)
```

The sources disagree here, and both are right: EICAR is a harmless test file that antivirus engines flag on purpose, and OTX allow-lists it for that reason. Phase 3 combines the rows into one explained verdict.

With a wrong VirusTotal key, only that row fails:

```
Source          Verdict        Score  Summary
VirusTotal      [auth_error]       -  VirusTotal rejected the API key. Check VIRUSTOTAL_API_KEY in server/.env.
AbuseIPDB       clean              0  0/100 - whitelisted, low risk
AlienVault OTX  clean              0  Allow-listed by OTX (Known False Positive)
```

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
│   ├── config.js             # Reads environment variables (API keys)
│   ├── ioc/                  # refang, regex patterns, type detection, reserved IP ranges
│   ├── lib/                  # http.js (shared fetch with timeout, retry, host allow-list), errors.js
│   └── sources/
│       ├── index.js          # Registry + lookupAll(): asks every source in parallel
│       ├── sourceResult.js   # The one result shape every source returns
│       ├── virustotal.js     # VirusTotal v3 client
│       ├── abuseipdb.js      # AbuseIPDB client
│       └── otx.js            # AlienVault OTX client
└── tests/
    ├── unit/                 # Vitest unit tests
    └── fixtures/             # Sample API answers used by the tests
docs/PLAN.md                  # Full design plan and roadmap
```

## Security notes

- API keys live only in `server/.env`, which is git-ignored. Only `server/.env.example` (with placeholders) is committed.
- Keys are sent in request headers, never in URLs, and are never logged.
- The tool **never visits user-supplied URLs**. It only parses them, and only contacts fixed, hard-coded API hosts (SSRF prevention). A host allow-list in `lib/http.js` refuses any other host, plain `http` and redirects.
- Only existing reports are read. Nothing is submitted for a new scan, which would make a vendor visit an attacker's URL and share it with their customers.
- API answers are treated as untrusted: only the needed fields are kept, types are checked, long text is cut, and vendor links are built from our own templates.
- Error messages are written by us and never include raw API text, so a key can't leak into the output.

## Roadmap

1. ✅ IOC type detection + AbuseIPDB lookup in the console
2. ✅ VirusTotal + AlienVault OTX, normalized results
3. ⏳ Express REST API with scoring, caching, bulk jobs and CSV export
4. ⬜ React UI with verdict cards and bulk mode
5. ⬜ Full tests, CI, screenshots and demo GIF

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
