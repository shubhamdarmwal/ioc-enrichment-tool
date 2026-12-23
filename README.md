# IOC Enrichment Tool

A SOC-analyst-style tool that takes **indicators of compromise** (IP addresses, domains, URLs, file hashes), enriches them with **free threat-intelligence APIs** (VirusTotal, AbuseIPDB, AlienVault OTX), and returns **one combined, explainable verdict**: Clean, Suspicious, Malicious or Unknown.

> 🚧 **Work in progress: Phase 1 of 5 complete.** Type detection and AbuseIPDB lookups work from the command line. The web UI arrives in Phase 4. See the [project plan](docs/PLAN.md).

## Features (so far)

- **IOC type detection:** IPv4, IPv6, domains (including international names via punycode), http/https URLs, and MD5 / SHA1 / SHA256 hashes.
- **Defanged input support:** `hxxps://evil[.]com`, `1[.]2[.]3[.]4`, `evil(dot)com`, `http[:]//…` and similar are converted back automatically.
- **Private and reserved IP protection:** internal addresses (RFC 1918, loopback, link-local, documentation ranges…) are recognised and **never sent to third-party APIs**.
- **AbuseIPDB lookup** for public IPs, with timeouts and clear error messages for bad keys or exhausted quota.
- **85 unit tests** for detection and refanging.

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

3. Get a free AbuseIPDB key at <https://www.abuseipdb.com/register>, then open **Account → API → Create Key**.
4. Paste the key into `server/.env` as `ABUSEIPDB_API_KEY=...`

```bash
# 5. Run the tests
npm test

# 6. Try some lookups
npm run lookup -- 8.8.8.8
npm run lookup -- "1[.]1[.]1[.]1" "hxxps://example[.]com/login" 44d88612fea8a8f36de82e1278abb02f
npm run lookup -- --detect-only 192.168.1.1 2001:db8::1
```

Without a key, the CLI still runs and performs type detection only.

> **Tip (Windows):** wrap IOCs in double quotes. Characters such as `&` or `?` in URLs have special meaning in the shell.

## Safe demo indicators

| Indicator | What it is |
|---|---|
| `44d88612fea8a8f36de82e1278abb02f` | MD5 of the EICAR antivirus test file (harmless by design) |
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
│   └── sources/abuseipdb.js  # AbuseIPDB client
└── tests/unit/               # Vitest unit tests
docs/PLAN.md                  # Full design plan and roadmap
```

## Security notes

- API keys live only in `server/.env`, which is git-ignored. Only `server/.env.example` (with placeholders) is committed.
- Keys are sent in request headers, never in URLs, and are never logged.
- The tool **never visits user-supplied URLs**. It only parses them, and only contacts fixed, hard-coded API hosts (SSRF prevention).

## Roadmap

1. ✅ IOC type detection + AbuseIPDB lookup in the console
2. ⏳ VirusTotal + AlienVault OTX, normalized results
3. ⬜ Express REST API with scoring, caching, bulk jobs and CSV export
4. ⬜ React UI with verdict cards and bulk mode
5. ⬜ Full tests, CI, screenshots and demo GIF

## Disclaimer

For educational and portfolio use. Respect each provider's terms of service; for example, VirusTotal's free public API is for non-commercial use only. Use only public test indicators in demos.

## License

[MIT](LICENSE)
