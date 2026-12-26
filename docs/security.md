# Security

A tool that handles malicious URLs and third-party threat data is itself a target. This is what it protects against, and how.

| Threat | What could happen | Protection | Where |
|---|---|---|---|
| **SSRF** (Server-Side Request Forgery) | Someone submits `http://169.254.169.254/` or an internal URL, hoping the server fetches it | The tool **never fetches user-supplied URLs**; it only parses them. Outgoing requests go only to four hard-coded hosts over https, with redirects refused. Private and reserved IPs (also inside URLs) are never sent to any API. | `server/src/lib/http.js`, `server/src/ioc/ipRanges.js` |
| **Submitting attacker URLs to vendors** | A "scan" makes the vendor visit the URL and share it with its customers | Only existing reports are read. URLhaus lookups use POST, but only to its read-only query addresses. Nothing is ever submitted for a new scan. | `server/src/sources/*.js` |
| **API key leakage** | Keys end up in Git, logs, URLs, responses or the browser | Keys live only in git-ignored `server/.env`, travel only in request headers, and are never logged or returned. Never a `VITE_` variable (Vite sends those to the browser). Tests check that no key appears in any result. GitHub push protection is on. | `server/src/config.js`, `.gitignore` |
| **Leaking internals** | Stack traces or raw upstream errors reveal details or keys | Every error message is written by us. The error handler logs only the message and sends a generic `500`. | `server/src/lib/errors.js`, `middleware/errorHandler.js` |
| **XSS** from threat data | A pulse name or summary contains `<script>` | React escapes all text, and `dangerouslySetInnerHTML` is never used (a test checks that `<img onerror>` in a reason isn't run). A strict CSP (`script-src 'self'`) is the second line of defence. | `client/src/`, `middleware/security.js` |
| **Malicious links** | A vendor link points somewhere else, or opens a script | Vendor links are built from our own templates with validated IDs. The page only links `https://` URLs and opens them with `rel="noopener noreferrer"`. | `server/src/sources/*.js`, `client/src/utils/format.js` |
| **Accidental clicks** | An analyst opens a malicious URL by mistake | IOCs are always shown **defanged** (`hxxps://evil[.]com`) and never as links, in the page, in a CSV column and in the text copied for a ticket (which also leaves out vendor links). | `client/src/components/`, `client/src/utils/ticket.js` |
| **Fake lines in a ticket** | A malware name with a hidden line break adds its own "Verdict: Clean" line to the copied text | Every piece of source text is kept on one line: line breaks, control characters and invisible formatting characters are removed. | `client/src/utils/ticket.js` |
| **CSV injection** | A cell like `=HYPERLINK(...)` runs as a formula in Excel | Every cell is quoted, and cells starting with `= + - @`, tab or CR get a `'` prefix. | `server/src/services/csv.js` |
| **Quota abuse / flooding** | A script in a loop uses up the free API quotas, or floods the server | Per-IP rate limits (lookup 30/min, jobs 5/min, detect 120/min), per-source throttles, a cache, at most 3 running jobs and 50 stored, a 50 kB body limit and zod validation. | `middleware/rateLimiter.js`, `services/` |
| **Saved lookups** | Someone reads which IOCs you looked up | The file is in git-ignored `server/data/`, never holds an API key, and on Linux and macOS only your account can read it (on Windows, the project folder's permissions apply). `npm run clear-saved` removes the text from the file, not just the entries; `SAVE_RESULTS=off` stops saving. | `server/src/services/store.js` |
| **Hostile list files** | A line in a shared list clears or fakes the terminal output | Control and invisible characters in an entry are shown as `?`; JSON output is plain ASCII; files over 1 MB are refused. | `server/scripts/lookup-cli.js`, `services/listFile.js` |
| **Guessing other people's jobs** | Reading someone else's bulk results by trying ids 1, 2, 3 | Job ids are random UUIDs. | `server/src/services/jobs.js` |
| **Untrusted API responses** | A changed or hostile response breaks parsing or injects data | Only needed fields are kept, types are checked and long text is cut. | `server/src/sources/*.js` |
| **Clickjacking, MIME sniffing** | The page is framed by another site, or a file is run as the wrong type | helmet: `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`; HSTS in production. `X-Powered-By` is off. | `middleware/security.js` |
| **Network exposure** | Other devices on the network use your API keys through the server | The server listens on `127.0.0.1` by default. | `server/src/config.js` |
| **Supply chain** | A compromised dependency or CI action | `npm ci` from the lock file in CI, actions pinned to exact commits, read-only CI permissions, no secrets in CI, Dependabot updates. | `.github/` |

## Known limits

- The rate limiter keys on the client IP. Behind a reverse proxy, Express's `trust proxy` setting would be needed.
- Limits are counted on this computer only. Calls made with the same API key elsewhere are not included.
- There is no user authentication: the tool is meant for one person on their own computer.

## Reporting a problem

Please open a GitHub issue without exploit details, or contact the maintainer through their GitHub profile.
