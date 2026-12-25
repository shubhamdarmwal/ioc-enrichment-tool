# Scoring

How the tool turns three sources' answers into one verdict. Every number below lives in [`server/src/scoring/weights.js`](../server/src/scoring/weights.js); the logic is in [`score.js`](../server/src/scoring/score.js).

## 1. Each source gets a sub-score (0–100)

| Source | Sub-score |
|---|---|
| **VirusTotal** | From the number of engines saying *malicious*: 10+ → 95, 3–9 → 70, 1–2 → 40. No malicious but 1+ *suspicious* → 20. Otherwise 0. One or two engines alone are often false positives, so they only reach Suspicious. |
| **AbuseIPDB** | Its abuse confidence score as-is (0–100), or 0 when AbuseIPDB whitelists the IP. IPs only. |
| **AlienVault OTX** | From the number of pulses (threat reports) mentioning the IOC: 10+ → 80, 3–9 → 60, 1–2 → 30. **0 when OTX allow-lists it**, because harmless infrastructure such as `8.8.8.8` or `example.com` appears in many pulses. |

A source with no data (*not found*, *not applicable*, timeout, rate limited, bad key, skipped) has **no** sub-score. It is left out, never counted as 0.

## 2. Weighted average, re-normalized

Weights: VirusTotal **0.5**, AbuseIPDB **0.3**, OTX **0.2**. They are re-normalized over the sources that returned data, so a missing source doesn't pull the score down.

> A hash: AbuseIPDB doesn't check hashes, so VirusTotal and OTX share the weight: 0.5 / 0.7 = **0.71** and 0.2 / 0.7 = **0.29**.

## 3. Overrides

An average can hide one strong signal, so a few rules run after it, in this order:

1. **Allow-list cap:** if a source allow-lists the IOC *and* 0 VirusTotal engines flag it, the score is capped at 59 (at most Suspicious).
2. **VirusTotal 10+ engines:** at least 60 (Malicious).
3. **Two sources in the malicious band:** at least 60 (Malicious).

The cap runs first, so real evidence from rules 2 and 3 wins over an allow-list.

## 4. Verdict bands

| Risk score | Verdict |
|---|---|
| 0–24 | Clean |
| 25–59 | Suspicious |
| 60–100 | Malicious |
| no source had data | **Unknown**: no data is not the same as clean |

Private and reserved addresses are never sent to any source, so they are always Unknown, with the reason.

## 5. Confidence

- **High:** 2+ sources with data, and they agree on the verdict band.
- **Medium:** 2+ sources that disagree.
- **Low:** only 1 source had data.
- A source that should have answered but couldn't (timeout, rate limit, bad or missing key) lowers confidence one step.

## 6. Every verdict explains itself

`reasons[]` lists each source's contribution, the weighted sum, any override that fired and why the confidence is what it is. The web page shows it as the "Why?" list.

## Worked examples (real lookups)

**EICAR test file** (`44d88612fea8a8f36de82e1278abb02f`, harmless by design)

| Source | Answer | Sub-score | Weight |
|---|---|---|---|
| VirusTotal | 65/67 engines: malicious | 95 | 0.71 |
| AbuseIPDB | doesn't check hashes | – | – |
| OTX | in 50+ pulses, but allow-listed | 0 | 0.29 |

95 × 0.71 + 0 × 0.29 = **68**. The allow-list cap doesn't apply (VirusTotal engines do flag it), the 10+ engines override confirms Malicious, and the sources disagree → **Malicious, 68, confidence medium**. Both sources are right: antivirus engines flag EICAR on purpose, and OTX knows it's a test file.

**`1.1.1.1` with a broken VirusTotal key**

VirusTotal answers `auth_error`, AbuseIPDB gives 0 (whitelisted) and OTX 0 (allow-listed). Weights re-normalize to 0.6 and 0.4 → **0**. The two answers agree (high), but VirusTotal couldn't answer, so confidence drops one step → **Clean, 0, confidence medium**.

![Partial failure: VirusTotal key problem, the other sources still answer](images/partial-failure.png)

**`192.168.1.10`**: a private address, sent nowhere → **Unknown**, "Private network (RFC 1918): never sent to third-party threat-intel APIs".
