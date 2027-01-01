<div align="center">
  <img src="./screenshots/banner.svg" alt="ThreatLens — Multi-Source Threat Intelligence CLI" width="100%">

  <br> 

[![Awesome](https://awesome.re/badge.svg)](https://github.com/jivoi/awesome-osint)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-711%20passed-brightgreen.svg)](tests/)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF.svg)](.github/workflows/security.yml)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#-contributing)
[![Maintained](https://img.shields.io/badge/maintained-yes-success.svg)](#)

  <br>

  <p><b>Investigate IPs, domains, hashes, and CVEs across 8 free threat intel sources — without switching between browser tabs.</b></p>

  <p>
    <a href="#-quick-start"><b>Quick Start</b></a> ·
    <a href="#-usage"><b>Usage</b></a> ·
    <a href="#️-architecture"><b>Architecture</b></a> ·
    <a href="#-api-keys"><b>API Keys</b></a> ·
    <a href="#-screenshots"><b>Screenshots</b></a> ·
    <a href="#-contributing"><b>Contributing</b></a>
  </p>
</div>

<br>

> 🚀 Proudly featured in the official **[Awesome OSINT](https://github.com/jivoi/awesome-osint)** repository.
>
> 🧠 A ThreatLens contribution is featured in the **[XERJ Corpus Hub](https://hub.xerj.org/contributors/AbdaullahAG)**.

---

## 📖 Overview

**ThreatLens** is a single command-line tool that unifies threat intelligence lookups across the most trusted free OSINT sources. Instead of pasting an IP into five different websites, ThreatLens queries them all in one run, normalizes the results, and gives you a clear verdict — in the terminal, or in a polished, color-coded Excel/JSON/CSV report.

Built for SOC analysts, incident responders, threat hunters, and anyone who wants fast, reliable IOC enrichment without leaving the shell.

<table>
<tr>
<td width="50%" valign="top">

**Why ThreatLens**
- One command instead of five browser tabs
- Auto-extracts IOCs straight out of raw logs
- A single failing/rate-limited API never blocks the rest
- Works entirely on free API tiers
- Local SQLite cache — repeated lookups are instant
- Request budget cap prevents runaway API spend

</td>
<td width="50%" valign="top">

**Not for**
- Real-time/streaming detection pipelines
- Paid/enterprise-only intel feeds
- Replacing a full SIEM or SOAR platform

</td>
</tr>
</table>

---

## ✨ Features

| Feature | Details |
|---|---|
| 🎯 **IOC Types** | IP, Domain, URL, File Hash (MD5 / SHA1 / SHA256), CVE |
| 🔌 **Integrated APIs** | AbuseIPDB, VirusTotal, AlienVault OTX, Shodan, URLScan.io, NVD, **CISA KEV**, **EPSS** |
| 📄 **Log Parsing** | Auto-extract IOCs from plain text/log files, plus native support for **Zeek**, **Suricata `eve.json`**, **Sysmon (JSON)**, and generic **JSONL** |
| 🧭 **CVE Decision Cards** | Deterministic, explainable **Patch / Isolate / Monitor / Not affected** recommendation per CVE, or **Undetermined** when a source did not answer, driven by CISA KEV, EPSS, CVSS, and the affected versions in your asset inventory |
| 🗂️ **Asset Inventory** | Import a CSV of hosts/IPs with criticality and internet-facing status; correlated against CVE results |
| 📤 **SIEM Export** | Opt-in export to **Splunk HEC**, **Elastic `_bulk`**, and **Microsoft Sentinel** (modern Logs Ingestion API) |
| 🧾 **Evidence Packs** | ZIP export of an investigation with a SHA-256 manifest for basic chain-of-custody |
| 📊 **Reports** | Excel (color-coded), JSON, CSV |
| 🕒 **Evidence Dates** | When each source last scanned or received a report about an IOC, with a warning when the evidence is outdated |
| 🛡 **Engines Behind the Verdict** | Names the VirusTotal engines that flagged an IOC, and warns when no other source supports the verdict |
| 💾 **Local Cache** | SQLite cache with configurable TTL — skip re-querying known IOCs, plus a cached CISA KEV feed (24h TTL) |
| 🔐 **Privacy Controls** | Standard, passive, approved-provider-only, and local-only modes; sensitive URL query parameters are removed before external lookups |
| 👁️ **IOC Watchlist** | Local SQLite watchlist with expiry, manual scans, and change tracking for verdict and risk signals |
| 🧠 **Investigation Memory** | Search saved IOC observations, compare verdict/source history, find IOCs co-occurring in prior investigations, and manage local retention/export |
| 🛡️ **Security** | Redirect blocking, host allow-listing, API-key redaction in logs, spreadsheet-formula neutralisation, CSV/log DoS limits |
| 🔒 **Lockfile** | `requirements.lock` with SHA-256 hashes for reproducible installs |
| 💻 **CLI Experience** | Rich progress bars, colored tables, and a clean verdict summary |
| 🧩 **Architecture** | Modular enrichers/parsers/exporters, typed models, strict separation of concerns |
| ✅ **Tested** | 711 unit & integration tests with `pytest`; CI via GitHub Actions |
| ⚡ **Resilient** | One failing API or SIEM destination never blocks the others — errors are isolated and logged |

---

## 🚀 Quick Start

```bash
# 1. Clone & install
git clone https://github.com/AbdaullahAG/threatlens.git
cd threatlens
pip install -r requirements.txt

# 2. Configure your API keys
cp config/keys.env.example config/keys.env
# → edit config/keys.env and fill in your keys

# 3. Run your first scan
python main.py -i 45.33.32.156
```

> 💡 **NVD (CVE lookups) works out of the box with no API key.** Every other API offers a free tier that takes under 2 minutes to sign up for — see [API Keys](#-api-keys) below.

### Reproducible install (with locked dependencies)

```bash
pip install --require-hashes -r requirements.lock
```

Python 3.10 or newer is recommended. ThreatLens still runs on 3.9, but some dependencies no longer publish security fixes for it.

---

## 🧰 Usage

<table>
<tr><td>

```bash
# Investigate a single IP
python main.py -i 45.33.32.156
```

</td><td>Basic single-IOC lookup</td></tr>
<tr><td>

```bash
# Investigate multiple IOC types at once
python main.py -i 45.33.32.156 -d malware.example.com \
  -s d41d8cd98f00b204e9800998ecf8427e -c CVE-2021-44228
```

</td><td>Mix and match IOC types in one run</td></tr>
<tr><td>

```bash
# Parse a log file — all IOCs auto-extracted
python main.py --file /var/log/apache2/access.log
```

</td><td>Bulk investigate straight from raw logs</td></tr>
<tr><td>

```bash
# Output JSON instead of Excel
python main.py -i 8.8.8.8 --format json
```

</td><td>Machine-readable output for pipelines</td></tr>
<tr><td>

```bash
# Use only specific APIs
python main.py -i 8.8.8.8 --apis abuseipdb virustotal
```

</td><td>Restrict enrichment to selected sources</td></tr>
<tr><td>

```bash
# Generate every report format at once
python main.py --file access.log --format all
```

</td><td>Excel + JSON + CSV in a single run</td></tr>
<tr><td>

```bash
# Lookup a CVE — no API key needed
python main.py -c CVE-2021-44228 --apis nvd --format json
```

</td><td>CVE enrichment via NIST NVD (free, no key)</td></tr>
<tr><td>

```bash
# Verbose / debug mode
python main.py -i 8.8.8.8 -v
```

</td><td>More detail about what ThreatLens does; configured keys are never printed</td></tr>
<tr><td>

```bash
# Check a CVE against CISA KEV + EPSS, with an asset-aware decision
python main.py -c CVE-2021-44228 --apis nvd cisa_kev epss \
  --import-assets assets.csv --decision-cards
```

</td><td>Patch / Isolate / Monitor / Not-affected recommendation</td></tr>
<tr><td>

```bash
# Parse a Suricata eve.json and export to Splunk
python main.py --file eve.json --log-format suricata \
  --export splunk
```

</td><td>SOC log ingestion → SIEM export</td></tr>
<tr><td>

```bash
# Build a hash-manifested evidence pack for the investigation
python main.py -i 45.33.32.156 --evidence-pack
```

</td><td>ZIP with a SHA-256 manifest for chain-of-custody</td></tr>
</table>

<details>
<summary><b>See all CLI flags</b></summary>
<br>

| Flag | Description |
|---|---|
| `-i, --ip` | IP address(es) to investigate |
| `-d, --domain` | Domain(s) or URL(s) to investigate; `evil[.]com` and `hxxps://` are understood |
| `-s, --hash` | File hash(es) — MD5 / SHA1 / SHA256 |
| `-c, --cve` | CVE ID(s), e.g. `CVE-2021-44228` |
| `-f, --file` | Path to a log/text file to auto-extract IOCs from |
| `--log-format` | Format of `--file`: `auto` (default) \| `text` \| `zeek` \| `suricata` \| `sysmon` \| `jsonl` |
| `--apis` | Restrict enrichment to a specific set of APIs (now includes `cisa_kev`, `epss`) |
| `--format` | Output format: `excel` (default) \| `json` \| `csv` \| `all` |
| `--output` | Directory to save reports (default: `./output`) |
| `--no-report` | Print results to terminal only; investigation history may still be stored |
| `--import-assets` | Import an asset inventory CSV (hostname/ip, criticality, internet_facing, owner, product, os, components); works with or without IOCs |
| `--decision-cards` | Produce a Patch/Isolate/Monitor/Not-affected card for every CVE result, on screen and in every report |
| `--export` | Send results to one or more SIEM destinations: `splunk` \| `elastic` \| `sentinel` (opt-in, must be configured in `config/keys.env`) |
| `--export-insecure-tls` | Disable TLS verification for Splunk and Elastic export (testing only; logs a loud warning) |
| `--evidence-pack` | Package the investigation into a SHA-256-manifested ZIP |
| `--cache-path` | SQLite path for local cache (default: `.threatlens/investigations.db`) |
| `--cache-ttl` | Cache lifetime in seconds (default: 3600) |
| `--stale-after DAYS` | Report provider evidence older than this as outdated (1-3650; default: 90) |
| `--no-cache` | Bypass IOC-result and provider-feed caches; history and asset inventory are unaffected |
| `--no-history` | Do not save this run to local investigation history |
| `--privacy-mode` | External lookup policy: `standard` \| `passive` \| `approved-only` \| `local-only` |
| `--approved-apis` | Provider allow-list required for `approved-only` mode (combined with `--apis`, if supplied) |
| `--privacy-preview` | Show original and sanitized IOCs, providers, and destinations before enrichment |
| `--watchlist-add` | Add provided IOCs to the local watchlist |
| `--watchlist-list` | List active local watchlist entries |
| `--watchlist-remove` | Remove one or more `TYPE:VALUE` entries from the watchlist |
| `--watchlist-scan` | Scan active watchlist entries and show changes since the previous stored observation |
| `--watchlist-ttl-days` | Watchlist expiry on add (1-3650 days; default: 90) |
| `--history-list` | List recent saved observations; combine with history filters |
| `--history-search QUERY` | Search saved IOC values and provider names |
| `--history-ioc TYPE:VALUE` | Show one IOC's saved verdict timeline and co-occurring IOCs |
| `--history-type` / `--history-verdict` / `--history-severity` | Filter local history by IOC type, verdict, or CVE severity |
| `--history-after` / `--history-before` | Filter local history by inclusive ISO date or timestamp |
| `--history-limit` | Limit history results to 1-500 observations (default: 50) |
| `--history-export PATH` | Export matching history as redacted JSON to a new file |
| `--history-delete ID` | Delete one investigation and its history index by UUID |
| `--history-prune-days DAYS` | Explicitly delete investigations older than the requested age (1-36500 days) |
| `--max-requests` | Cap on external API calls per run (default: 250); a warning says beforehand when it is too low |
| `--vt-max N` | With more IOCs than this, ask VirusTotal only about the N where its answer matters most; `0` asks about all (default: 40, about 10 minutes with a free key) |
| `--max-iocs` | Maximum unique IOCs per run (default: 1000) |
| `--allow-private-iocs` | Allow private/loopback IPs and internal names such as `host.local`, also from `--file` (disabled by default; they are sent to the providers) |
| `--delay` | Delay between API calls, for rate-limit tuning (default: 0.5 seconds) |
| `--timeout` | HTTP request timeout in seconds (default: 10) |
| `--max-file-size-mb` | Maximum log file size in MiB (default: 10; maximum: 100) |
| `--config FILE` | Path to the keys file (default: `config/keys.env`) |
| `-v, --verbose` | Enable debug logging |
| `--version` | Show the version |

The exit status is `0` only when everything requested was done. A failed asset import, a report or export that could not be written, or a scan that no source answered gives `1`. Options that would be ignored are refused.

</details>

---

## 🧭 Vulnerability & SOC Triage (v2.2)

ThreatLens can go beyond IOC lookups into lightweight CVE triage and log ingestion:

- **CISA KEV + EPSS** enrich every CVE result alongside NVD's CVSS score. The KEV catalog (~1,600+ entries) is downloaded once and cached locally for 24h instead of being re-fetched per CVE; EPSS scores are batch-fetched for all CVEs in a run.
- **CVE Decision Cards** (`--decision-cards`) turn that data into one of **Patch / Isolate / Monitor / Not affected**, using an explicit, auditable rule table (not a black-box score) — every card includes the reasons behind it. A CISA KEV listing is a hard floor: it is never downgraded to "Monitor". An EPSS probability of 50% or more gives "Patch". When CISA KEV or NVD did not answer, the card says **Undetermined** instead of advising to wait.
- **Priority and next steps**: every card has a priority (Critical, High, Medium, Low), and the most urgent card comes first. Numbered steps name the hosts to act on, in order. A business-critical server that is not internet-facing is not isolated: it gets "Patch" with Critical priority when the CVE is severe or exploited, and a way to limit access to it until then. Both are in every report.
- **Isolate needs facts**: it interrupts a service, so it is only advised for an internet-facing asset whose version is known to be affected, when the vulnerability can be attacked over the network, and is either in CISA KEV or is severe on a business-critical asset. If the product matches but the version is missing or unclear, the card says "Patch" and names the hosts to check first.
- **Version comparison**: versions in the inventory (`log4j-core 2.14.1`, `SQL Server 15.0`, `FortiOS 7.2.5`) are compared with the ranges NVD lists. A version outside them rules the asset out. Unclear cases (`Tomcat 9` when only some 9.x are affected, or an OpenSSH version on Ubuntu, whose fixes do not change the version) are left for you to check. Service packs are compared. A cumulative update (`CU17`) is left to check, and hotfixes and mitigations are not visible in a version number.
- **Asset Inventory** (`--import-assets assets.csv`) lets the decision logic factor in whether an affected product is actually running anywhere, and whether that asset is internet-facing and business-critical. Required CSV columns: a hostname/ip column plus `criticality` (`critical`/`high`/`medium`/`low`); optional: `internet_facing`, `owner`, `product`, `os`, `components`. Comma, semicolon and tab separators, UTF-8 and UTF-16 are read; other columns are ignored and named. A missing criticality or exposure is kept as unknown. Rows that cannot be imported are listed with the reason, and rule out "Not affected" until they are fixed. Matching is a best-effort heuristic (see the code docstrings for its documented limits) — treat "Not affected" as "no match found," not an absolute guarantee. It is returned only when every asset has product data and none of it resembles an affected product or shares its vendor or product family; otherwise the card says what is missing or which hosts to verify. Separate several products in one cell with `;`. Add the version to get a definite answer.
- **Bundled components**: an application's name does not reveal the libraries inside it. List them in the `components` column (or write `none`). Until then, a CVE in commonly bundled software such as Log4j or OpenSSL is reported as "not checked" for that asset, never as "Not affected". For exact matching, use CPE names in either column.

  ```csv
  hostname,criticality,internet_facing,product,components
  shop1,critical,yes,Spring Boot,log4j-core 2.14.1; jackson-databind
  proxy1,high,yes,cpe:2.3:a:f5:nginx:1.24.0,none
  ```

- **`Clean` needs evidence**: a verdict is `Clean` only when AbuseIPDB or VirusTotal answered without findings. Silence from OTX, URLScan.io or Shodan gives `Unknown`.
- **`Malicious` needs more than one or two engines**: an IP, domain or URL is `Malicious` with at least 3 VirusTotal detections, an AbuseIPDB score of 75 or higher, or a malicious URLScan.io verdict. One or two detections give `Suspicious`. A file is `Malicious` when at least 10 engines, or half of them, detect it.
- **Every source is asked**: a bad answer from one does not skip the others, so nothing that contradicts or confirms it is missed. A source that fails is named with the reason (rate limited, key rejected, timed out), and an answer with a missing source is not cached.
- **Large logs**: a free VirusTotal key allows 4 lookups per minute and 500 per day. With more than 40 IOCs (`--vt-max`), the other sources are asked about all of them first, then VirusTotal about the doubtful ones and those no other source can clear. The rest are marked as not asked.
- **CVSS**: NIST's own score is used when there is one, otherwise the highest that NVD publishes. When someone else rates the CVE higher, the result says so.
- **Confidence** counts only the sources that support the verdict; each one with outdated evidence lowers it. An `Unknown` verdict has a confidence of 0.
- **Evidence dates**: a fresh lookup can return an old scan. The *Evidence Dates* table shows when each source last scanned the indicator or received a report about it. Evidence older than 90 days (`--stale-after DAYS`) is marked ⚠ and lowers the confidence score; the verdict stays, with a warning when nothing newer supports it. Detections of a file do not expire. VirusTotal's date is that of its last scan: a single engine's entry can be older.
- **VirusTotal alone**: the engines that flagged an indicator are listed by name, so you can check them. When an IP, domain or URL is suspicious or malicious and no other source recently supports it, the result says that only VirusTotal does, because an engine's entry may be left over from an earlier owner. The verdict and the confidence score do not change.
- **Log parsers**: `--file` now accepts `--log-format zeek|suricata|sysmon|jsonl` (or `auto`-detects) for Zeek TSV logs, Suricata `eve.json`, JSON-exported Sysmon events, and generic JSON-Lines logs — all streamed line-by-line with size/row limits, so a single malformed line never aborts the scan. Defanged indicators (`hxxp://evil[.]com`), IPv6 and UTF-16 files are understood. Names that look like files (`run.sh`) are skipped and listed.
- **SIEM export** (`--export splunk elastic sentinel`) is fully opt-in and only activates for destinations with complete credentials in `config/keys.env`. Sentinel uses the modern **Logs Ingestion API** (Entra ID app registration → Data Collection Endpoint/Rule), not the deprecated HTTP Data Collector API.
- **Evidence packs** (`--evidence-pack`) bundle the investigation's results (and decision cards with the assets concerned, if produced) into a ZIP with a `manifest.json` recording a SHA-256 hash of every file inside.

---

## 🔐 Privacy Controls and IOC Watchlist (v2.3)

- `--privacy-mode passive` uses the configured read-only provider lookups. `--privacy-mode approved-only --approved-apis ...` restricts lookups to the named providers; only providers both approved and selected with `--apis` are used.
- `--privacy-mode local-only` disables external requests and uses unexpired local enrichment cache entries when available. A cache miss is reported as `Unknown`.
- URL query parameters with names associated with credentials or tokens are stripped from external lookups. The original stays in the local database; reports, SIEM exports and evidence packs contain the sanitized value. `--privacy-preview` lists the original value, sanitized value, provider, and destination before the lookups start; it does not wait for a confirmation. To review without sending anything, add `--privacy-mode local-only`.
- `--watchlist-add` stores supplied IOCs locally for 90 days by default (`--watchlist-ttl-days` changes this). `--watchlist-list` and `--watchlist-remove TYPE:VALUE` manage entries; `--watchlist-scan` bypasses IOC-result cache and compares fresh results with the last stored observation, showing old and new values. A source that did not answer is named and its last known values are kept, so an outage is never reported as a change.
- Watchlist membership and observations are local SQLite data. `--no-history` prevents a watchlist scan from saving its observation, so its next persisted scan compares with the last saved observation. `--no-cache` bypasses both IOC-result and provider-feed caches.

```bash
# Add an IOC and review its sanitized value and provider destinations
python main.py --domain "https://example.com/path?access_token=secret" --watchlist-add --privacy-preview

# Manage and scan local watchlist entries
python main.py --watchlist-list
python main.py --watchlist-scan --privacy-mode approved-only --approved-apis virustotal urlscan
python main.py --watchlist-remove IP:8.8.8.8

# Use local cached intelligence without contacting providers
python main.py -i 8.8.8.8 --privacy-mode local-only --no-report

# Search previous investigations and inspect one IOC's timeline
python main.py --history-search example.com --history-type Domain --history-after 2026-01-01
python main.py --history-ioc IP:8.8.8.8
```

The watchlist stores IOC values and change snapshots in the local database. The file is readable only by its owner on Linux and macOS. Protect it according to your incident-response data-handling policy.

### Local investigation memory

Every normal investigation is recorded locally unless `--no-history` is used. ThreatLens indexes the saved IOC type/value, verdict, severity, confidence, provider names, and timestamp in SQLite. Existing investigation records are indexed when the database is first opened after this update. When a new scan includes a previously investigated IOC, the terminal shows its latest saved verdict and provider names beside the current result.

```bash
# List recent observations or filter them
python main.py --history-list --history-verdict Malicious --history-limit 100

# Search IOC values/provider names with type, severity, and date filters
python main.py --history-search example --history-type Domain --history-after 2026-01-01 --history-before 2026-12-31

# Show an IOC's timeline and indicators recorded in the same investigations
python main.py --history-ioc Domain:example.com

# Export matching observations as redacted JSON to a new file
python main.py --history-export history.json --history-type IP

# Remove one investigation by ID, or explicitly prune records older than a retention window
python main.py --history-delete 00000000-0000-0000-0000-000000000000
python main.py --history-prune-days 365
```

History search is local and does not contact providers. IOC “relatedness” means the IOCs appeared in the same saved investigation; it does not assert that they belong to the same campaign. Search/export are capped at 500 observations per operation; a message says when more matched. Exports redact configured credentials and sensitive URL query parameters, require a new filename, and do not overwrite existing files. Deletion and pruning remove investigation records and their search index entries, but do not clear the enrichment cache, watchlist, or asset inventory.

## 🏗️ Architecture

```
threatlens/
├── main.py                      # CLI entry point & argument parser
├── requirements.txt             # Runtime dependencies
├── requirements-dev.txt         # Dev/CI tooling (ruff, bandit, pip-audit, pip-tools)
├── requirements.lock            # Pinned lockfile with SHA-256 hashes
├── pytest.ini                   # pytest configuration (marks, etc.)
├── config/
│   ├── keys.env.example         # Template with every setting
│   └── keys.env                 # Your API keys (copy of the template, never committed)
├── output/                      # Generated reports land here
├── src/
│   ├── engine.py                # Main orchestrator (collect → look up → decide → report → export)
│   ├── collection.py            # IOCs from arguments, log files or the watchlist
│   ├── lookup.py                # Asks the sources within their limits, and caches the answers
│   ├── history_commands.py      # Search, timeline, export and deletion of saved investigations
│   ├── models.py                # IOC, EnrichmentResult & AssetRecord dataclasses
│   ├── storage.py               # SQLite cache, feed cache, investigation & asset history
│   ├── parsers/
│   │   ├── ioc_parser.py        # Regex-based IOC extractor with validation (plain text/logs)
│   │   ├── common.py            # Shared streaming/validation helpers for log parsers
│   │   ├── zeek.py              # Zeek TSV logs (conn/dns/http/ssl/files.log)
│   │   ├── suricata.py          # Suricata eve.json (alert/dns/http/tls/fileinfo)
│   │   ├── sysmon.py            # Sysmon JSON-exported Windows Event Log (EIDs 1, 3)
│   │   └── jsonl.py             # Generic, schema-agnostic JSON-Lines extractor
│   ├── enrichers/
│   │   ├── base.py              # Abstract base — safe HTTP client (redirect-block, budget, retry)
│   │   ├── registry.py          # Enricher dispatcher
│   │   ├── abuseipdb.py         # AbuseIPDB      (IP)
│   │   ├── virustotal.py        # VirusTotal     (IP / Domain / URL / Hash)
│   │   ├── otx.py               # AlienVault OTX (IP / Domain / URL / Hash)
│   │   ├── shodan.py            # Shodan         (IP)
│   │   ├── urlscan.py           # URLScan.io     (URL / Domain)
│   │   ├── nvd.py               # NVD / NIST     (CVE — no key required)
│   │   ├── cisa_kev.py          # CISA KEV       (CVE — cached bulk feed, no key required)
│   │   └── epss.py              # FIRST.org EPSS (CVE — batch-fetched, no key required)
│   ├── decision/
│   │   ├── cve_decision.py      # Deterministic Patch/Isolate/Monitor/Not-affected logic
│   │   ├── asset_correlation.py # CVE ↔ asset-inventory matching heuristic
│   │   └── versions.py          # Inventory versions ↔ affected version ranges from NVD
│   ├── assets/
│   │   └── importer.py          # Safe CSV asset-inventory importer
│   ├── exporters/
│   │   ├── base.py              # Allow-listed, retrying, TLS-verified HTTP POST client
│   │   ├── splunk.py            # Splunk HTTP Event Collector
│   │   ├── elastic.py           # Elasticsearch _bulk API
│   │   ├── sentinel.py          # Microsoft Sentinel — modern Logs Ingestion API
│   │   └── dispatcher.py        # Builds configured exporters, isolates per-destination failures
│   ├── evidence/
│   │   └── pack.py              # ZIP evidence pack with a SHA-256 manifest
│   ├── reporters/
│   │   ├── excel_reporter.py    # Color-coded Excel reports
│   │   ├── other_reporters.py   # JSON & CSV output
│   │   ├── files.py             # Report names that never overwrite an earlier report
│   │   ├── history.py           # Local history tables
│   │   └── terminal_display.py  # Rich terminal tables
│   └── utils/
│       ├── config.py            # API key loader & runtime config
│       ├── logger.py            # Rich logging setup
│       ├── banner.py            # ASCII banner
│       ├── dates.py             # Provider timestamps & evidence age
│       ├── tlds.py              # Top-level domains (IANA)
│       ├── quota.py             # Per-run request budget (thread-safe)
│       └── security.py         # IOC validation, formula neutralisation, secret redaction
└── tests/
    ├── conftest.py                     # pytest fixtures & --run-e2e flag
    ├── test_core.py                    # IOC parser, verdict logic, cache round-trip
    ├── test_enrichers.py               # BaseEnricher HTTP edge-cases — mock only
    ├── test_reporters.py               # Excel/CSV formula protection + SQLite integration
    ├── test_vuln_intel_enrichers.py    # CISA KEV + EPSS enrichers, feed cache
    ├── test_cve_decision.py            # Deterministic CVE Decision Card logic
    ├── test_asset_importer.py          # CSV asset import + storage persistence
    ├── test_asset_correlation.py       # CVE ↔ asset matching heuristic
    ├── test_log_parsers.py             # Zeek, Suricata, Sysmon, generic JSONL parsers
    ├── test_exporters.py               # Splunk/Elastic/Sentinel exporters — mocked HTTP
    ├── test_investigation_history.py   # Search, filters, timelines, related IOCs, export, deletion, retention
    ├── test_evidence_pack.py           # Evidence pack ZIP + manifest integrity
    ├── test_lookup_reliability.py      # Provider failures, limits, scores, key redaction
    ├── test_log_extraction.py          # What is and is not an IOC, hostile lines, encodings, log shapes
    ├── test_asset_exposure.py          # Missing or differently written inventory data
    ├── test_versions.py                # Version comparison, and the decisions that follow from it
    ├── test_lookup_limits.py           # Large logs, request limits, interruption
    ├── test_output_and_storage.py      # Every output, exports, database, offline runs of the real program
    ├── test_live_providers.py          # Real provider responses, using your keys (opt-in, --run-e2e)
    └── test_cli_e2e.py                 # Full CLI run against real NVD API (opt-in, --run-e2e)
```

**Design principles**

- **Pluggable enrichers** — a new intel source is one file in `src/enrichers/` that subclasses `BaseEnricher`, plus its entry in `src/enrichers/registry.py`, `src/utils/config.py` and the `--apis` choices in `main.py`.
- **Typed IOCs** — IOC types are enums, not raw strings, catching mistakes at development time instead of runtime.
- **Safe HTTP client** — `BaseEnricher.get()` enforces HTTPS-only, host allow-listing, redirect blocking, 429/Retry-After handling, and request budget capping in one place.
- **CI/CD-friendly config** — keys are read from `config/keys.env` with a fallback to system environment variables.
- **Per-enricher rate limiting** — published limits (NVD: 5 requests per 30 seconds without a key) are respected up front, other limits are waited out, and `--delay` adds a pause between calls.
- **Fault isolation** — every enricher error is caught, logged, and stored in `result.errors`; a single failing API never brings down the whole scan.
- **Spreadsheet safety** — all values written to Excel and CSV are neutralised against formula-injection (`=`, `+`, `-`, `@` prefixes).

---

## 🔑 API Keys

| Provider | Sign Up | Free Tier |
|---|---|---|
| [AbuseIPDB](https://www.abuseipdb.com/register) | Free | 1,000 checks/day |
| [VirusTotal](https://www.virustotal.com/gui/join-us) | Free | 4 req/min · 500 req/day |
| [AlienVault OTX](https://otx.alienvault.com) | Free | Unlimited (public feed) |
| [Shodan](https://account.shodan.io/register) | Free | Limited lookups |
| [URLScan.io](https://urlscan.io/user/signup) | Free | Key required to read scan verdicts; two requests per lookup |
| [NVD / NIST](https://nvd.nist.gov/developers/request-an-api-key) | Optional | No key required; a free key makes scans of many CVEs about 10 times faster |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Not needed | Free, no key |
| [FIRST.org EPSS](https://www.first.org/epss/) | Not needed | Free, no key |

> ⚠️ **Using it at work:** VirusTotal does not allow its free public API in commercial products or services, or in business workflows that do not contribute new files ([terms](https://docs.virustotal.com/docs/public-vs-premium-api)). Use a premium key, or leave VirusTotal out with `--apis`. Check the other providers' terms too.

SIEM export destinations (also read from `config/keys.env`, all optional and opt-in via `--export`): `SPLUNK_HEC_URL` / `SPLUNK_HEC_TOKEN` / `SPLUNK_ALLOWED_HOSTS`, `ELASTIC_URL` / `ELASTIC_API_KEY` / `ELASTIC_ALLOWED_HOSTS`, and `SENTINEL_TENANT_ID` / `SENTINEL_CLIENT_ID` / `SENTINEL_CLIENT_SECRET` / `SENTINEL_DCE_ENDPOINT` / `SENTINEL_DCR_IMMUTABLE_ID` / `SENTINEL_STREAM_NAME`. The Splunk and Elastic allow-list variables are required comma-separated exact DNS names or IP addresses; wildcards are rejected. `SPLUNK_HEC_URL` may be the server address or the full collector address. Events carry `@timestamp` (the time of the lookup) and `investigation_id`.

---

## 🧪 Testing

```bash
# Install the test tools
pip install -r requirements-dev.txt

# Run all unit and integration tests (no network required)
pytest tests/ -v

# With coverage report
pytest tests/ -v --cov=src --cov-report=term-missing

# Run the checks against the real providers
pytest tests/test_cli_e2e.py tests/test_live_providers.py --run-e2e -v
```

### What's tested

| Test file | Coverage |
|---|---|
| `test_core.py` | IOC parser (all types + edge cases), verdict logic, SQLite cache round-trip |
| `test_enrichers.py` | `BaseEnricher.get()` — redirect blocking, budget exhaustion, 429+Retry-After, API-key redaction in logs, non-JSON response, invalid JSON, host allow-list, HTTP scheme block |
| `test_reporters.py` | Excel & CSV formula-injection neutralisation (7 prefix variants), numeric passthrough, SQLite TTL expiry, upsert, investigation recording |
| `test_vuln_intel_enrichers.py` | CISA KEV feed caching/TTL, EPSS batch prefetching, missing/unexpected-field tolerance |
| `test_cve_decision.py` | Every Patch/Isolate/Monitor/Not-affected branch, the KEV hard-floor rule, and validation |
| `test_asset_importer.py` | Column validation, formula neutralisation, size/row DoS limits, storage persistence |
| `test_asset_correlation.py` | Product names as people write them, CPE names, bundled components, exposure aggregation, "not checked" vs "not affected" |
| `test_log_parsers.py` | Zeek TSV, Suricata `eve.json`, Sysmon JSON, generic JSONL — malformed-line tolerance, private-IP rejection, oversized-line limits |
| `test_exporters.py` | Splunk/Elastic/Sentinel — mocked HTTP, allow-list enforcement, secret redaction, retry/backoff, dispatcher fault isolation |
| `test_provider_response_validation.py` | Mocked provider payloads — response field allow-lists, bounded scores, CVE validation, and EPSS batch limits |
| `test_security_controls.py` | URL/host allow-lists, bounded HTTP bodies, IOC rules, spreadsheet formula safety, and secret redaction |
| `test_provider_signals.py` | How provider signals combine: no source erases another, OTX pulses are weak evidence, silence is not a clean verdict |
| `test_evidence_dates.py` | Provider date formats, outdated evidence and confidence, `--stale-after`, and dates in every output |
| `test_virustotal_engines.py` | Names of the flagging engines, the VirusTotal-only warning, and both in every output |
| `test_engine_actions.py` | Failed asset imports keep the previous inventory, rejected watchlist removals fail, outdated cached verdicts are not reused |
| `test_project_metadata.py` | One version constant, a changelog section for it, and a complete key template without values |
| `test_watchlist.py` | Watchlist input validation, expiry, duplicate handling, and storage limits |
| `test_investigation_history.py` | History search/filtering, legacy indexing, IOC timelines and co-occurrence, redacted export, deletion, and retention |
| `test_evidence_pack.py` | ZIP contents, SHA-256 manifest integrity, secret redaction in packaged data |
| `test_lookup_reliability.py` | Each kind of provider failure, rate limits, CVSS selection, key redaction in logs and tracebacks, refused internal names |
| `test_log_extraction.py` | What is and is not an IOC, hostile lines in linear time, Windows encodings, Sysmon/Suricata/Zeek export shapes |
| `test_asset_exposure.py` | Missing or differently written inventory data never reads as "Not affected"; inventory file formats |
| `test_versions.py` | Versions as vendors write them against NVD ranges; no isolation without an affected version; backported fixes |
| `test_lookup_limits.py` | Which IOCs VirusTotal is asked about, request budget, free-key limit, interruption |
| `test_output_and_storage.py` | 80-column output, report contents, partial SIEM failures, database safety, watchlist outages, and offline runs of the real program |
| `test_live_providers.py` | Opt-in check of every provider's real responses with the keys in `config/keys.env` (`--run-e2e`); providers without a key are skipped |
| `test_cli_e2e.py` | Full subprocess run: `python main.py -c CVE-2021-44228 --apis nvd --format json` → exit 0, valid JSON, correct verdict |

---

## 🔐 Security

| Control | Implementation |
|---|---|
| HTTPS-only | `BaseEnricher.get()` / `BaseExporter._post()` reject any non-`https://` URL before making a request |
| Host allow-list | Enrichers use exact provider hosts; Splunk/Elastic require an independent exact host allow-list, and Sentinel restricts its ingestion domain and Entra login host |
| Redirect blocking | All requests use `allow_redirects=False`; provider sessions ignore ambient proxy and netrc settings |
| Bounded HTTP | Provider and exporter responses are streamed with byte limits; JSON structure, nesting, collection sizes, and accepted fields are bounded |
| 429 / Retry-After | Two retries respecting the `Retry-After` header (capped at 60 s), then the provider is left alone for a minute; exporters retry with capped exponential backoff |
| Request budget | `--max-requests` hard-caps total API calls per run |
| API-key / secret redaction | Configured secrets and credential-like URL values are removed from logs, reports, SIEM exports, and evidence packs |
| Formula injection | Excel/CSV values are neutralised with `spreadsheet_value()`, including formulas preceded by whitespace |
| IOC validation | Every CLI-, log-, and CSV-supplied IOC/value is validated and normalised before use |
| Private IP guard | Private/loopback addresses and internal host names (`.local`, `.lan`, `.corp`, ...) are rejected by default (`--allow-private-iocs` to override) |
| CSV/log parsing | Only known CSV columns are read and IOC formats are allow-listed; patterns run in linear time; logs stream line-by-line with file, line, row, and IOC caps. No `eval`, `exec`, or `pickle.loads` is used |
| SQLite | Values are passed as bound SQL parameters; watchlist records and observations have fixed capacity limits |
| Error handling | Failures say what went wrong; configured secrets are removed from messages, logs and tracebacks |
| TLS verification | Always on for providers and Microsoft Sentinel, and for Splunk and Elastic export unless explicitly disabled with `--export-insecure-tls`, which logs a loud warning |
| Deterministic decisions | CVE Decision Cards are an explicit rule table, not an LLM call or opaque score, so every recommendation is auditable |
| Chain of custody | Evidence packs record a SHA-256 hash of every packaged file in `manifest.json` |
| Dependency audit | `pip-audit` runs in CI; `requirements.lock` pins all hashes for reproducible installs |

---

## 📊 Sample Output

**Terminal:**

```
╭──────────────────────────── IOC Collection ─────────────────────────────╮
│ Found 4 IOCs to investigate                                              │
│   CVE: 1  Domain: 1  Hash: 1  IP: 1                                     │
╰──────────────────────────────────────────────────────────────────────────╯
✓ Active APIs: abuseipdb, virustotal, otx, shodan, urlscan, nvd

🌐 IP Address Results
┌─────────────────┬──────────────┬──────────┬─────────┬────────────────────┐
│ IP Address      │ Verdict      │ Abuse %  │ Country │ ISP / Org          │
├─────────────────┼──────────────┼──────────┼─────────┼────────────────────┤
│ 45.33.32.156    │ Suspicious   │ 42       │ US      │ Linode             │
└─────────────────┴──────────────┴──────────┴─────────┴────────────────────┘

⚠️  CVE Results
┌──────────────────┬──────────┬──────┬──────────────┐
│ CVE ID           │ Severity │ CVSS │ Published    │
├──────────────────┼──────────┼──────┼──────────────┤
│ CVE-2021-44228   │ Critical │ 10.0 │ 2021-12-10   │
└──────────────────┴──────────┴──────┴──────────────┘
```

**Excel Report:** Multi-sheet workbook with color-coded verdicts (🔴 malicious · 🟡 suspicious · 🟢 clean), saved to `output/ThreatLens_Report_<UTC time>_<investigation>.xlsx`. Earlier reports are never overwritten

---

## 🖼️ Screenshots

**What to do about each CVE, on which host, in which order** (example inventory, live data)

<p align="center">
  <img src="./screenshots/decision-cards.png" width="90%" alt="CVE decision cards: two hosts to isolate, and an internal database to patch first">
</p>

**Every IOC in a log, with what each source said and when**

<p align="center">
  <img src="./screenshots/ioc-lookup.png" width="90%" alt="Results for two IPs, a domain and a file hash, with evidence dates and VirusTotal engine names">
</p>

---

## 🗺️ Roadmap

- [x] Local SQLite cache with TTL
- [x] Per-run request budget
- [x] IOC validation & private-IP guard
- [x] Spreadsheet formula-injection protection
- [x] API-key redaction in logs
- [x] Pinned lockfile with SHA-256 hashes
- [x] CI pipeline (GitHub Actions)
- [ ] Async/parallel enrichment for faster multi-IOC scans
- [ ] Optional Docker image
- [ ] STIX/TAXII export format
- [ ] Web dashboard (read-only) for report browsing
- [ ] Additional enrichers (GreyNoise, IPQualityScore)

Have an idea? [Open an issue](../../issues) — contributions and suggestions are welcome.

---

## 🤝 Contributing

Contributions are welcome and appreciated!

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Add tests for any new behavior
4. Make sure `pytest tests/ -v` passes and `ruff check .` is clean
5. Open a pull request with a clear description of the change

New enrichers, bug fixes, documentation improvements, and test coverage are all great first contributions — see [Architecture](#️-architecture) for how enrichers are structured.

---

## 📄 License

This project is licensed under the **[Apache License 2.0](LICENSE)**. You may use, modify, and distribute the project, including for commercial purposes, subject to the license terms and preservation of required notices.

---

## ⚠️ Legal Disclaimer

This tool is intended for **educational and authorized security testing purposes only**. The user is solely responsible for complying with the terms of service of the integrated APIs and all applicable laws. The author assumes no liability and is not responsible for any misuse, illegal activity, or damage caused by this program.

---

<div align="center">

If ThreatLens saved you time, consider giving it a ⭐ — it helps others discover the project.

</div>
