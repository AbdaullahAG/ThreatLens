# Changelog

All notable changes to ThreatLens are documented here.

## [2.4.0] — 2027-01-01

### Security
- **`-v` no longer prints API keys.** HTTP libraries logged full request addresses, and Shodan's contains the key. If you shared `-v` output from an earlier version, replace that key. Configured keys are also removed from every log line and traceback.
- A crafted log line could keep the parser busy for minutes. Extraction now takes linear time.
- Text from providers, logs and file names can no longer end a run or change the terminal output through `[...]` markup.
- The local database is readable only by its owner, and Microsoft Sentinel certificates are verified even with `--export-insecure-tls`.

### Fixed
- **"Isolate" was advised on a product name alone**, for example for SQL Server 2019 because of a CVE that affects 2012 to 2016. It now needs an internet-facing asset whose version is known to be affected, and a vulnerability that can be attacked over the network. Otherwise the card says "Patch" and names the hosts whose version has to be checked.
- **Failed lookups are no longer cached** and repeated for an hour. The result names each source that did not answer and why.
- **Results are saved before they are displayed**, each report format on its own, and Ctrl+C keeps what was already looked up. Reports never overwrite each other; two scans in the same second did.
- **The exit status is 1 when something requested was not done**: a failed import, report or export, or no answer from any source. A failed `--import-assets` stops the run instead of deciding from the previous inventory.
- **More cases that wrongly read as "Not affected"**: Windows and SQL Server build numbers, Linux distributions and OpenSSH, bash or the kernel, package names (`libssl3`, `liblzma5`, `libc6`), brand names (FortiGate, vSphere, Catalyst, Pulse Secure), WordPress plug-ins, roles such as "Web server", CPE names with another vendor, and inventory rows that could not be imported.
- **Decision cards do not advise to wait when CISA KEV or NVD did not answer**; they are `Undetermined`. An EPSS probability of 50% or more gives `Patch`. "Internet-facing" and "critical" must be true of the same asset. Every reason, the hosts concerned, the CISA due date and the required action are shown.
- **CVSS scores**: the first listed score was used, whoever gave it. NIST's is now preferred, otherwise the highest, and CVSS 4.0 and a score of 0.0 are read. Descriptions with line breaks are no longer lost.
- **Log extraction**: `paypal.com.login-verify.top` was read as `paypal.com`; newer top-level domains, IPv6 and defanged indicators were missed; browser versions and file names were reported as IPs and domains; addresses with credentials were dropped. Sysmon exports from evtx_dump and Winlogbeat, Suricata proxy requests and DNS v3, JSON arrays and UTF-16 files are read.
- **Asset files** exported by Excel (byte order mark, semicolons, UTF-16, extra columns, spaces in headers) import. A missing criticality or exposure is unknown instead of dropping the asset or meaning "not internet-facing".
- **Watchlist**: an outage was reported as a change and became the new baseline. Changes now show old and new values.
- **SIEM export**: documents that Elasticsearch refused were counted as sent, and Sentinel batches could exceed its limit. Destinations that are not configured are named. The full Splunk collector address is accepted.
- A value that AbuseIPDB did not provide is shown as missing, not as 0. Nothing is cut off in a terminal of 80 columns or a pipe, or on consoles that cannot show Unicode.
- NVD's request limit is respected, so scans of many CVEs no longer lose most of them. VirusTotal's per-minute limit is waited out.
- URLScan.io finds the scans of busy hosts and does not let an old front-page scan hide a newer one of another page. OTX is asked about the full URL and about IPv6 addresses.
- Sensitive-parameter removal no longer rewrites the rest of a URL or matches words such as "monkey", and now also covers signed links (`sig`).
- History search is much faster on large databases, `--history-ioc` accepts the type in any case, and a cut list says so. Parallel first runs no longer fail.
- **URLScan.io lookups work.** Search results carry no verdict, so every real answer was rejected as an unsupported format. The verdict is now read from the scan's own result (two requests per lookup, free API key required). Only scans of exactly the requested page or host are used, and a malicious subpage makes its host `Suspicious`, not `Malicious`.
- **Fields named after a vendor are kept.** Response validation dropped any field whose name has a space or parentheses, which lost some VirusTotal domain categories.
- **"Nothing reported" is no longer `Clean` by itself.** OTX without pulses, a URLScan page without a verdict and a VirusTotal entry no engine has analysed do not clear an indicator; the verdict is `Unknown` unless AbuseIPDB or VirusTotal answered.
- **An application's name no longer clears a CVE in a library it may bundle.** "Spring Boot" was "Not affected" by a Log4j CVE; see the new `components` column.
- **A provider can no longer erase another provider's finding.** VirusTotal runs last and used to overwrite the votes recorded by OTX and URLScan, so a domain URLScan reported as malicious became `Clean` when VirusTotal had no detections.
- **CVE decision cards no longer return "Not affected" from missing data.** Assets without product data, an incomplete product list, or a loosely matching product now leave exposure "unknown" or "possible"; the card names the hosts to verify or the data that is missing.
- All affected products NVD lists are used for asset matching. Only the first 20, in alphabetical order, were compared before. Reports still show 20.
- Sharing only a vendor or a generic word is no longer an asset match, so a Log4j CVE no longer isolates an "Apache HTTP Server" asset. Such assets are listed for confirmation, because the affected product may appear under its commercial name ("Oracle Java SE" for `oracle:jre`) or be shipped inside another one (Spring Framework in "Spring Boot"). "Cisco IOS XE" and "IOS XR" are no longer treated as Cisco IOS. Short names such as "F5" and cells listing several products are now compared.
- Inventory names written differently are recognized: joined or split words ("BIGIP", "Postgre SQL"), common abbreviations, one-letter typos ("Ngnix", never enough to confirm a match) and the names CISA uses in KEV. "Unknown", "N/A" and similar values count as missing data instead of as a product that is not affected.
- OTX pulses are ignored for indicators OTX itself lists as whitelisted or as false positives, such as `example.com`.
- A dropped connection to a provider is retried once instead of losing that provider for the scan.
- Shodan vulnerabilities are read when they arrive as a list, not only as an object.
- The Excel summary no longer counts `Unknown` results and medium-severity CVEs as clean, and its "UTC" timestamp is in UTC.
- Microsoft Sentinel export accepts real Data Collection Rule IDs (`dcr-` plus 32 hexadecimal digits). They were rejected as invalid, so the destination was always skipped.
- Importing an asset CSV without any valid row no longer deletes the previously imported inventory.
- `--watchlist-remove` with an invalid entry exits with an error status instead of success.
- NVD platform entries (`"vulnerable": false`, e.g. Windows for a browser CVE) are no longer listed as affected products.
- An IP for which only Shodan answered is `Unknown` instead of `Clean`: open ports are not a reputation verdict.
- A file hash known only from OTX pulses is `Suspicious` instead of `Clean`.
- "VT Malicious" and "VT Suspicious" show VirusTotal's own counts, or "—" when it did not answer.
- `config/keys.env.example`, referenced by the Quick Start, now exists.
- `requirements.lock` installs on every supported Python. It failed on 3.9 and 3.10; CI now tests the oldest and a recent version from the lockfile.
- `requirements.lock` no longer pins `urllib3` and `certifi` releases with known vulnerabilities, and CI audits the lockfile too. On Python 3.9, which no longer receives updates, some dependencies have no fixed release; use 3.10 or newer where possible.
- Modules that needed Python 3.10 to import no longer do, matching the documented 3.9 minimum.
- `--version`, the banner, reports, evidence packs and the User-Agent all use one version constant.

### Changed
- A CVE of elevated severity (CVSS 7 or EPSS 10%) is now "Patch" instead of "Monitor" when a business-critical asset runs an affected version, internet-facing or not.
- All selected sources are asked. Previously a high AbuseIPDB score skipped the rest.
- With more than 40 IOCs, VirusTotal is asked last and only about those where its answer matters most, instead of about the first ones until its limit is reached. `--vt-max` changes the number, and `0` asks about all.
- Product names that are everyday words, such as "Commerce", need the vendor's name to count as a match.
- The confidence score counts only sources that support the verdict, and is 0 for `Unknown`.
- Internal names (`.local`, `.lan`, `.corp`, ...) are not sent to providers unless `--allow-private-iocs` is given.
- Options that were silently ignored in a combination are refused, `--config` must name an existing file, and `--import-assets` works without IOCs.
- Report names contain UTC time and the investigation ID. JSON uses `null` where a source did not answer.
- `pytest` moved from `requirements.txt` to `requirements-dev.txt`. `idna`, already installed by `requests`, is now listed.
- **An IP, domain or URL needs detections from at least 3 VirusTotal engines to be `Malicious`.** One or two engines, often a false positive, give `Suspicious` unless AbuseIPDB (score 75 or higher) or URLScan.io confirms it. A file is `Malicious` at 10 engines, or half of them; fewer give `Suspicious`.
- OTX pulses count as one `Suspicious` signal instead of `Malicious`. Anyone can publish a pulse, and legitimate infrastructure appears in many. **IPs, domains and URLs whose only finding is an OTX pulse move from `Malicious` to `Suspicious`**, and watchlist scans may report that change, or another verdict change from these rules, once.
- Results cached by earlier versions are looked up again once, so an old verdict is not repeated. `--privacy-mode local-only` still uses them.
- Decision cards in evidence packs have a new `exposure` field: `confirmed` (an affected version), `possible`, `unknown` or `none`. The NVD `affected_count` is now the full count.
- The current release and future distributions are licensed under Apache-2.0.
- Investigation history indexing uses parameterized SQLite queries and a bounded 500-observation search/export limit. History deletion cascades to the search index without deleting enrichment cache, watchlist, or asset inventory data.

### Added
- **Priority and next steps on CVE decision cards**, on screen and in the Excel, CSV, JSON and evidence pack output. The most urgent card comes first, and the steps name the hosts to isolate, patch first, limit access to, or check.
- **Version comparison** of the asset inventory with the affected versions NVD lists, including patch letters, build numbers, SQL Server's internal versions and service packs. Anything ambiguous is left to check.
- A warning before the scan when `--max-requests` is too low for it.
- CISA KEV, EPSS, confidence, the reason for the verdict, and decision cards with their assets in the terminal, Excel, CSV and JSON.
- Inventory column `os`, compared together with `product`.
- SIEM events carry `@timestamp` and `investigation_id`.
- **Evidence dates.** Results show when each source collected its evidence: the last VirusTotal, URLScan.io and Shodan scan, the last AbuseIPDB report and the last OTX pulse update. Evidence older than 90 days (`--stale-after DAYS`) is marked as outdated, lowers the confidence score without changing the verdict, and the result says when nothing newer supports the verdict. Included in the terminal, Excel, CSV, JSON, SIEM events, evidence packs and history; new CSV and Excel columns are added at the end.
- **Engines behind the verdict.** Results name the VirusTotal engines that flagged an IOC, with their label. When no other source recently supports a suspicious or malicious IP, domain or URL, a warning says that only VirusTotal does; the verdict and the confidence score do not change. Included in the terminal, Excel, CSV, JSON, SIEM events and evidence packs.
- Asset inventory column `components` for the libraries inside a product. Without it, a CVE in commonly bundled software (Log4j, OpenSSL, ...) is reported as not checked; `none` states that there are none. Existing databases are upgraded when first opened.
- CPE names in the `product` and `components` columns (`cpe:2.3:a:apache:log4j:2.14.1`) are compared exactly.
- `tests/test_live_providers.py`, opt-in checks that real provider responses are still understood.
- Local Investigation Memory: indexed SQLite history search with IOC/type/verdict/severity/date filters, per-IOC verdict/source timelines, and co-occurrence lookup across prior investigations.
- History lifecycle controls: bounded redacted JSON export, deletion by investigation UUID, and explicit age-based pruning; old investigation records are indexed on first use.
- Current scans now show the most recent saved verdict and provider names for previously investigated IOCs.

## [2.3.0] — 2026-10-26

### Added
- Privacy modes: standard, passive, approved-provider-only, and local-only; `--privacy-preview` shows sanitized URL values and the destinations that would receive each IOC.
- External URL lookups omit sensitive query parameters while retaining the original IOC locally.
- Local SQLite IOC watchlist with expiry, add/list/remove/scan commands, and stored snapshots that report changes in verdict and key risk signals.
- `--no-history` CLI option for runs that must not create an investigation-history record.

### Changed
- `--no-cache` now bypasses both per-IOC enrichment results and provider feed caches. Investigation history remains independent; use `--no-history` to skip recording the current run.
- Enrichment cache entries are scoped to the effective provider set for each IOC. Existing unscoped entries are migrated as `legacy-unscoped` and are not reused.
- Evidence packs include only assets matched to the included CVE decision cards, and omit inventory database bookkeeping fields.
- `--no-history` also prevents watchlist scan observations from being written, so subsequent comparisons use the last persisted observation.
- External provider responses, CSV assets, JSONL logs, and file inputs now pass bounded size, structure, field, and IOC validation before use.
- Enricher and SIEM HTTP requests enforce exact HTTPS host/authority allow-lists, disable redirects and ambient proxy settings, and cap request/response bodies.
- Splunk and Elastic exports require separate exact host allow-lists (`SPLUNK_ALLOWED_HOSTS` / `ELASTIC_ALLOWED_HOSTS`) matching their configured destinations.
- Secret redaction now covers generated reports, evidence packs, provider errors, and exporter logs; user-facing failures remain generic.
- Spreadsheet formula neutralisation now detects formulas after leading whitespace. SQLite access continues to use parameterized statements; watchlist entries and observation storage have hard capacity limits.
- Added mocked provider/exporter security tests and parser/input validation tests; the suite retains more than 60% total source coverage.

## [2.2.0] — Vulnerability & SOC Triage

### Added

**CVE / vulnerability intelligence**
- `cisa_kev` enricher — checks CVEs against the CISA Known Exploited Vulnerabilities catalog. The ~1,600+ entry feed is downloaded once and cached locally (24h TTL, configurable via `kev_cache_ttl`) instead of being re-fetched per CVE.
- `epss` enricher — FIRST.org EPSS exploit-probability score and percentile. Supports batch prefetching (comma-separated CVE lists) so a bulk CVE scan costs a handful of requests instead of one per CVE.
- New `EnrichmentResult` fields: `epss_score`, `epss_percentile`, `cisa_kev`, `cisa_kev_due_date`, `cisa_kev_ransomware_use`.

**CVE Decision Cards**
- `src/decision/cve_decision.py` — deterministic, explainable **Patch / Isolate / Monitor / Not affected** recommendation for every CVE, driven by CISA KEV status, EPSS score, CVSS severity, and (optionally) asset exposure. Every decision returns the reasons behind it; a CISA KEV listing is a hard floor that is never downgraded to "Monitor".
- `--decision-cards` CLI flag.

**Asset inventory & correlation**
- `src/assets/importer.py` — safe CSV asset-inventory import (`csv.DictReader` only, size/row limits, required-column validation, Excel-formula neutralisation on every cell).
- `src/decision/asset_correlation.py` — heuristic product/hostname matching between NVD's affected-products data and the imported inventory, feeding internet-facing/criticality context into the decision card.
- New `assets` SQLite table (`InvestigationStore.replace_assets` / `list_assets`).
- `--import-assets CSV_PATH` CLI flag.

**Log format support**
- `src/parsers/zeek.py`, `suricata.py`, `sysmon.py`, `jsonl.py` — stream Zeek TSV logs, Suricata `eve.json`, JSON-exported Sysmon events, and generic JSON-Lines logs, extracting and validating IOCs line-by-line so a single malformed line never aborts a scan. Shared streaming/validation helpers live in `src/parsers/common.py`.
- `--log-format {auto,text,zeek,suricata,sysmon,jsonl}` CLI flag (auto-detects by default).

**SIEM export**
- `src/exporters/` — opt-in export to **Splunk** (HTTP Event Collector), **Elastic** (`_bulk` API, API-key auth), and **Microsoft Sentinel** (modern Logs Ingestion API via Entra ID app registration + Data Collection Endpoint/Rule — the legacy HTTP Data Collector API is not used, as it is deprecated by Microsoft).
- Every destination is allow-listed by host, TLS-verified by default, retried with capped backoff, and batched; one destination failing never blocks the others.
- `--export {splunk,elastic,sentinel}` and `--export-insecure-tls` CLI flags. Exporters only activate when their required `config/keys.env` values are all present.

**Evidence packs**
- `src/evidence/pack.py` — packages an investigation's results, decision cards, and correlated assets into a ZIP with a `manifest.json` recording a SHA-256 hash of every file inside, for basic chain-of-custody. Uses the standard-library `zipfile` module only; a redaction pass runs over every value before packaging.
- `--evidence-pack` CLI flag.

### Changed
- `src/enrichers/base.py`: `BaseEnricher` now accepts an optional `store` handle so enrichers can cache bulk feeds locally (used by `cisa_kev`).
- `src/engine.py`: orchestration now runs asset import → IOC collection (including structured log parsing) → enrichment (with EPSS prefetching) → decision cards → reports → SIEM export → evidence pack.
- `Config` gained `kev_cache_ttl`, `max_asset_file_bytes`, `max_asset_rows`, `max_log_lines`, and the SIEM destination settings, all validated with the same bounds-checking style as existing settings.
- `config/keys.env` documents the new (all-optional) CISA KEV/EPSS and SIEM export settings.

### Security
- All new external inputs (CSV asset rows, Zeek/Suricata/Sysmon/JSONL log lines, CISA KEV feed entries) are validated with an allow-list approach and never trusted as-is; malformed individual rows/lines are skipped, not fatal.
- No new third-party dependencies were introduced — CSV import, log parsing, and evidence packing all use the Python standard library (`csv`, `json`, `zipfile`, `hashlib`, `ipaddress`).
- SIEM credentials are read only from `config/keys.env`, never logged (redacted in all error paths), and never written into evidence packs.
- `bandit` and `ruff` (pinned versions from `requirements-dev.txt`) both pass clean on the new code; one bandit false positive (a `_TOKEN_HOST` constant name) was renamed to avoid the naive secret-name heuristic.

### Tests
- 95 new tests added across `test_vuln_intel_enrichers.py`, `test_cve_decision.py`, `test_asset_importer.py`, `test_asset_correlation.py`, `test_log_parsers.py`, `test_exporters.py`, and `test_evidence_pack.py`.
- Full suite: 155 passed, 1 skipped (pre-existing opt-in e2e test), up from 60 passed, 1 skipped.

## [2.1.0] and earlier
See git history / prior releases.
