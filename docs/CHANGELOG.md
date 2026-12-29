# 📈 SecLA - Changelog and Visual Evolution

This document tracks structural and interface updates to the Security Log Analyzer (SecLA) and will be updated regularly to reflect any details and/or content added to the project.

---
## [v1.4.2] - Critical Fixes, Data Protection & Test Baseline
**Focus:** Eliminating critical silent failures, protecting local artifacts from Git tracking, enforcing IP/privacy guardrails, and establishing an automated regression baseline.

* **Repository Data Protection (C1):** Added `/data/` to `.gitignore` and verified via `git check-ignore` for SQLite databases, VirusTotal cache files, and benchmark CSVs.
* **Explicit Missing-File Failure (C7):** Removed silent fallback to an empty list in `core/log_reader.py` and updated `core/ui.py` to exit with a non-zero status (`SystemExit(1)`) on unreadable/missing log files, eliminating false `All clear` output.
* **HTTP Status & Sensitive Path Filtering (C4):** Anchored HTTP `401`/`403`/`404` status matching right after the quoted request line (fixing false positives on response sizes such as `200 403`) and added status-agnostic detection for sensitive paths (`/.env`, `/.git`, `/etc/passwd`, `config.php`, etc.).
* **Strict External IP Validation (C3):** Added `is_global_unicast_ip()` using Python's `ipaddress` in `core/threat_intel.py` and `core/ui.py`, blocking private, loopback, RFC 5737 documentation, and CGNAT (`100.64.0.0/10`) addresses from external VirusTotal queries.
* **Incomplete VirusTotal Payload Guard (C2):** Required valid integer `last_analysis_stats` fields on HTTP `200` responses; incomplete payloads now return `ERROR:` instead of `ALL CLEAR` and are never cached on disk.
* **Discord Privacy & Alerting Policy (M8, C8, C9):** Omitted `raw_log` from Discord embeds by default (`DISCORD_INCLUDE_RAW_LOG=false` opt-in), recorded alert group keys before dispatch to bound attempts under HTTP `429`, scoped `LOCAL_SYSTEM` alert keys by Syslog host, and allowed deterministic `HIGH` rules to alert even when VirusTotal is unavailable.
* **Documentation & Test Suite (M4, M6):** Added `test_secla.py` to the repository, fixed webhook/clone URL formatting in `README.md`, and replaced the broad "100% accuracy" claim with a scoped preliminary synthetic benchmark note.
* **Verification & Known Limitations:** `pytest -v test_secla.py` improved from **6/24** (baseline `99fa930`) to **17/24** passing (all 11 `v1.4.2` targets green). The remaining 7 cases are tracked for `v1.4.3` (Ollama timeout persistence, structured parsers, rule floor, schema validation, VT outage throttling) and `v1.4.4` (idempotent file reprocessing).

<br>

---
## [v1.4.1] - Engine Hardening, Bug Fixes & Repository Restructuring
**Focus:** Error resilience, API quota/cache integrity, cross-platform encoding stability, and workspace organization.

* **VirusTotal Error & Cache Protection:** Standardized API and network failure responses under the `ERROR:` prefix in `core/threat_intel.py`, added `VT_API_KEY` validation and a 10s request timeout, prevented error strings from being persisted to `data/vt_cache.json`, and fixed `core/ui.py` summary counters so failed lookups are no longer miscounted as `CLEAN` or `THREAT`.
* **SLM Analyzer Resilience:** Added a 120s timeout to Ollama requests in `core/slm_analyzer.py`, safeguarded `plain_text` initialization and `eval_duration` fallback to prevent `UnboundLocalError`/`ZeroDivisionError`, and validated that parsed AI responses are valid JSON objects (`dict`).
* **UI & Cache Safeguards:** Hardened `load_cache()` in `core/ui.py` against corrupted or empty JSON files and added `None`-safe parsing for AI output fields (`threat`, `ip`, `severity`).
* **Encoding & Dashboard Fixes:** Enforced `UTF-8` decoding (`errors="replace"`) in `core/log_reader.py` to prevent Windows `cp1252` failures on Syslog characters, and widened the `Level` column (`width=7`) in `scripts/dashboard.py` to fix visual truncation of `MEDIUM` in the `Severity Breakdown` chart.
* **Codebase Cleanup & Organization:** Standardized remaining identifiers (`log_file`, `columns`) to English/PEP 8, removed unused imports from `main.py`, renamed `env_example` to `.env.example`, and organized project documentation under the `docs/` directory.

<br>


---
## [v1.4] - Real-Time Active Alerting (Discord Webhooks)
**Focus:** Automated critical threat notifications, webhook delivery safeguards, and batch anti-spam control.

* **Notification Engine (`core/notifier.py`):** Implemented a modular alerting module supporting Discord Webhooks (`DISCORD_WEBHOOK_URL`), sending color-coded embeds with Source IP, Threat Type, Severity, VirusTotal Reputation, and sanitized/truncated raw log payloads, complete with HTTP 429 rate-limit handling and request timeouts.
* **Pipeline Integration (`core/ui.py`):** Connected `send_alert()` directly to the main analysis loop to automatically notify on `HIGH` severity threats confirmed by VirusTotal (`WARNING`) as well as critical local failures (`LOCAL_SYSTEM` + `SYSTEM_FAILURE`) with context-aware embed descriptions.
* **Batch Anti-Spam Deduplication:** Added an `alerted_events` set keyed by `(source, threat)` to prevent duplicate alerts and webhook flooding when the same attacker repeats an attack within a single batch.
* **Fault Isolation & Reporting:** Wrapped alert delivery in `try/except` blocks so external notification errors never interrupt log analysis or SQLite persistence, and added a `DISCORD SENT` metric to the `GENERAL SUMMARY` table alongside a post-execution dispatch status line.

> **<img width="993" height="322" alt="discordAlert" src="https://github.com/user-attachments/assets/002056a1-d676-4ac2-b323-efa722868ddf" />**

<br>

---
## [v1.3.3] - Dashboard UI/UX Optimization
**Focus:** Executive reporting and proportional data visualization within the terminal.

* **Layout Upgrade:** Refactored `dashboard.py` using `rich.layout` and `Table.grid` to create a denser, unified view for the Main Event Table and metrics panels.
* **Proportional Charts:** Replaced static values with dynamically scaled horizontal bar charts in the `Severity Breakdown`, mapping the highest threat count to 100% of the available width.
* **Top Attackers Matrix:** Added a new "Top 5 Attacker IPs By Severity" panel, splitting primary aggressors across Global, High, Medium, and Low columns.

> **<img width="1920" height="623" alt="Image" src="https://github.com/user-attachments/assets/39a78f3a-0a3b-4e90-affc-915e7e4cf517" />**

<br>


---
## [v1.3.2] - Syslog Engine & Kernel Threat Detection
**Focus:** Hybrid log ingestion, internal system failure detection, and API protection.

* **Hybrid Traffic Generator:** Upgraded `scripts/generator_dummy_logs.py` to synthesize a mix of Web (Nginx/Apache), Auth (SSH), and System (Syslog/Kernel) events in a single stream.
* **Kernel Anomaly Classification:** Expanded the `slm_analyzer.py` prompt hierarchy to identify system-level failures (e.g., `kernel panic`, `segfault`) and correctly tag them as `SYSTEM_FAILURE`.
* **Local Event Handling:** Instructed the AI to assign `LOCAL_SYSTEM` to internal events lacking an external IP address.
* **API Protection:** Modified `ui.py` and `dashboard.py` to bypass VirusTotal API checks for `LOCAL_SYSTEM` events, preventing API errors and unnecessary quota consumption, while rendering these events cleanly in the terminal (`[dim]`).

> **<img width="1023" height="497" alt="Image" src="https://github.com/user-attachments/assets/a431c204-2c21-4cdc-803d-e05a400c27a7" />**

<br>


---
## [v1.3.1] - Internationalization & Interactive Dashboard
**Focus:** Global accessibility, database consumption, and rapid reporting.

* **Codebase Internationalization (i18n):** Complete translation of the project's source code, variables, docstrings, and comments to English, establishing a global standard for the repository and future contributors.
* **Dashboard Script:** Created `scripts/dashboard.py` for instant, read-only SQLite database querying using logical mathematical sorting (`CASE` statement for HIGH, MEDIUM, LOW).
* **Export Tool:** Implemented a CSV export function utilizing `datetime.strftime` to generate unique, timestamped files in a 12-hour format (example: logs_`%Y-%m-%d_%I-%M-%S-%p`_ALL.csv).

> **<img width="1023" height="543" alt="Image" src="https://github.com/user-attachments/assets/62ad1127-0fa9-477b-a408-ecb3bba43115" />**

<br>


---
## [v1.3] - Multi-Format Engine & Data Persistence
**Focus:** Log ingestion expansion, strict AI reasoning, and relational database storage.

* **Multi-Format Regex Engine:** Expanded `core/log_reader.py` to ingest web server logs (Nginx/Apache), successfully capturing HTTP 403, HTTP 404, SQL Injections, and directory scanning.
* **SQLite Persistence:** Built `core/database.py` to automatically store all AI-processed logs into a local relational database (`data/secla_logs.db`), moving away from static CSV limitations and preparing for future analytical dashboards.
* **Hierarchical AI Prompting:** Redesigned the `slm_analyzer.py` prompt with a strict 5-rule precedence hierarchy. The `gemma3:4b` model now accurately classifies SQLi, Path Traversal, and separates severities across HIGH, MEDIUM, and LOW (e.g., 404 Not Found) without ambiguity.
* **Web Attack Simulator:** Upgraded `scripts/generator_dummy_logs.py` to synthesize realistic HTTP traffic, including normal 200/404 responses and 403 malicious injections.

> **<img width="1023" height="376" alt="Image" src="https://github.com/user-attachments/assets/384c1d1c-2d11-4392-bdf4-58fc45d2290b" />**

<br>


---
## [v1.2.2] - UI/UX Refinement & PEP 8 Standardization
**Focus:** Visual consistency, readability, and Python coding standards.

* **Multi-Format Regex Engine:** Expansion of `log_reader.py` to detect anomalous web traffic (Nginx/Apache), including patterns such as `403`, `.env`, and SQL injections.
* **Hierarchical AI Prompting:** Implementation of strict precedence rules in `slm_analyzer.py` to eliminate ambiguities in threat classification (deductive zero-shot).
* **UI/UX Refinement:** Dynamically centered main dashboard, color formatting in a separate table for VirusTotal, and addition of a secondary Summary Table.
* **PEP 8 Standardization:** 100% refactoring of the code to `snake_case`.

> **<img width="1023" height="707" alt="Image" src="https://github.com/user-attachments/assets/b7aa8643-f345-492f-9cbe-d293bd66d630" />**
> 📝 **Architecture Note (Preparation for v1.3):**
> Although initially structured as a visual update, v1.2.2 introduced the multi-format engine in `log_reader.py` (new Nginx/Apache regex) and a strict rule precedence hierarchy in `slm_analyzer.py`.
> 
> **Impact:** This complexity has changed the hardware landscape. The `phi4-mini` model (the former standard) saw its accuracy drop from 100% to 24% when processing web logs, losing its ability to distinguish severity levels. In contrast, `gemma3:4b` has definitively taken the lead as the standard engine, achieving 80% in initial overall accuracy tests and, more recently, 100% overall accuracy and 100% compliance with severity levels (distinguishing HIGH-severity attacks from common MEDIUM-severity errors), all while operating significantly faster (~77 t/s).

<br>


---
## [v1.2.1] - Architectural Restructuring
**Focus:** Code organization, scalability, and workspace maintainability.

* Reorganized the project into a modular folder structure (`core/`, `scripts/`, `data/`).
* Created an exclusive subfolder for telemetry reports (`data/benchmarks/`).
* Updated internal Python imports to reflect the new flat-to-modular architecture.

<br>


---

## [v1.2] - Threat Intelligence & Smart Caching
**Focus:** Data enrichment, API integration and protection, and conditional visual formatting.

* **VirusTotal Integration:** The system now automatically checks the reputation of each attacker IP extracted by AI.
* **Disk Cache (`vt_cache.json`):** Implementation of a cache for IPs that have already been checked, reducing API quota consumption from dozens to just 1 request per unique IP.
* **Enhanced UI:**
  * Added a `VirusTotal` column to the terminal table to display the results of the VirusTotal API analysis.
  * Alert-based color coding (Green for 0 detections, Red for confirmed threats).
  * Modern, clean visual design and color scheme for better readability

> **<img width="1023" height="578" alt="Image" src="https://github.com/user-attachments/assets/1e9ccca9-f0ca-4c85-a856-122d50b9a77d" />**

<br>


---

## [v1.1] - TUI & Telemetry
**Focus:** Structured data visualization and hardware benchmarks.

* Replaced the raw JSON output in the terminal with a batch-rendered table interface using the `rich` library.
* Implementation of the telemetry system (`tokens/sec`).
* Creation of automatic export to `benchmark_[model].csv`.
* Improvement of the JSON parser via Regex to prevent breaks caused by AI-injected *markdown*.

> **<img width="1023" height="578" alt="Image" src="https://github.com/user-attachments/assets/e64a20b4-78c2-4a5c-86f4-fc109b1affee" />**

<br>


---

## [MVP] - Proof of Concept
**Focus:** Basic integration between Python, logs, and Ollama.

* Log reader (`log_Reader.py`) focused on SSH failures.
* Simple call via `requests` to the local `phi4-mini` model running via Ollama.
* Output displayed as plain text/raw JSON in the terminal.

**Tested Environments**
* **Setup A (Main Workstation):** AMD Ryzen 7 5700X | 24 GB RAM DDR4 (2400 MHz (16gb + 8gb)) | NVIDIA RTX 4060 8GB VRAM (Windows 11)

* **Setup B (Notebook):** Intel Core i3-1315U | 8 GB RAM DDR4 (3200 MHz Single-Channel) | Intel UHD Graphics (EndeavourOS Linux)

*Benchmark Results*

| Model | Parameters | Setup A | Setup B | Accuracy & Notes |
|----------|----------|----------|----------|----------|
| PHI4-Mini (default) | 4B | ~50.39t/s | ~7.87t/s | 100% Accuracy; Properly separates HIGH (admin / root) from MEDIUM (standard user) 
| Gemma3| 4B | ~77.71t/s | ~7.61t/s| Fast, but over-flags 100% of suspicious events as HIGH severity (BRUTE_FORCE)
| GLM-4 | 9B | ~31.13t/s | N/A | Stable JSON output, but ~1.6x slower than Phi-4 Mini and flags 100% of events as HIGH
| QWEN3.5 | 4B | ERROR | ERROR | Collapses under strict Ollama API native JSON formatting restrictions, returning errors in 100% of requests
