<p align="center">
  <a href="https://hub.xerj.org/contributors/Macenajp">
    <img src="https://hub.xerj.org/contributors/Macenajp/badge.svg" alt="XERJ Corpus Hub contributor">
  </a>
</p>

<h1 align="center">Security Log Analyzer</h1>


## 📑​| Description
SecLA (Security Log Analyzer) functions as a security log reader that integrates with on-premises AI systems, but without the need to rely on large language models for raw processing. Instead, it combines predefined security rules with lightweight, on-premises SLMs (Small Language Models) for contextual interpretation, enabling fast analysis that preserves privacy since it does not depend on external services. 

<br>

---

## 🎯 | Updates (v1.4.2)

* **Critical Reliability & Data Protection (v1.4.2):** Added `/data/` to `.gitignore` to keep local SQLite databases, VT caches, and CSVs out of version control; fixed missing input file handling so the CLI fails explicitly instead of reporting `All clear`; tightened HTTP status regex (preventing response sizes like `403 bytes` from triggering false positives) and ensured sensitive paths such as `/.env` are captured across HTTP `200` and `403`.
* **Threat Intel & Alerting Hardening (v1.4.2):** Enforced strict global unicast IP validation via Python's `ipaddress` (blocking private, RFC 5737, and CGNAT ranges from external VirusTotal lookups); prevented incomplete HTTP 200 VirusTotal payloads from being classified as `ALL CLEAR`; omitted `raw_log` from Discord webhooks by default (opt-in via `DISCORD_INCLUDE_RAW_LOG=true`); bounded alert delivery attempts per group on HTTP `429`; scoped `LOCAL_SYSTEM` alert keys by host; and allowed deterministic `HIGH` rules to alert even when VirusTotal is unavailable.
* **Real-Time Active Alerting (v1.4 – v1.4.1):** Integrated `core/notifier.py` with Discord Webhooks, request timeouts, cache protection against API errors, UTF-8 log decoding, and `scripts/dashboard.py` layout fixes.
* **Interactive SOC Dashboard (v1.3.3):** SQLite terminal dashboard (`scripts/dashboard.py`) featuring dynamically scaled severity bar charts, an IP frequency matrix, and timestamped CSV exports.

<br>

---
## 📡​| How to Install and Use
Prerequisites: Ensure you have Python3 and Ollama installed and running on your system.
  
1. Clone the repository and setup the environment:

    ```bash
    git clone [https://github.com/Macenajp/Security-Log-Analyzer.git](https://github.com/Macenajp/Security-Log-Analyzer.git)
    cd Security-Log-Analyzer
    py -m venv venv # Or: python3 -m venv venv

    source venv/bin/activate    # On Linux
    .\venv\Scripts\activate     # On Windows

    py -m pip install requests rich python-dotenv # Or: pip install requests rich python-dotenv
    ```

2. Create a `.env` file in the project root directory (using `.env.example` as a template) and add your keys:
   ```env
   VT_API_KEY=your_VirusTotal_key_here
   DISCORD_WEBHOOK_URL=[https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN](https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN)
   DISCORD_INCLUDE_RAW_LOG=false
   ```
   *(Note: `DISCORD_WEBHOOK_URL` is optional. If omitted, SecLA runs normally and skips Discord alert dispatching.)*

3. Download the default SLM (using the terminal):
```bash
ollama pull gemma3:4b
```

4. Generate simulated logs and run the analyzer:
```bash
python scripts/generator_dummy_logs.py  # Generates 'data/test_auth.log' with simulated Web, SSH, and Syslog events
```
```bash
python main.py  # Keep Ollama running (in the foreground or background) during execution
```

5. *(Optional)* Open the interactive SQLite analytics dashboard:
```bash
python scripts/dashboard.py
```
<br>

*(Add a step 6 at the end of the usage list for offline testing)*:
```markdown
6. *(Optional)* Run the offline regression test suite:
    ```bash
    pip install pytest
    pytest -v test_secla.py
    ```

---
## 💻​| Hardware Viability & Benchmarks
#### Models:
Models were evaluated across two distinct hardware profiles to measure inference speed (tokens/s), JSON schema compliance, and contextual severity accuracy (distinguishing root/admin attacks as HIGH vs. standard user attacks as MEDIUM).

**Tested Environments**
* **Setup A (Main Workstation):** AMD Ryzen 7 5700X | 24 GB RAM DDR4 (2400 MHz (16gb + 8gb)) | NVIDIA RTX 4060 8GB VRAM (Windows 11)

* **Setup B (Notebook):** Intel Core i3-1315U | 8 GB RAM DDR4 (3200 MHz Single-Channel) | Intel UHD Graphics (EndeavourOS Linux)

*Benchmark Results*

| Model | Parameters | Setup A | Setup B | Accuracy & Notes |
|----------|----------|----------|----------|----------|
| Gemma3 (default) | 4B | ~77.71t/s | ~7.61t/s | **Top Performer (preliminary synthetic sample):** Best JSON schema compliance and severity separation on initial synthetic multi-format logs (formal labeled evaluation planned for `v1.4.5`). |
| PHI4-Mini | 4B | ~50.39t/s | ~7.87t/s | **24% Accuracy:** Suffers from context collapse with web logs. Failed severity obedience entirely, incorrectly flagging 100% of anomalies as HIGH. |
| GLM-4 | 9B | ~31.13t/s | N/A | Stable JSON output, but ~1.6x slower than Phi-4 Mini and flags 100% of events as HIGH
| QWEN3.5 | 4B | ERROR | ERROR | Collapses under strict Ollama API native JSON formatting restrictions, returning errors in 100% of requests

> **⚡ Architectural Overview of the Rendering UI (Live vs. Batch):** 
> During testing of version 1.1, real-time line-by-line rendering (rich.live) was evaluated against static batch rendering. The continuous redrawing of the terminal at 10 Hz caused the average inference throughput with the PHI4-Mini to experience a performance drop of ~6.48%. To extract 100% of the hardware’s raw performance, SecLA renders the table in batch mode by default as soon as the analysis batch is complete.
> <br>

---
[![Architecture diagram of macenajp/security-log-analyzer](https://gitdiagram.com/macenajp/security-log-analyzer/diagram.png)](https://gitdiagram.com/macenajp/security-log-analyzer?utm_source=readme&utm_medium=picture)

---

📜 **See the complete history of visual and technical updates in the [CHANGELOG](docs/CHANGELOG.md)**
