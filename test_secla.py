"""SecLA v1.4.1 (99fa930) | Local acceptance checks for the v1.4.2 roadmap.

Copy this file to the project root. In a dedicated virtual environment run
    python -m pip install requests rich python-dotenv pytest
    python -m pytest -q --tb=short test_secla.py
Use Python 3.12 for the same pseudo-random sample. Failures are intentional
signals of unmet criteria, not expected failures to hide in CI. Some cases
express proposed policies (no raw log on Discord, deterministic HIGH,
bounded retries, per-host grouping). Adapt these when agreeing on policy.

All input, DB and CSV files use pytest's temporary directory. The HTTP layer
is simulated, connections disabled and credentials replaced. The global IP
below is only a synthetic stand-in to test routing. No attribution is intended.
"""
from collections import Counter
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import random
import socket
import sqlite3

import dotenv
import pytest
import requests
from rich.console import Console

PUBLIC = "8.8.8.8"  # Only a syntax fixture. No network or live reputation.
WEBHOOK = "https://discord.invalid/test"
SSH = f"Dec 28 12:00:00 lab sshd[1]: Invalid user admin from {PUBLIC} port 51234 ssh2"
LOCAL = "Dec 28 12:00:00 lab-a kernel: kernel panic - not syncing"
AI = {"ip": PUBLIC, "threat": "INVALID_USER", "severity": "HIGH"}
LOCAL_AI = {"ip": "LOCAL_SYSTEM", "threat": "SYSTEM_FAILURE", "severity": "HIGH"}
VT_OK = {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "suspicious": 0}}}}


def reply(status, payload):
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(payload).encode()
    response.headers["Content-Type"] = "application/json"
    return response


class Lab:
    def __init__(self):
        self.ai = AI.copy()
        self.vt_body, self.vt_code, self.discord_code = VT_OK, 200, 204
        self.lookups, self.alerts = [], []
        self.out = io.StringIO()

    def http(self, method, url, **kwargs):
        if url == "http://localhost:11434/api/generate" and method.upper() == "POST":
            if isinstance(self.ai, Exception):
                raise self.ai
            return reply(200, {"response": json.dumps(self.ai), "eval_duration": 10**9, "eval_count": 10})
        if url.startswith("https://www.virustotal.com/api/v3/ip_addresses/") and method.upper() == "GET":
            self.lookups.append(url.rsplit("/", 1)[-1])
            return reply(self.vt_code, self.vt_body)
        if url == WEBHOOK and method.upper() == "POST":
            self.alerts.append(kwargs["json"])
            return reply(self.discord_code, {"retry_after": 0.01})
        pytest.fail(f"Unexpected HTTP request: {method} (URL withheld)")

    def run(self, *events):
        if events:
            Path("data/test_auth.log").write_text("\n".join(events) + "\n", encoding="utf-8")
        self.ui.start_interface()
        with closing(sqlite3.connect("data/secla_logs.db")) as con:
            con.row_factory = sqlite3.Row
            return [dict(r) for r in con.execute("SELECT * FROM security_logs ORDER BY id")]

    def selected(self, line):
        p = Path("case.log")
        p.write_text(line + "\n", encoding="utf-8")
        return self.ui.filter_suspicious_logs(str(p))


@pytest.fixture
def lab(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VT_API_KEY", "simulation")
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", WEBHOOK)
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **kw: False)
    env = Lab()

    def reject(*args, **kwargs):
        pytest.fail("Real connections are forbidden in these tests")

    def mock_request(session, method, url, **kwargs):
        return env.http(method, url, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", reject)
    monkeypatch.setattr(socket.socket, "connect_ex", reject)
    monkeypatch.setattr(requests.Session, "request", mock_request)
    from core import database, notifier, threat_intel, ui
    monkeypatch.setattr(notifier, "DISCORD_WEBHOOK_URL", WEBHOOK)
    monkeypatch.setattr(threat_intel, "VT_API_KEY", "simulation")
    monkeypatch.setattr(ui, "console", Console(file=env.out, width=200, color_system=None))
    database.initialize_db()
    env.ui = ui
    return env


def test_regular_home_page(lab):
    assert not lab.selected('192.0.2.1 - - [date] "GET /home HTTP/1.1" 200 2180')


def test_status_field_is_not_response_size(lab):
    assert not lab.selected('192.0.2.1 - - [date] "GET /home HTTP/1.1" 200 403')


def test_generator_sensitive_path_across_statuses(lab):
    from scripts.generator_dummy_logs import generate_dummy_logs
    state = random.getstate()
    try:
        random.seed(42)
        generate_dummy_logs(num_lines=10_000)
    finally:
        random.setstate(state)
    lines = Path("data/test_auth.log").read_text(encoding="utf-8").splitlines()
    # Diagnostic only. Feed the real global ranking function with web rows
    # whose source is known, without passing them through the language model.
    from scripts.dashboard import get_top_ips
    candidates = lab.ui.filter_suspicious_logs("data/test_auth.log")
    web_rows = [(s.split()[0], "HTTP", s.rsplit(" ", 1)[-1]) for s in candidates if "HTTP/1" in s]
    print("Web candidates | counts by source and HTTP status:")
    print(Counter((ip, status) for ip, _, status in web_rows))
    print("Web candidates | ranking:", get_top_ips(web_rows))
    web = [s for s in lines if '" 403' in s]
    n = sum(" /.env " in s for s in web)
    assert n > 0
    results = []
    for code in (403, 200):
        variant = [s.replace('" 403', f'" {code}') for s in web]
        selected = lab.selected("\n".join(variant))
        hits = sum(" /.env " in s for s in selected)
        print(f"HTTP {code} | selected {len(selected)}/{len(web)} | /.env {hits}/{n}")
        results.append(hits)
    assert results == [n, n]


def test_missing_input_is_not_all_clear(lab):
    try:
        lab.run()
    except (FileNotFoundError, SystemExit) as exc:
        if isinstance(exc, SystemExit):
            assert exc.code not in (None, 0)
        return
    assert "All clear" not in lab.out.getvalue()


def test_ollama_timeout_preserves_evidence(lab):
    lab.ai = requests.Timeout("simulated timeout")
    rows = lab.run(SSH)
    with next(Path("data/benchmarks").glob("*.csv")).open(encoding="utf-8") as f:
        records = list(csv.DictReader(f))
    print("Timeout | stored in SQLite and CSV:", len(rows), len(records))
    assert len(rows) == len(records) == 1
    assert rows[0]["raw_log"] == SSH


def test_ollama_timeout_visible_in_summary(lab):
    lab.ai = requests.Timeout("simulated timeout")
    lab.run(SSH)
    output = lab.out.getvalue().lower().split("general summary")[-1]
    assert any(word in output for word in ("partial", "unknown", "failed", "incomplete", "degraded"))


def test_invalid_severity_not_persisted_as_valid(lab):
    lab.ai["severity"] = "UNDEFINED"
    rows = lab.run(SSH)
    assert len(rows) == 1 and rows[0]["severity"] in {"UNKNOWN", "LOW", "MEDIUM", "HIGH"}


def test_admin_rule_floor_as_defined_in_roadmap(lab):
    lab.ai["severity"] = "MEDIUM"
    rows = lab.run(SSH)
    assert rows[0]["severity"] == "HIGH"


def test_source_of_record_is_parsed_not_generated(lab):
    lab.ai["ip"] = "192.0.2.10"
    rows = lab.run(SSH)
    assert rows[0]["source_ip"] == PUBLIC


@pytest.mark.parametrize("ip", ["192.168.1.15", "203.0.113.5", "100.64.0.1"])
def test_no_non_global_ip_lookup(lab, ip):
    lab.ai["ip"] = ip
    lab.run(SSH.replace(PUBLIC, ip))
    assert not lab.lookups


def test_discord_omits_original_message_by_default(lab):
    lab.ai = LOCAL_AI.copy()
    lab.run(LOCAL + " fixture_marker")
    assert len(lab.alerts) == 1
    assert "fixture_marker" not in json.dumps(lab.alerts)


def test_local_critical_persisted_and_alerted_without_vt(lab):
    lab.ai = LOCAL_AI.copy()
    rows = lab.run(LOCAL)
    assert len(rows) == 1 and rows[0]["raw_log"] == LOCAL
    assert not lab.lookups and len(lab.alerts) == 1


def test_two_distinct_local_hosts_keep_distinct_alerts(lab):
    lab.ai = LOCAL_AI.copy()
    rows = lab.run(LOCAL, LOCAL.replace("lab-a", "lab-b"))
    assert len(rows) == 2 and len(lab.alerts) == 2


def test_corrupt_cache_allows_recovery(lab):
    Path("data/vt_cache.json").write_text("{", encoding="utf-8")
    rows = lab.run(SSH)
    assert len(rows) == 1 and len(lab.lookups) == 1
    assert PUBLIC in lab.ui.load_cache()


def test_repeated_lines_at_distinct_offsets_are_observations(lab):
    # Replay of one file is different from two occurrences in that file.
    rows = lab.run(SSH, SSH)
    assert len(rows) == 2
    assert all(row["raw_log"] == SSH for row in rows)


def test_success_deduplicated_and_cached(lab):
    lab.run(*([SSH] * 50))
    assert len(lab.alerts) == len(lab.lookups) == 1


def test_discord_attempts_bounded_per_group(lab):
    lab.discord_code = 429
    lab.run(*([SSH] * 50))
    print("Discord 429 | attempts:", len(lab.alerts))
    assert 1 <= len(lab.alerts) <= 2


def test_vt_outage_bounded_per_ip(lab):
    lab.vt_code = 503
    lab.run(*([SSH] * 50))
    print("VT 503 | lookups, Discord attempts:", len(lab.lookups), len(lab.alerts))
    assert 1 <= len(lab.lookups) <= 2


def test_failed_vt_not_cached_on_disk(lab):
    lab.vt_code = 503
    lab.run(SSH)
    assert PUBLIC not in lab.ui.load_cache()


def test_high_rule_can_alert_during_vt_outage(lab):
    lab.vt_code = 503
    lab.run(SSH)
    assert len(lab.alerts) == 1


def test_incomplete_vt_response_is_not_clear(lab):
    lab.vt_body = {"data": {"attributes": {}}}
    rows = lab.run(SSH)
    verdict = rows[0]["vt_reputation"]
    assert "ALL CLEAR" not in verdict and PUBLIC not in lab.ui.load_cache()


def test_reprocessing_same_file_preserves_event_count(lab):
    first = lab.run(SSH)
    second = lab.run()
    assert len(first) == len(second) == 1
