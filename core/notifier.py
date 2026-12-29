import os
from datetime import datetime, timezone
import requests
from dotenv import load_dotenv

load_dotenv()

DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL")


def _should_include_raw_log(include_raw_log: bool | None) -> bool:
    """Omits raw log lines from Discord webhooks by default for privacy."""
    if include_raw_log is not None:
        return include_raw_log
    return os.getenv("DISCORD_INCLUDE_RAW_LOG", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def send_discord_alert(
    ip: str,
    threat: str,
    severity: str,
    vt_status: str,
    raw_log: str = "",
    include_raw_log: bool | None = None,
) -> bool:
    """Sends a formatted security alert embed to a Discord channel via webhook."""
    if not DISCORD_WEBHOOK_URL:
        return False

    fields = [
        {"name": "Source IP", "value": f"`{ip}`", "inline": True},
        {"name": "Threat Type", "value": f"`{threat}`", "inline": True},
        {"name": "Severity", "value": f"**{severity}**", "inline": True},
        {"name": "VirusTotal Reputation", "value": vt_status, "inline": False},
    ]

    if raw_log and _should_include_raw_log(include_raw_log):
        # Sanitize backticks and truncate to respect Discord embed field limits
        sanitized_log = raw_log.replace("```", "'''")
        if len(sanitized_log) > 980:
            sanitized_log = sanitized_log[:980] + "..."
        fields.append(
            {"name": "Raw Log", "value": f"```{sanitized_log}```", "inline": False}
        )

    if ip == "LOCAL_SYSTEM":
        description = "Critical local system failure detected (Syslog/Kernel)."
    elif vt_status.startswith("WARNING"):
        description = "High-severity event confirmed by VirusTotal threat intelligence."
    else:
        description = (
            "High-severity security event confirmed by detection rules "
            "(see VirusTotal reputation status below)."
        )

    payload = {
        "username": "SecLA Alert",
        "embeds": [
            {
                "title": "CRITICAL THREAT DETECTED",
                "description": description,
                "color": 0xE74C3C,
                "fields": fields,
                "footer": {"text": "SecLA v1.4.2 | Automated Alerting System"},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        ],
    }

    try:
        response = requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=10)
        if response.status_code in (200, 204):
            return True
        if response.status_code == 429:
            try:
                retry_after = response.json().get("retry_after", "unknown")
            except ValueError:
                retry_after = "unknown"
            print(f"[!] Discord rate limit hit. Retry after: {retry_after}s")
        else:
            print(
                f"[!] Discord webhook error ({response.status_code}): {response.text}"
            )
        return False
    except requests.RequestException as exc:
        print(f"[!] Failed to send Discord alert: {exc}")
        return False


def send_alert(
    ip: str,
    threat: str,
    severity: str,
    vt_status: str,
    raw_log: str = "",
    include_raw_log: bool | None = None,
) -> dict[str, bool]:
    """Dispatches alerts to all configured notification channels."""
    results: dict[str, bool] = {}

    if DISCORD_WEBHOOK_URL:
        results["discord"] = send_discord_alert(
            ip,
            threat,
            severity,
            vt_status,
            raw_log,
            include_raw_log=include_raw_log,
        )

    return results


if __name__ == "__main__":
    test_result = send_alert(
        ip="203.0.113.5",
        threat="SQL_INJECTION",
        severity="HIGH",
        vt_status="WARNING: IP 203.0.113.5 was reported by security vendors (test).",
        raw_log='203.0.113.5 - - [18/Dec/2026:17:55:00 -0300] "GET /login?user=admin\' OR \'1\'=\'1 UNION SELECT HTTP/1.1" 403',
    )
    print("Test result:", test_result)