import re

# v1.4.2
SUSPICIOUS_PATTERNS = [
    # SSH
    r"Failed password",
    r"Invalid user",
    r"Connection closed by authenticating user",
    # Nginx / Apache (status code right after quoted request line, not response size)
    r'"\s+(?:401|403|404)\b',
    # Web sensitive paths & attack signatures (captured regardless of HTTP status)
    r"/\.env(?:\b|[./?\"'\s])",
    r"/\.git(?:/|\b)",
    r"/\.htaccess\b",
    r"/etc/passwd\b",
    r"(?:wp-)?config\.php\b",
    r"/config\.json\b",
    r"\.\./",
    r"sqlmap",
    r"nmap",
    r"dirb",
    r"UNION SELECT",
    r"OR\s+'?1'?\s*=\s*'?1",
    # Syslog / Kernel
    r"segfault",
    r"kernel panic",
    r"unauthorized",
]

HIGH_RULE_PATTERNS = [
    r"UNION SELECT",
    r"OR\s+'?1'?\s*=\s*'?1",
    r"kernel panic",
    r"unauthorized service",
    r"/\.env(?:\b|[./?\"'\s])",
    r"/\.git(?:/|\b)",
    r"/etc/passwd\b",
    r"(?:wp-)?config\.php\b",
    r"(?:Failed password for(?: invalid user)?|Invalid user)\s+(?:root|admin)\b",
]


def is_deterministic_high_event(log_line: str) -> bool:
    """Returns True when the raw log matches a deterministic HIGH-severity rule."""
    return any(
        re.search(pattern, log_line, re.IGNORECASE) for pattern in HIGH_RULE_PATTERNS
    )


def filter_suspicious_logs(filepath):
    suspicious_logs = []

    with open(filepath, "r", encoding="utf-8", errors="replace") as file:
        for line in file:
            if any(
                re.search(pattern, line, re.IGNORECASE)
                for pattern in SUSPICIOUS_PATTERNS
            ):
                suspicious_logs.append(line.strip())

    return suspicious_logs