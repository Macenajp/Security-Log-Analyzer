import ipaddress
import os
import requests
from dotenv import load_dotenv

load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")

_NON_GLOBAL_IPV4_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),    # RFC 6598 Shared Address Space (CGNAT)
    ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
)


def is_global_unicast_ip(ip: str) -> bool:
    """Returns True only for valid, externally routable global unicast IP addresses."""
    if not ip or not isinstance(ip, str):
        return False

    try:
        ip_obj = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False

    if (
        not ip_obj.is_global
        or ip_obj.is_multicast
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if any(ip_obj in network for network in _NON_GLOBAL_IPV4_NETWORKS):
            return False

    return True


def check_ip(ip):
    if not is_global_unicast_ip(ip):
        return f"SKIPPED: Non-global or invalid IP ({ip}) not queried externally."

    if not VT_API_KEY:
        return "ERROR: VT_API_KEY not configured."

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {
        "x-apikey": VT_API_KEY
    }

    try:
        answer = requests.get(url, headers=headers, timeout=10)

        if answer.status_code == 200:
            data = answer.json()
            if not isinstance(data, dict):
                return "ERROR: Incomplete VirusTotal response (invalid JSON structure)."

            attributes = data.get("data", {}).get("attributes")
            if not isinstance(attributes, dict):
                return "ERROR: Incomplete VirusTotal response (missing attributes)."

            stats = attributes.get("last_analysis_stats")
            if not isinstance(stats, dict) or not stats:
                return "ERROR: Incomplete VirusTotal response (missing last_analysis_stats)."

            malicious = stats.get("malicious")
            suspicious = stats.get("suspicious")
            if (
                not isinstance(malicious, int)
                or isinstance(malicious, bool)
                or malicious < 0
                or not isinstance(suspicious, int)
                or isinstance(suspicious, bool)
                or suspicious < 0
            ):
                return "ERROR: Incomplete VirusTotal response (invalid analysis statistics)."

            if malicious > 0 or suspicious > 0:
                return f"WARNING: The IP {ip} has been reported as malicious by {malicious} engines and suspicious by {suspicious}!"
            else:
                return f"ALL CLEAR: The IP {ip} appears to be clean and secure (0 detections)."
        else:
            return f"ERROR: Request failed with status code {answer.status_code}"

    except Exception as e:
        return f"ERROR: {e}"


if __name__ == "__main__":
    check_result = check_ip("8.8.8.8")
    print(check_result)