"""Parse OpenSSH auth logs and flag suspicious activity."""
import ipaddress
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

LINE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*|\w{3}\s+\d+ \d\d:\d\d:\d\d)\s+\S+\s+"
    r"sshd(?:-session)?\[\d+\]:\s+(?P<result>Failed|Accepted) (?:password|publickey) "
    r"for (?P<invalid>invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2(?::.*)?)?$"
)

# MITRE ATT&CK technique for each rule, so alerts slot into existing
# investigation workflows and SIEM queries.
MITRE = {
    "brute-force": {"id": "T1110.001", "name": "Brute Force: Password Guessing"},
    "password-spray": {"id": "T1110.003", "name": "Brute Force: Password Spraying"},
    "success-after-bruteforce": {"id": "T1078", "name": "Valid Accounts"},
}


def parse_time(raw, year):
    if raw[0].isdigit():
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).replace(tzinfo=None)
    # Classic syslog has no year, so the caller supplies one.
    return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")


def parse(lines, year=None):
    year = year or datetime.now().year
    for line in lines:
        m = LINE.match(line.strip())
        if m:
            yield {
                "time": parse_time(m["ts"], year),
                "ok": m["result"] == "Accepted",
                "invalid": bool(m["invalid"]),
                "user": m["user"],
                "ip": m["ip"],
            }


def parse_allowlist(entries):
    """Turn IP / CIDR strings into networks. Raises ValueError on bad input."""
    networks = []
    for entry in entries or []:
        entry = entry.strip()
        if not entry or entry.startswith("#"):
            continue
        # strict=False so a host address with a prefix (10.0.0.5/24) is
        # accepted as its network instead of erroring.
        networks.append(ipaddress.ip_network(entry, strict=False))
    return networks


def is_allowlisted(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


def detect(events, threshold=5, window=timedelta(minutes=5), spray_users=4,
           allowlist=None):
    """Return one alert per (rule, IP). Events must be in time order.

    allowlist is an iterable of IP / CIDR strings for trusted sources;
    their events never count toward an alert.
    """
    networks = parse_allowlist(allowlist)
    failures = defaultdict(deque)
    alerts = {}

    def alert(rule, severity, event, detail):
        alerts.setdefault((rule, event["ip"]), {
            "rule": rule, "severity": severity, "ip": event["ip"],
            "time": event["time"].isoformat(), "detail": detail,
            "mitre": MITRE[rule],
        })

    for e in events:
        if networks and is_allowlisted(e["ip"], networks):
            continue
        recent = failures[e["ip"]]
        while recent and e["time"] - recent[0]["time"] > window:
            recent.popleft()
        if e["ok"]:
            if len(recent) >= threshold:
                alert("success-after-bruteforce", "CRITICAL", e,
                      f"login as '{e['user']}' after {len(recent)} failures")
            continue
        recent.append(e)
        if len(recent) >= threshold:
            alert("brute-force", "HIGH", e, f"{len(recent)} failures within {window}")
        users = {f["user"] for f in recent}
        if len(users) >= spray_users:
            alert("password-spray", "HIGH", e, f"{len(users)} different usernames tried")
    return list(alerts.values())
