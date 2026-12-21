"""Parse OpenSSH auth logs and flag suspicious activity."""
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

LINE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*|\w{3}\s+\d+ \d\d:\d\d:\d\d)\s+\S+\s+"
    r"sshd(?:-session)?\[\d+\]:\s+(?P<result>Failed|Accepted) (?:password|publickey) "
    r"for (?P<invalid>invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2(?::.*)?)?$"
)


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


def detect(events, threshold=5, window=timedelta(minutes=5), spray_users=4):
    """Return one alert per (rule, IP). Events must be in time order."""
    failures = defaultdict(deque)
    alerts = {}

    def alert(rule, severity, event, detail):
        alerts.setdefault((rule, event["ip"]), {
            "rule": rule, "severity": severity, "ip": event["ip"],
            "time": event["time"].isoformat(), "detail": detail,
        })

    for e in events:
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
