import argparse
import json
import subprocess
import sys
from datetime import timedelta

from .detector import detect, parse


def journalctl_command(units=("ssh", "sshd"), since=None):
    """Build the journalctl command for SSH auth entries.

    Debian/Ubuntu call the unit "ssh", most other distros "sshd", so both
    are queried by default; a unit that does not exist simply matches
    nothing. short-iso timestamps are understood by the parser.
    """
    cmd = ["journalctl", "--no-pager", "-o", "short-iso"]
    for unit in units:
        cmd += ["-u", unit]
    if since:
        cmd += ["--since", since]
    return cmd


def read_journal(units, since):
    try:
        result = subprocess.run(
            journalctl_command(units, since),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
    except FileNotFoundError:
        sys.exit("journalctl not found: --journalctl needs a systemd system")
    if result.returncode != 0:
        sys.exit(f"journalctl failed: {result.stderr.strip() or result.returncode}")
    return result.stdout.splitlines()


def load_allowlist(args):
    entries = list(args.allow or [])
    if args.allowlist_file:
        with open(args.allowlist_file, encoding="utf-8") as f:
            entries += [line.split("#", 1)[0] for line in f]
    return entries


def main():
    p = argparse.ArgumentParser(prog="logsentry", description="Detect SSH attacks in auth logs.")
    p.add_argument("logfile", nargs="?", help="auth log to read ('-' for stdin)")
    p.add_argument("--journalctl", action="store_true",
                   help="read SSH entries from the systemd journal instead of a file")
    p.add_argument("--journal-unit", action="append", metavar="UNIT",
                   help="systemd unit to query (repeatable; default: ssh and sshd)")
    p.add_argument("--since", metavar="WHEN",
                   help="journalctl --since value, e.g. '1 hour ago' or '2026-12-22'")
    p.add_argument("--allow", action="append", metavar="IP_OR_CIDR",
                   help="trusted source to never alert on (repeatable)")
    p.add_argument("--allowlist-file", metavar="FILE",
                   help="file with one trusted IP / CIDR per line (# comments allowed)")
    p.add_argument("--threshold", type=int, default=5, help="failures that count as brute force")
    p.add_argument("--window", type=int, default=5, help="time window in minutes")
    p.add_argument("--year", type=int, help="year for syslog timestamps")
    p.add_argument("--json", action="store_true", help="JSON output")
    args = p.parse_args()

    if args.journalctl and args.logfile:
        p.error("give either a logfile or --journalctl, not both")
    if not args.journalctl and not args.logfile:
        p.error("give a logfile, '-' for stdin, or --journalctl")

    if args.journalctl:
        lines = read_journal(args.journal_unit or ("ssh", "sshd"), args.since)
        events = sorted(parse(lines, args.year), key=lambda e: e["time"])
    elif args.logfile == "-":
        events = sorted(parse(sys.stdin, args.year), key=lambda e: e["time"])
    else:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            events = sorted(parse(f, args.year), key=lambda e: e["time"])

    try:
        alerts = detect(events, args.threshold, timedelta(minutes=args.window),
                        allowlist=load_allowlist(args))
    except ValueError as exc:
        sys.exit(f"invalid allowlist entry: {exc}")

    if args.json:
        print(json.dumps(alerts, indent=2))
    else:
        print(f"{len(events)} login events, {len(alerts)} alerts")
        for a in alerts:
            print(f"[{a['severity']}] {a['time']} {a['ip']} {a['rule']} "
                  f"({a['mitre']['id']} {a['mitre']['name']}): {a['detail']}")
    sys.exit(1 if alerts else 0)


if __name__ == "__main__":
    main()
