import argparse
import json
import sys
from datetime import timedelta

from .detector import detect, parse


def main():
    p = argparse.ArgumentParser(prog="logsentry", description="Detect SSH attacks in auth logs.")
    p.add_argument("logfile")
    p.add_argument("--threshold", type=int, default=5, help="failures that count as brute force")
    p.add_argument("--window", type=int, default=5, help="time window in minutes")
    p.add_argument("--year", type=int, help="year for syslog timestamps")
    p.add_argument("--json", action="store_true", help="JSON output")
    args = p.parse_args()

    with open(args.logfile, encoding="utf-8", errors="replace") as f:
        events = sorted(parse(f, args.year), key=lambda e: e["time"])
    alerts = detect(events, args.threshold, timedelta(minutes=args.window))

    if args.json:
        print(json.dumps(alerts, indent=2))
    else:
        print(f"{len(events)} login events, {len(alerts)} alerts")
        for a in alerts:
            print(f"[{a['severity']}] {a['time']} {a['ip']} {a['rule']}: {a['detail']}")
    sys.exit(1 if alerts else 0)


if __name__ == "__main__":
    main()
