# LogSentry

A small, dependency-free Python tool that reads OpenSSH auth logs and flags likely attacks.

## Detections

| Rule | Severity | Trigger |
|---|---|---|
| `brute-force` | HIGH | 5+ failed logins from one IP within 5 minutes |
| `password-spray` | HIGH | 4+ usernames failed from one IP within 5 minutes |
| `success-after-bruteforce` | CRITICAL | A successful login right after a brute-force burst |

## Quick start

Needs Python 3.11+.

```bash
python -m logsentry samples/auth.log --year 2026
python -m logsentry /var/log/auth.log --threshold 10 --window 2 --json
```

Exit code is `1` when alerts are found, so it works in scripts and cron jobs.

## Tests

```bash
python -m unittest
```

## Design notes

- Usernames are attacker-controlled, so the parser anchors the source IP to the end of the line to resist log injection. A test covers this.
- A sliding window keeps only recent failures for each IP.

## Limitations

- Covers password and public key results from `sshd` only.
- Distributed attacks across many IPs are not detected.
- Syslog timestamps have no year, so logs spanning New Year need care.
- Sample data is synthetic and uses documentation IP ranges.

## Roadmap

- [ ] `journalctl` input
- [ ] Allowlist for trusted IPs
- [ ] MITRE ATT&CK technique IDs in alerts

Use only on logs you are authorised to analyse.
