# LogSentry

A small, dependency-free Python tool that reads OpenSSH auth logs and flags likely attacks.

## Detections

| Rule | Severity | MITRE ATT&CK | Trigger |
|---|---|---|---|
| `brute-force` | HIGH | T1110.001 Password Guessing | 5+ failed logins from one IP within 5 minutes |
| `password-spray` | HIGH | T1110.003 Password Spraying | 4+ usernames failed from one IP within 5 minutes |
| `success-after-bruteforce` | CRITICAL | T1078 Valid Accounts | A successful login right after a brute-force burst |

## Quick start

Needs Python 3.11+.

```bash
python -m logsentry samples/auth.log --year 2026
python -m logsentry /var/log/auth.log --threshold 10 --window 2 --json
```

Exit code is `1` when alerts are found, so it works in scripts and cron jobs.

### Read from the systemd journal

On systems without `/var/log/auth.log`, read SSH entries straight from journald:

```bash
python -m logsentry --journalctl --since "1 hour ago"
python -m logsentry --journalctl --journal-unit sshd --since "2026-12-22"
```

Both the `ssh` (Debian/Ubuntu) and `sshd` units are queried by default; use
`--journal-unit` to narrow it down. A logfile of `-` reads from stdin instead,
so `journalctl -u ssh | python -m logsentry -` also works.

### Allowlist trusted sources

Your own admin IP or office range should never page you. Allowlisted sources
are ignored completely — their failures don't count toward any alert:

```bash
python -m logsentry /var/log/auth.log --allow 192.0.2.10 --allow 10.0.0.0/24
python -m logsentry --journalctl --allowlist-file trusted.txt
```

`--allow` takes a single IP or a CIDR range and can be repeated.
`--allowlist-file` reads one IP/CIDR per line (`#` comments allowed).

## Tests

```bash
python -m unittest
```

## Design notes

- Usernames are attacker-controlled, so the parser anchors the source IP to the end of the line to resist log injection. A test covers this.

  For example, an attacker can choose a username that contains a fake
  source address:

  ```
  Dec 22 10:00:01 server sshd[1234]: Failed password for invalid user root from 198.51.100.23 from 203.0.113.45 port 51234 ssh2
  ```

  A parser that takes the first `from <IP>` it sees would blame
  `198.51.100.23` — an address the attacker picked. LogSentry anchors
  the source IP to the end of the line instead, so this attempt is
  correctly attributed to the real source, `203.0.113.45`, and counted
  toward that IP's brute-force / password-spray totals.

  *Why it matters: if an alert blames the wrong IP, you investigate (or
  block) an innocent address while the real attacker keeps trying.*

- A sliding window keeps only recent failures for each IP.

## Limitations

- Covers password and public key results from `sshd` only.
- Distributed attacks across many IPs are not detected.
- Syslog timestamps have no year, so logs spanning New Year need care.
- Sample data is synthetic and uses documentation IP ranges.

## Roadmap

- [x] `journalctl` input
- [x] Allowlist for trusted IPs
- [x] MITRE ATT&CK technique IDs in alerts

Use only on logs you are authorised to analyse.

## Who this is for

- Anyone running an SSH server who wants a quick, dependency-free way to spot brute-force and password-spraying attempts in their auth logs
- Students learning log analysis and detection engineering

## Related projects

More security tools by the same author: [VulnLens](https://github.com/Krishi-dev02/vulnlens) (web vulnerability scanner), [AetherSOC](https://github.com/Krishi-dev02/AetherSOC) (local AI SOC), [SilverTongue](https://github.com/Krishi-dev02/Silvertongue) (LLM security lab).

## Educational use

A learning project for understanding SSH attack patterns in auth logs. Use it on logs from systems you own or are authorized to monitor.

## Tuning tips

- **Noisy server?** Raise `--threshold` (for example `--threshold 10`) or shorten `--window` so only fast bursts alert; lower them on a quiet home server to catch slow guessing earlier.
- **Your own logins alerting?** Add your admin IP or office range with `--allow` / `--allowlist-file` instead of raising thresholds for everyone.
- **Scripting it?** Add `--json` for machine-readable alerts (each with its MITRE ATT&CK technique ID) and rely on exit code `1` when alerts are found, for example in a cron job that mails you only on findings.
- **No auth.log?** Use `--journalctl --since "1 hour ago"` for a quick look at the last hour of SSH activity.
