import unittest

from logsentry.__main__ import journalctl_command
from logsentry.detector import detect, parse, parse_allowlist


def line(sec, result, user, ip="203.0.113.5"):
    return (f"Dec 20 10:{sec // 60:02d}:{sec % 60:02d} lab sshd[1]: "
            f"{result} password for {user} from {ip} port 5000 ssh2")


def rules(lines, **kwargs):
    return {a["rule"] for a in detect(parse(lines, 2026), **kwargs)}


class DetectorTests(unittest.TestCase):
    def test_bruteforce_then_success(self):
        lines = [line(i, "Failed", "root") for i in range(5)] + [line(9, "Accepted", "root")]
        self.assertEqual(rules(lines), {"brute-force", "success-after-bruteforce"})

    def test_password_spray(self):
        lines = [line(i, "Failed", u) for i, u in enumerate("abcd")]
        self.assertEqual(rules(lines), {"password-spray"})

    def test_slow_failures_ignored(self):
        lines = [line(i * 400, "Failed", "root") for i in range(5)]
        self.assertEqual(rules(lines), set())

    def test_username_cannot_spoof_ip(self):
        event = next(parse([line(0, "Failed", "invalid user x from 1.2.3.4 port 1")], 2026))
        self.assertEqual(event["ip"], "203.0.113.5")

    def test_alerts_carry_mitre_technique(self):
        lines = [line(i, "Failed", "root") for i in range(5)]
        (alert,) = detect(parse(lines, 2026))
        self.assertEqual(alert["mitre"]["id"], "T1110.001")

    def test_allowlisted_ip_never_alerts(self):
        lines = [line(i, "Failed", "root") for i in range(6)]
        self.assertEqual(rules(lines, allowlist=["203.0.113.5"]), set())

    def test_allowlisted_cidr_covers_range(self):
        lines = [line(i, "Failed", "root", ip="10.0.0.9") for i in range(6)]
        self.assertEqual(rules(lines, allowlist=["10.0.0.0/24"]), set())
        # A different source outside the range still alerts.
        lines += [line(i, "Failed", "root", ip="198.51.100.7") for i in range(6)]
        self.assertEqual(rules(lines, allowlist=["10.0.0.0/24"]), {"brute-force"})

    def test_allowlist_rejects_garbage(self):
        with self.assertRaises(ValueError):
            parse_allowlist(["not-an-ip"])

    def test_journalctl_command(self):
        cmd = journalctl_command(since="1 hour ago")
        self.assertEqual(cmd[:4], ["journalctl", "--no-pager", "-o", "short-iso"])
        self.assertIn("ssh", cmd)
        self.assertIn("sshd", cmd)
        self.assertEqual(cmd[-2:], ["--since", "1 hour ago"])


if __name__ == "__main__":
    unittest.main()
