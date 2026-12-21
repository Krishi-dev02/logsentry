import unittest

from logsentry.detector import detect, parse


def line(sec, result, user, ip="203.0.113.5"):
    return (f"Dec 20 10:{sec // 60:02d}:{sec % 60:02d} lab sshd[1]: "
            f"{result} password for {user} from {ip} port 5000 ssh2")


def rules(lines):
    return {a["rule"] for a in detect(parse(lines, 2026))}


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


if __name__ == "__main__":
    unittest.main()
