
import unittest
import os
from datetime import datetime, timedelta

from main import parse_log_line, analyse_events, generate_alerts, save_alerts


class TestAuthenticationAnalyser(unittest.TestCase):

    def test_generate_alerts(self):

        report = {
            "brute_force_ips": ["203.0.113.25"],
            "enumeration_ips": ["203.0.113.90"]
        }

        alerts = generate_alerts(report)

        self.assertEqual(len(alerts), 2)

        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertEqual(alerts[0]["type"], "Brute Force")

        self.assertEqual(alerts[1]["severity"], "MEDIUM")
        self.assertEqual(alerts[1]["type"], "Account Enumeration")

    def test_successful_logins_not_brute_force(self):

        events = []

        start_time = datetime(2026, 12, 28, 9, 0, 0)

        for second in [0, 30, 60]:
            events.append({
                "timestamp": start_time + timedelta(seconds=second),
                "ip": "203.0.113.200",
                "status": "SUCCESS",
                "username": "jsmith"
            })

        report = analyse_events(events)

        self.assertNotIn(
            "203.0.113.200",
            report["brute_force_ips"]
        )

    def test_empty_events(self):

        events = []

        report = analyse_events(events)

        self.assertIsInstance(report, dict)

    def test_multiple_failed_logins(self):

        events = []

        start_time = datetime(2026, 12, 28, 9, 0, 0)

        for second in [0, 30, 60, 90]:
            events.append({
                "timestamp": start_time + timedelta(seconds=second),
                "ip": "203.0.113.100",
                "status": "FAILED",
                "username": "admin"
            })

        report = analyse_events(events)

        self.assertIn(
        "203.0.113.100",
        report["brute_force_ips"]
        )

    def test_valid_log_entry(self):

        line = "2026-12-28 09:01:12 192.168.1.50 FAILED admin"

        result = parse_log_line(line)

        self.assertIsNotNone(result)
        self.assertEqual(result["ip"], "192.168.1.50")
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["username"], "admin")

    def test_invalid_log_entry(self):

        line = "INVALID LOG ENTRY"

        result = parse_log_line(line)

        self.assertIsNone(result)

    
    def test_brute_force_detection(self):

        events = []

        start_time = datetime(2026, 12, 28, 9, 0, 0)

        for second in [0, 30, 60]:
            events.append({
                "timestamp": start_time + timedelta(seconds=second),
                "ip": "203.0.113.25",
                "status": "FAILED",
                "username": "admin"
            })

        report = analyse_events(events)

        self.assertIn(
            "203.0.113.25",
            report["brute_force_ips"]
        )


    def test_account_enumeration(self):

        events = []

        for username in ["admin", "root", "guest"]:
            events.append({
                "timestamp": datetime(2026, 12, 28, 9, 0, 0),
                "ip": "203.0.113.50",
                "status": "FAILED",
                "username": username
            })

        report = analyse_events(events)

        self.assertIn(
            "203.0.113.50",
            report["enumeration_ips"]
        )

    def test_successful_login_after_failures(self):

        events = [
            {
                "timestamp": datetime(2026, 12, 28, 9, 0, 0),
                "ip": "203.0.113.75",
                "status": "FAILED",
                "username": "admin"
            },
            {
                "timestamp": datetime(2026, 12, 28, 9, 1, 0),
                "ip": "203.0.113.75",
                "status": "SUCCESS",
                "username": "admin"
            }
        ]

        report = analyse_events(events)

        self.assertEqual(
            report["successful_after_failures"]["203.0.113.75"],
            1
        )
    def test_save_alerts(self):

        alerts = [
            {
                "severity": "HIGH",
                "type": "Brute Force",
                "ip": "203.0.113.25"
            }
        ]

        filename = "test_security_alerts.txt"

        save_alerts(alerts, filename)

        self.assertTrue(os.path.exists(filename))

        with open(filename, "r") as file:
            content = file.read()

        self.assertIn("Brute Force", content)
        self.assertIn("203.0.113.25", content)
        self.assertIn("HIGH", content)

        os.remove(filename)

if __name__ == "__main__":
    unittest.main()
