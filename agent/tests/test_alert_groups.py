"""Tests for the alert groups: sorting, the 20-group cut and the 4000-character cut, both logged.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_alert_groups -v
"""
import unittest
from unittest import mock

import ai_sensor
import suricata_sensor


def alert(src, sid, severity, port=22):
    """One Suricata alert event as eve.json has it."""
    return {"timestamp": "2026-12-23T10:00:00+0000", "src_ip": src, "dest_ip": "10.10.20.254",
            "dest_port": port, "proto": "TCP", "in_iface": "eth2",
            "alert": {"signature": f"sig {sid}", "signature_id": sid, "severity": severity}}


class SortTest(unittest.TestCase):
    def test_severity_1_first_then_count(self):
        alerts = ([alert("10.10.20.1", 1, 3)] * 9            # severity 3, count 9
                  + [alert("10.10.20.2", 2, 1)] * 2          # severity 1, count 2
                  + [alert("10.10.20.3", 3, 1)] * 5          # severity 1, count 5
                  + [alert("10.10.20.4", 4, None)] * 50)     # unknown severity: last
        with mock.patch.object(suricata_sensor, "log_dropped"):
            groups = suricata_sensor.summarize(alerts)
        self.assertEqual([g["src_ip"] for g in groups],
                         ["10.10.20.3", "10.10.20.2", "10.10.20.1", "10.10.20.4"])


class TwentyGroupsTest(unittest.TestCase):
    def test_over_20_keeps_the_most_serious_and_logs_the_rest(self):
        alerts = [alert(f"10.10.20.{i}", i, 3) for i in range(1, 25)]   # 24 groups, severity 3
        alerts += [alert("10.10.20.99", 99, 1)]                          # 1 group, severity 1
        with mock.patch.object(suricata_sensor, "log_dropped") as logged:
            groups = suricata_sensor.summarize(alerts)
        self.assertEqual(len(groups), 20)
        self.assertEqual(groups[0]["src_ip"], "10.10.20.99")             # the serious one stays
        logged.assert_called_once()
        sensor, count, _reason = logged.call_args.args
        self.assertEqual((sensor, count), ("alerts", 5))

    def test_20_or_fewer_logs_nothing(self):
        alerts = [alert(f"10.10.20.{i}", i, 2) for i in range(1, 21)]
        with mock.patch.object(suricata_sensor, "log_dropped") as logged:
            self.assertEqual(len(suricata_sensor.summarize(alerts)), 20)
        logged.assert_not_called()


class SummaryCutTest(unittest.TestCase):
    def test_whole_groups_left_out_from_the_end_and_logged(self):
        groups = [{"src_ip": f"10.10.20.{i}", "note": "x" * 300} for i in range(20)]
        with mock.patch.object(ai_sensor, "log_dropped") as logged:
            text = ai_sensor.build_summary("alerts", "20 groups", groups, sensor="alerts")
        self.assertLessEqual(len(text), ai_sensor.MAX_SUMMARY_CHARS)
        self.assertIn("10.10.20.0", text)                                # the first one stays
        self.assertNotIn("10.10.20.19", text)                            # the last one goes
        logged.assert_called_once()
        sensor, count, _reason = logged.call_args.args
        self.assertEqual(sensor, "alerts")
        kept = sum(f'"10.10.20.{i}"' in text for i in range(20))
        self.assertEqual(kept + count, 20)                               # every group counted once

    def test_short_text_logs_nothing(self):
        with mock.patch.object(ai_sensor, "log_dropped") as logged:
            ai_sensor.build_summary("alerts", "1 group", [{"src_ip": "10.10.20.10"}], sensor="alerts")
        logged.assert_not_called()


if __name__ == "__main__":
    unittest.main()
