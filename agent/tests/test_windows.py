"""Tests for sensors/windows.py (Window, Cooldown): the auth sensor remembers earlier failed
logins per IP with a Window.

Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_windows -v
"""
import unittest

from windows import Cooldown, Window


class WindowTest(unittest.TestCase):
    def test_old_items_fall_out(self):
        w = Window(seconds=60)
        w.add("10.10.20.10", "a", now=0)
        w.add("10.10.20.10", "b", now=30)
        self.assertEqual(w.items("10.10.20.10", now=60), ["a", "b"])     # exactly 60 s: still in
        self.assertEqual(w.items("10.10.20.10", now=61), ["b"])
        self.assertEqual(w.items("10.10.20.10", now=200), [])

    def test_unknown_key(self):
        self.assertEqual(Window(10).items("nobody", now=0), [])

    def test_one_noisy_key_is_capped(self):
        w = Window(seconds=1000, max_items=3)
        for i in range(10):
            w.add("k", i, now=i)
        self.assertEqual(w.items("k", now=10), [7, 8, 9])                # the newest stay

    def test_empty_keys_are_forgotten(self):
        w = Window(seconds=10)
        w.add("old", 1, now=0)
        w.add("new", 2, now=50)
        self.assertEqual(w.keys(now=55), ["new"])
        self.assertNotIn("old", w._data)


class CooldownTest(unittest.TestCase):
    def test_one_report_per_period(self):
        c = Cooldown(seconds=60)
        self.assertTrue(c.ready("ip", now=0))
        self.assertFalse(c.ready("ip", now=59))
        self.assertTrue(c.ready("ip", now=60))
        self.assertTrue(c.ready("other", now=1))                         # keys are separate

    def test_many_keys_do_not_grow_without_limit(self):
        c = Cooldown(seconds=10)
        for i in range(10001):
            c.ready(f"old{i}", now=0)
        c.ready("new", now=100)                  # over 10000 keys: the old ones are forgotten
        self.assertEqual(list(c._last), ["new"])


if __name__ == "__main__":
    unittest.main()
