"""Tests for the web page, on a TEMPORARY database (never data/soc.db).

Usage (from agent/web, with Flask installed):   python -m unittest test_web -v
The image test needs Docker and an image; it uses $WEB_IMAGE (default lab-web:latest) and
is skipped if there is none.
"""
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
for folder in ("", "DB", "LLM", "Commander", "Executor", "prompts", "administrator", "web"):
    path = os.path.join(AGENT, folder)
    if path not in sys.path:
        sys.path.append(path)

import db                      # noqa: E402
import app as web              # noqa: E402

BASE = "http://127.0.0.1:8080"
ORIGIN = {"Origin": BASE}
DECISION = {"incident": "SSH brute force", "risk": "high", "confidence": 0.9,
            "reasoning": "many failures", "action": "block_ip", "target_ip": "10.10.20.10",
            "duration_minutes": 30, "needs_human": True}


class WebTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        db.use(os.path.join(self.dir, "soc.db"))
        db.conn()                                       # an empty database with the schema
        self.client = web.create_app().test_client()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.addCleanup(db.use, os.path.join(self.dir, "closed.db"))
        quiet = mock.patch("sys.stdout", new_callable=io.StringIO)   # approvals.py prints
        quiet.start()
        self.addCleanup(quiet.stop)

    def get(self, path, **kw):
        return self.client.get(path, base_url=BASE, **kw)

    def post(self, path, headers=ORIGIN, **kw):
        return self.client.post(path, base_url=BASE, headers=headers, **kw)

    def waiting_request(self, title="Failed logins"):
        fid = db.add_finding({"source": "ssh", "sensor": "ssh-client1", "severity": "high",
                              "title": title, "src_ip": "10.10.20.10", "count": 5})
        did = db.add_decision(DECISION, model="test-model", finding_ids=[fid])
        return db.create_approval(did, "block_ip", "10.10.20.10", 30, "block_ip:attacker",
                                  {**DECISION, "decision_id": did, "model": "test-model"})

    def status(self, approval_id):
        return db.get_approval(approval_id)["status"]

    # ------------------------------------------------------------ pages
    def test_every_page_opens_with_an_empty_database(self):
        for path in ("/", "/sensors", "/commander", "/executor",
                     "/part/approvals", "/part/sensors", "/part/commander", "/part/executor"):
            with self.subTest(path=path):
                r = self.get(path)
                self.assertEqual(r.status_code, 200)
                self.assertRegex(r.get_data(as_text=True), r"(Nothing|No) [a-z ]+(yet|to show|approval)")

    def test_every_page_opens_with_data(self):
        approval_id = self.waiting_request()
        db.add_action("approval_requested", {"id": approval_id, "action": "block_ip",
                                             "target": "10.10.20.10"})
        db.add_auto_action(1, "block_ip", "10.10.20.11", 30, "block_ip:attacker", DECISION)
        for path, text in (("/", "many failures"), ("/sensors", "Failed logins"),
                           ("/commander", "SSH brute force"), ("/executor", "approval_requested")):
            with self.subTest(path=path):
                r = self.get(path)
                self.assertEqual(r.status_code, 200)
                self.assertIn(text, r.get_data(as_text=True))
        self.assertIn("min", self.get("/").get_data(as_text=True))           # time left
        self.assertEqual(self.get("/part/approvals").headers["X-Waiting"], "1")

    def test_sensor_filter(self):
        db.add_finding({"source": "ssh", "sensor": "ssh-client1", "severity": "low", "title": "AAA"})
        db.add_finding({"source": "suricata_dns", "sensor": "dns", "severity": "low", "title": "BBB"})
        body = self.get("/sensors?sensor=dns").get_data(as_text=True)
        self.assertIn("BBB", body)
        self.assertNotIn("AAA", body)

    def test_script_in_a_title_is_shown_as_text(self):
        bad = "<script>alert(1)</script>"
        self.waiting_request(title=bad)
        for path in ("/sensors", "/part/sensors", "/commander"):
            with self.subTest(path=path):
                body = self.get(path).get_data(as_text=True)
                self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)
                self.assertNotIn(bad, body)

    def test_security_headers(self):
        r = self.get("/")
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(r.headers["Referrer-Policy"], "same-origin")

    def test_no_safe_filter_and_no_innerhtml(self):
        for name in os.listdir(os.path.join(HERE, "templates")):
            with open(os.path.join(HERE, "templates", name)) as f:
                self.assertNotRegex(f.read(), r"\|\s*safe|autoescape\s+false", name)
        with open(os.path.join(HERE, "static", "app.js")) as f:
            js = f.read()
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("outerHTML", js)
        self.assertNotIn("insertAdjacentHTML", js)

    # ------------------------------------------------------------ approve / deny
    def test_approve_changes_the_status_and_a_second_answer_is_refused(self):
        approval_id = self.waiting_request()
        r = self.post(f"/approve/{approval_id}")
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.status(approval_id), "approved")
        self.assertIn("approved", self.get("/").get_data(as_text=True))
        self.post(f"/deny/{approval_id}")                                # second answer
        self.assertEqual(self.status(approval_id), "approved")
        self.assertIn("is already approved", self.get("/").get_data(as_text=True))
        self.assertEqual([o["verdict"] for o in db.load_outcomes()], ["approved"])   # counted once

    def test_deny_changes_the_status_and_a_second_answer_is_refused(self):
        approval_id = self.waiting_request()
        self.post(f"/deny/{approval_id}")
        self.assertEqual(self.status(approval_id), "denied")
        self.post(f"/approve/{approval_id}")
        self.assertEqual(self.status(approval_id), "denied")
        self.assertIn("is already denied", self.get("/").get_data(as_text=True))

    def test_expired_request_cannot_be_approved(self):
        approval_id = self.waiting_request()
        self.assertTrue(db.change_approval(approval_id, "waiting", "expired"))   # as the executor does
        self.post(f"/approve/{approval_id}")
        self.assertEqual(self.status(approval_id), "expired")
        self.assertIn("is already expired", self.get("/").get_data(as_text=True))

    def test_message_is_shown_as_printed(self):
        printed = "#1 <b>odd</b> & done.\n  [approved] id=1, note=x"
        with mock.patch.object(web.approvals, "answer", side_effect=lambda *a: print(printed)):
            self.post("/approve/1")
        self.assertIn('<p class="message">#1 &lt;b&gt;odd&lt;/b&gt; &amp; done.\n'
                      '  [approved] id=1, note=x</p>', self.get("/").get_data(as_text=True))

    def test_unknown_request(self):
        self.post("/approve/999")
        self.assertIn("No waiting request #999", self.get("/").get_data(as_text=True))

    # ------------------------------------------------------------ origin, host, GET
    def test_post_with_a_wrong_or_missing_origin_is_refused(self):
        approval_id = self.waiting_request()
        for headers in ({"Origin": "http://evil.example"}, {"Origin": "null"}, {}):
            with self.subTest(headers=headers):
                r = self.post(f"/approve/{approval_id}", headers=headers)
                self.assertEqual(r.status_code, 403)
                self.assertEqual(self.status(approval_id), "waiting")

    def test_localhost_origin_is_allowed(self):
        approval_id = self.waiting_request()
        r = self.client.post(f"/deny/{approval_id}", base_url="http://localhost:8080",
                             headers={"Origin": "http://localhost:8080"})
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.status(approval_id), "denied")

    def test_get_never_changes_anything(self):
        approval_id = self.waiting_request()
        for path in (f"/approve/{approval_id}", f"/deny/{approval_id}", "/", "/part/approvals"):
            with self.subTest(path=path):
                self.get(path)
                self.assertEqual(self.status(approval_id), "waiting")
        self.assertEqual(self.get(f"/approve/{approval_id}").status_code, 405)
        self.assertEqual(db.load_outcomes(), [])

    def test_other_host_names_are_refused(self):
        for base in ("http://evil.example:8080", "http://127.0.0.1:9999", "http://10.10.30.9:8080"):
            with self.subTest(base=base):
                self.assertEqual(self.client.get("/", base_url=base).status_code, 400)

    def test_health(self):
        r = self.get("/health")
        self.assertEqual((r.status_code, r.get_data(as_text=True)), (200, "ok"))

    def test_error_is_short_without_a_traceback(self):
        with mock.patch.object(web.queries, "findings", side_effect=RuntimeError("secret detail")), \
                mock.patch("logging.Logger.exception"):              # keep the test output quiet
            r = self.get("/sensors")
        body = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 500)
        self.assertIn("Something went wrong", body)
        self.assertNotIn("Traceback", body)
        self.assertNotIn("secret detail", body)

    def test_debug_is_off(self):
        self.assertFalse(web.app.debug)


class ImageTest(unittest.TestCase):
    """The Dockerfile copies only named files, and the image has no .env and no keys."""

    def test_dockerfile_copies_only_named_files(self):
        with open(os.path.join(HERE, "Dockerfile")) as f:
            copies = [l.split()[1:-1] for l in f if l.startswith("COPY")]
        for sources in copies:
            for src in sources:
                self.assertNotIn(src, (".", "./", "*", "*.py"))
                self.assertNotRegex(src, r"\.env|keys|\*")

    def test_image_has_no_env_and_no_keys(self):
        image = os.environ.get("WEB_IMAGE", "lab-web:latest")
        if not shutil.which("docker") or subprocess.run(
                ["docker", "image", "inspect", image], capture_output=True).returncode != 0:
            self.skipTest(f"no Docker image {image}")
        find = ("find / -xdev \\( -name '.env' -o -name '*.env' -o -name '*ed25519*' "
                "-o -name 'known_hosts' -o -name 'id_rsa*' -o -name '*.pem' \\) "
                "-not -path '/proc/*' -not -path '/usr/*' -not -path '/etc/ssl/*' 2>/dev/null; "
                "env | cut -d= -f1")
        out = subprocess.run(["docker", "run", "--rm", "--entrypoint", "sh", image, "-c", find],
                             capture_output=True, text=True, timeout=60).stdout
        names = out.split()
        self.assertFalse([n for n in names if n.startswith("/")], names)        # no such file
        self.assertFalse([n for n in names if re.search(r"API_KEY|SSH_KEY", n)], names)
        # and the page's modules import inside the image (no Redis, no key, no .env needed)
        r = subprocess.run(["docker", "run", "--rm", "-e", "DB_PATH=/tmp/t.db", image,
                            "python", "-c", "import app; print('import ok')"],
                           capture_output=True, text=True, timeout=60)
        self.assertIn("import ok", r.stdout, r.stderr[-500:])


if __name__ == "__main__":
    unittest.main()
