"""LIVE tests of the running lab (docker compose up -d). Run on WSL, as root, in the LAB folder:

    agent/.venv/bin/python -m unittest discover -s tests_live -v

Two tests are OFF by default, because their traffic makes the sensors call the LLM:
    LIVE_TRAFFIC=1   also the ping and the nmap decoy scan from Kali
    LIVE_RESTART=1   also the router restart (Suricata restarts, nothing is forwarded for a while)
Every test is skipped when the lab is not running. These tests NEVER approve or deny a request.
What they change, and undo at once:
  - the router blocks the unused addresses 10.10.20.98 / 10.10.20.99 for 5 minutes, then
    unblocks them again (directly over the executor's SSH key: no decision, no trust change)
  - RouterRestartTest restarts lab-router once (Suricata restarts with it)
  - forged Redis messages leave "rejected" / "skipped_seen" rows in the audit log (table actions)
  - Kali opens a few TCP connections (SSH banners): the sensors may write findings about them
"""
import json
import os
import re
import socket
import sqlite3
import subprocess
import time
import unittest
import urllib.error
import urllib.request

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = os.path.join(LAB, "data", "soc.db")
STATE = os.path.join(LAB, "router-state")
BLOCKS = os.path.join(LAB, "router-blocks", "blocks.json")
WEB = "http://127.0.0.1:8080"
AGENTS = ["lab-sensor-alerts", "lab-sensor-http", "lab-sensor-flow", "lab-sensor-dns",
          "lab-sensor-ssh-client1", "lab-sensor-ssh-client2", "lab-sensor-ssh-router",
          "lab-commander", "lab-executor"]
HARDENED = AGENTS + ["lab-web"]
UNUSED_A, UNUSED_B = "10.10.20.99", "10.10.20.98"      # no container uses these addresses
NO_SUCH_APPROVAL = 999999999      # the button tests never name a real request
LIVE_TRAFFIC = os.environ.get("LIVE_TRAFFIC") == "1"   # ping + nmap from Kali (LLM calls follow)
LIVE_RESTART = os.environ.get("LIVE_RESTART") == "1"   # restart lab-router once


def run(*cmd, timeout=60, check=False):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=check)


def dexec(container, *cmd, timeout=60, user=None):
    extra = ["-u", user] if user else []
    return run("docker", "exec", *extra, container, *cmd, timeout=timeout)


def inspect(container):
    return json.loads(run("docker", "inspect", container, check=True).stdout)[0]


def running(container):
    r = run("docker", "inspect", "-f", "{{.State.Running}}", container)
    return r.returncode == 0 and r.stdout.strip() == "true"


def lab_up():
    return all(running(c) for c in ["lab-router", "lab_kali", "lab-redis", "lab-web", *AGENTS])


def query(sql, params=()):
    """Read the real database READ-ONLY (never writes)."""
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    c.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in c.execute(sql, params).fetchall()]
    finally:
        c.close()


def wait_for(check, seconds, step=2):
    """check() until it returns something true, or None after `seconds`."""
    end = time.time() + seconds
    while time.time() < end:
        result = check()
        if result:
            return result
        time.sleep(step)
    return None


def tcp_from(container, host, port, seconds=4):
    """(connected, first bytes) for a TCP connection made INSIDE a container (bash /dev/tcp)."""
    script = (f"exec 3<>/dev/tcp/{host}/{port} || exit 7; "
              f"timeout 2 head -c 40 <&3 || true")
    r = dexec(container, "timeout", str(seconds), "bash", "-c", script, timeout=seconds + 10)
    return r.returncode == 0, r.stdout


def executor_python(code, timeout=60):
    return dexec("lab-executor", "python", "-c", code, timeout=timeout)


def fw(request_words, timeout=60):
    """Send one raw request with the executor's SSH key (bypasses firewall.py's own checks,
    so the router's fw_action must refuse bad ones itself). Returns (returncode, output)."""
    code = ("import subprocess, firewall, sys\n"
            f"r = subprocess.run(firewall.ssh_command(*{request_words!r}), capture_output=True, text=True, timeout=30)\n"
            "print(r.returncode); print((r.stdout + r.stderr).strip())")
    r = executor_python(code, timeout)
    lines = r.stdout.strip().splitlines()
    return (int(lines[0]) if lines else -1), "\n".join(lines[1:]) + r.stderr


def router_sets():
    return run("docker", "exec", "lab-router", "nft", "list", "table", "inet", "lab", check=True).stdout


def block_lists():
    """Only the three block lists (no named counters), without the numbers that change by
    themselves: per-element packet counters and the time left."""
    text = "".join(run("docker", "exec", "lab-router", "nft", "list", "set", "inet", "lab", name,
                       check=True).stdout for name in ("blocked", "blocked_ports", "quarantine"))
    return re.sub(r" counter packets \d+ bytes \d+| expires \S+", "", text)


def latest_actions(after_id):
    return query("SELECT id, event, details_json FROM actions WHERE id > ? ORDER BY id", (after_id,))


def max_id(table):
    return query(f"SELECT COALESCE(MAX(id), 0) AS n FROM {table}")[0]["n"]


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class ContainerHardeningTest(unittest.TestCase):
    def test_all_healthy(self):
        def all_healthy():
            states = {c: inspect(c)["State"].get("Health", {}).get("Status") for c in HARDENED}
            return states if all(s == "healthy" for s in states.values()) else None
        self.assertIsNotNone(wait_for(all_healthy, 90, step=5),
                             {c: inspect(c)["State"].get("Health", {}).get("Status") for c in HARDENED})

    def test_non_root_read_only_no_capabilities(self):
        for c in HARDENED:
            with self.subTest(container=c):
                info = inspect(c)
                self.assertTrue(info["HostConfig"]["ReadonlyRootfs"])
                self.assertEqual(info["HostConfig"]["CapDrop"], ["ALL"])
                self.assertIn("no-new-privileges:true", info["HostConfig"]["SecurityOpt"])
                self.assertFalse(info["HostConfig"]["Privileged"])
                self.assertEqual(dexec(c, "id", "-u").stdout.strip(), "10001")
                status = dexec(c, "cat", "/proc/1/status").stdout
                for field in ("CapEff", "CapPrm", "CapBnd"):
                    self.assertIn(f"{field}:\t0000000000000000", status)
                self.assertIn("NoNewPrivs:\t1", status)

    def test_code_and_root_filesystem_cannot_be_changed(self):
        for c in HARDENED:
            with self.subTest(container=c):
                r = dexec(c, "python", "-c", "open('/app/x.py', 'w')")
                self.assertNotEqual(r.returncode, 0)
                self.assertTrue("Read-only file system" in r.stderr or "Permission denied" in r.stderr, r.stderr)

    def test_no_docker_socket_and_logs_read_only(self):
        for c in HARDENED:
            with self.subTest(container=c):
                for m in inspect(c)["Mounts"]:
                    self.assertNotIn("docker.sock", m["Source"])
                    if "/logs" in m["Source"] or m["Destination"].startswith("/logs"):
                        self.assertFalse(m["RW"], m)
                    if m["Destination"].startswith("/keys") or m["Destination"] == "/router-state":
                        self.assertFalse(m["RW"], m)

    def test_ssh_sensors_open_the_database_read_only(self):
        for c in ("lab-sensor-ssh-client1", "lab-sensor-ssh-client2", "lab-sensor-ssh-router"):
            with self.subTest(container=c):
                data = [m for m in inspect(c)["Mounts"] if m["Destination"] == "/data"]
                self.assertEqual([m["RW"] for m in data], [False])

    def test_keys_only_where_they_belong(self):
        def names(c):
            return {e.split("=", 1)[0] for e in inspect(c)["Config"]["Env"] if e.split("=", 1)[1:] != [""]}
        for c in ("lab-executor", "lab-web"):
            with self.subTest(container=c):
                self.assertFalse({n for n in names(c) if n.endswith("_API_KEY")})
        self.assertTrue({"LLM_API_KEY", "COMMANDER_API_KEY"} <= names("lab-commander"))
        for c in AGENTS + ["lab-web"]:
            with self.subTest(container=c):
                has_key = dexec(c, "test", "-e", "/keys/executor_ed25519").returncode == 0
                self.assertEqual(has_key, c == "lab-executor")

    def test_web_image_has_no_secrets(self):
        r = dexec("lab-web", "find", "/app", "-name", ".env*", "-o", "-name", "*_ed25519*", "-o", "-name", "*.db")
        self.assertEqual(r.stdout.strip(), "")
        self.assertEqual(dexec("lab-web", "test", "-e", "/keys").returncode, 1)

    def test_web_memory_limit_and_port_only_on_this_computer(self):
        info = inspect("lab-web")
        self.assertEqual(info["HostConfig"]["Memory"], 128 * 1024 * 1024)
        for binding in info["HostConfig"]["PortBindings"]["8080/tcp"]:
            self.assertEqual(binding["HostIp"], "127.0.0.1")
        self.assertEqual(inspect("lab-redis")["HostConfig"]["PortBindings"]["6379/tcp"][0]["HostIp"], "127.0.0.1")

    def test_agents_only_on_the_management_network(self):
        for c in HARDENED:
            with self.subTest(container=c):
                nets = inspect(c)["NetworkSettings"]["Networks"]
                self.assertEqual([n["IPAddress"].rsplit(".", 1)[0] for n in nets.values()], ["10.10.30"])
        self.assertEqual(list(inspect("lab-executor")["NetworkSettings"]["Networks"].values())[0]["IPAddress"],
                         "10.10.30.5")


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class NetworkTest(unittest.TestCase):
    """What Kali (the internet) can and cannot reach."""

    def test_forwarded_ssh_ports_reach_the_clients(self):
        for port in (2201, 2202, 22):           # client1, client2, the router's own public sshd
            with self.subTest(port=port):
                ok, banner = tcp_from("lab_kali", "10.10.20.254", port)
                self.assertTrue(ok)
                self.assertTrue(banner.startswith("SSH-2.0-"), banner)

    def test_everything_else_is_closed(self):
        for host, port in (("10.10.20.254", 80), ("10.10.20.254", 2203), ("10.10.10.10", 22),
                           ("10.10.10.10", 80), ("10.10.30.254", 22), ("10.10.30.2", 6379)):
            with self.subTest(target=f"{host}:{port}"):
                self.assertFalse(tcp_from("lab_kali", host, port, seconds=3)[0])

    @unittest.skipUnless(LIVE_TRAFFIC, "ping from Kali: set LIVE_TRAFFIC=1")
    def test_ping_to_the_router_is_dropped(self):
        r = dexec("lab_kali", "ping", "-c", "2", "-W", "1", "10.10.20.254", timeout=20)
        self.assertNotEqual(r.returncode, 0)

    def test_clients_cannot_go_out(self):
        self.assertFalse(tcp_from("lab-client1", "10.10.20.10", 22, seconds=3)[0])

    def test_clients_reach_each_other(self):
        self.assertTrue(tcp_from("lab-client1", "10.10.10.20", 22)[0])

    def test_only_the_executor_reaches_the_routers_management_ssh(self):
        code = ("import socket\ns = socket.socket(); s.settimeout(3)\n"
                "try:\n    s.connect(('10.10.30.254', 22)); print('open')\n"
                "except OSError as e:\n    print('closed', type(e).__name__)")
        self.assertIn("open", dexec("lab-executor", "python", "-c", code).stdout)
        for c in ("lab-commander", "lab-web", "lab-sensor-flow"):
            with self.subTest(container=c):
                self.assertIn("closed", dexec(c, "python", "-c", code, timeout=20).stdout)

    @unittest.skipUnless(LIVE_TRAFFIC, "nmap decoy scan from Kali: set LIVE_TRAFFIC=1")
    def test_spoofed_inside_address_is_dropped_at_the_outside_card(self):
        def spoofed():
            with open(os.path.join(STATE, "counters.json")) as f:
                data = json.load(f)
            return next(i["counter"]["packets"] for i in data["nftables"]
                        if "counter" in i and i["counter"]["name"] == "spoofed_drops")
        before = spoofed()
        # nmap with decoys: some SYNs carry the faked inside source 10.10.10.20
        dexec("lab_kali", "nmap", "-Pn", "-n", "-sS", "-p", "2201", "-D", "10.10.10.20,ME",
              "--max-retries", "0", "10.10.20.254", timeout=60)
        self.assertIsNotNone(wait_for(lambda: spoofed() > before, 30), "spoofed_drops did not grow")


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class RouterSshTest(unittest.TestCase):
    """The executor's SSH key can run ONLY fw_action, which checks every value again."""

    def tearDown(self):
        for words in (("unblock_ip", UNUSED_A), ("unblock_port", UNUSED_A, "2202")):
            fw(words)

    def test_list(self):
        r = executor_python("import firewall; ok, out = firewall.blocked(); print(ok); print(out)")
        self.assertTrue(r.stdout.startswith("True"), r.stdout + r.stderr)
        for name in ("set blocked", "set blocked_ports", "set quarantine"):
            self.assertIn(name, r.stdout)

    def test_block_and_unblock_an_ip(self):
        self.assertEqual(fw(("block_ip", UNUSED_A, "5"))[0], 0)
        self.assertIn(UNUSED_A, router_sets().split("set blocked_ports")[0])
        with open(BLOCKS) as f:
            saved = json.load(f)                                    # saved at once after the change
        self.assertIn(UNUSED_A, [b["ip"] for b in saved["blocked"]])
        exported = wait_for(lambda: UNUSED_A in open(os.path.join(STATE, "blocked.json")).read(), 25)
        self.assertTrue(exported, "router-state/blocked.json did not show the block within 25 s")
        seen = dexec("lab-sensor-flow", "python", "-c",
                     "import time, router_state; time.sleep(1); print(list(router_state.blocked_ips()))")
        self.assertIn(UNUSED_A, seen.stdout)                        # the sensors would skip it now
        self.assertEqual(fw(("unblock_ip", UNUSED_A))[0], 0)
        self.assertNotIn(UNUSED_A, router_sets())

    def test_block_one_port(self):
        self.assertEqual(fw(("block_port", UNUSED_A, "2202", "5"))[0], 0)
        self.assertIn(f"{UNUSED_A} . 2202", router_sets())
        self.assertEqual(fw(("unblock_port", UNUSED_A, "2202"))[0], 0)
        self.assertNotIn(f"{UNUSED_A} . 2202", router_sets())

    def test_router_refuses_what_firewall_py_would_never_send(self):
        before = block_lists()
        for words in (("block_ip", "10.10.20.254", "5"), ("block_ip", "10.10.10.10", "5"),
                      ("block_ip", "10.10.30.5", "5"), ("block_ip", UNUSED_A, "1000"),
                      ("isolate_host", "10.10.10.254", "5"), ("quarantine", "0.0.0.0/0"),
                      ("list;", "id"), ("list", "&&", "id"), ("bash",), ("nft", "flush", "ruleset"),
                      ("block_ip", "$(reboot)", "5"), ("sh", "-c", "id")):
            with self.subTest(request=" ".join(words)):
                code, out = fw(words)
                self.assertEqual(code, 1, out)
                self.assertIn("refused", out)
        self.assertEqual(block_lists(), before)          # the lists only: counters grow with our own SSH

    def test_no_shell_and_no_port_forwarding(self):
        # -tt: a terminal; -W: a connection THROUGH the router; -R: a port opened ON the router.
        # The router must refuse each at once (restrict). Every line: "name returncode output".
        code = ("import subprocess, firewall\n"
                "cmd = firewall.ssh_command('list')\n"
                "i = cmd.index('--')\n"
                "tries = {'tty': ['-tt'], 'stdio': ['-W', '127.0.0.1:22'],\n"
                "         'remote': ['-N', '-R', '9999:127.0.0.1:22', '-o', 'ExitOnForwardFailure=yes']}\n"
                "for name, extra in tries.items():\n"
                "    try:\n"
                "        r = subprocess.run(cmd[:i] + extra + cmd[i:], capture_output=True, text=True, timeout=20)\n"
                "        print(name, r.returncode, repr((r.stdout + r.stderr)[-200:]))\n"
                "    except subprocess.TimeoutExpired:\n"
                "        print(name, 'TIMEOUT', repr(''))")
        r = executor_python(code, timeout=120)
        result = {line.split(" ", 1)[0]: line for line in r.stdout.strip().splitlines()}
        self.assertEqual(sorted(result), ["remote", "stdio", "tty"], r.stdout + r.stderr)
        self.assertIn("PTY allocation request failed", result["tty"])       # no terminal
        self.assertNotIn("set blocked", result["tty"])
        for name in ("stdio", "remote"):                                    # no forwarding
            with self.subTest(forwarding=name):
                self.assertTrue(result[name].split()[1] not in ("0", "TIMEOUT"), result[name])
                self.assertRegex(result[name].lower(), "prohibited|forwarding failed|open failed")

    def test_wrong_host_key_is_refused(self):
        code = ("import subprocess, firewall\n"
                "open('/tmp/kh', 'w').write('10.10.30.254 ssh-ed25519 '\n"
                "    'AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\\n')\n"
                "cmd = [a.replace(firewall.KNOWN_HOSTS, '/tmp/kh') for a in firewall.ssh_command('list')]\n"
                "r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)\n"
                "print(r.returncode, (r.stdout + r.stderr)[-300:])")
        out = executor_python(code).stdout
        self.assertFalse(out.startswith("0 "), out)
        self.assertIn("host key", out.lower())


@unittest.skipUnless(LIVE_RESTART, "restarts lab-router: set LIVE_RESTART=1")
@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class RouterRestartTest(unittest.TestCase):
    def test_blocks_survive_a_restart_with_the_remaining_time(self):
        self.assertEqual(fw(("block_ip", UNUSED_B, "5"))[0], 0)
        self.addCleanup(fw, ("unblock_ip", UNUSED_B))
        started = time.time()
        run("docker", "restart", "-t", "20", "lab-router", timeout=120, check=True)
        logs = wait_for(lambda: (lambda t: t if "State export started" in t else None)(
            run("docker", "logs", "--since", f"{int(started)}", "lab-router").stdout), 60)
        self.assertIsNotNone(logs, "the router did not start again")
        restored = re.search(r"Saved blocks restored: (\d+)\.", logs)
        self.assertTrue(restored, logs[-500:])
        self.assertGreaterEqual(int(restored.group(1)), 1)
        text = router_sets()
        self.assertIn(UNUSED_B, text)
        line = next(line for line in text.splitlines() if UNUSED_B in line)
        self.assertIn("timeout", line)                              # still expires
        self.assertNotIn("timeout 5m ", line)                       # with the time LEFT, not 5 min again
        self.assertIsNotNone(wait_for(lambda: executor_python(
            "import firewall; print(firewall.blocked()[0])").stdout.strip() == "True", 60),
            "the executor cannot reach the router after the restart")


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class WebLiveTest(unittest.TestCase):
    def get(self, path, method="GET", headers=None, data=None):
        req = urllib.request.Request(WEB + path, method=method, headers=headers or {}, data=data)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers), r.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read().decode()

    def approvals_state(self):
        return query("SELECT id, status, decided_at FROM approvals ORDER BY id")

    def test_health_and_pages(self):
        self.assertEqual(self.get("/health")[0:3:2], (200, "ok"))
        for path in ("/", "/sensors", "/commander", "/executor", "/part/approvals", "/part/sensors",
                     "/sensors?sensor=flow"):
            with self.subTest(path=path):
                self.assertEqual(self.get(path)[0], 200)

    def test_security_headers(self):
        _, headers, _ = self.get("/")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Referrer-Policy"], "same-origin")
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        # debug off: an error page has no Werkzeug debugger and no traceback
        status, _, body = self.get("/part/no-such-page")
        self.assertEqual(status, 404)
        for word in ("Werkzeug Debugger", "Traceback", "__debugger__", "console"):
            self.assertNotIn(word, body)

    def test_waiting_count_header_matches_the_database(self):
        status, headers, _ = self.get("/part/approvals")
        n = query("SELECT COUNT(*) AS n FROM approvals WHERE status='waiting'")[0]["n"]
        self.assertEqual((status, int(headers["X-Waiting"])), (200, n))

    def test_foreign_host_names_are_refused(self):
        for host in ("evil.example", "127.0.0.1", "10.10.30.200:8080", "localhost:8080.evil.example"):
            with self.subTest(host=host):
                self.assertEqual(self.get("/", headers={"Host": host})[0], 400)

    def test_buttons_without_the_right_origin_change_nothing(self):
        """NEVER a real answer: only requests the page must refuse before answer() runs."""
        before = self.approvals_state()
        target = NO_SUCH_APPROVAL                    # even a broken check cannot answer a real one
        for headers in ({}, {"Origin": "http://evil.example"}, {"Origin": "null"},
                        {"Origin": "http://127.0.0.1:8081"}, {"Referer": WEB + "/"}):
            for verb in ("approve", "deny"):
                with self.subTest(verb=verb, headers=headers):
                    self.assertEqual(self.get(f"/{verb}/{target}", "POST", headers, b"")[0], 403)
        for verb in ("approve", "deny"):
            self.assertEqual(self.get(f"/{verb}/{target}")[0], 405)          # GET never answers
        self.assertEqual(self.approvals_state(), before)

    def test_unknown_paths(self):
        for path in ("/part/../../etc/passwd", "/part/base", "/static/../app.py", "/approve/abc"):
            with self.subTest(path=path):
                status, _, body = self.get(path)
                self.assertIn(status, (404, 405))
                self.assertNotIn("Traceback", body)

    def test_an_idle_connection_does_not_block_the_page(self):
        idle = socket.create_connection(("127.0.0.1", 8080))
        self.addCleanup(idle.close)
        started = time.time()
        self.assertEqual(self.get("/health")[0], 200)
        self.assertLess(time.time() - started, 6)

    def test_big_body_is_refused(self):
        status, _, _ = self.get(f"/approve/{NO_SUCH_APPROVAL}", "POST", {"Origin": "http://evil.example"}, b"x" * 20000)
        self.assertIn(status, (403, 413))
        self.assertEqual(self.get("/health")[0], 200)


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class ForgedMessagesTest(unittest.TestCase):
    """Anyone on mgmt-net (or this computer) can write to Redis: the executor and the
    commander must treat every message as untrusted."""

    @classmethod
    def setUpClass(cls):
        import redis
        cls.r = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True, socket_timeout=10)

    def send_decision(self, fields):
        start = max_id("actions")
        self.r.xadd("decisions", fields)
        rows = wait_for(lambda: latest_actions(start), 30, step=1)
        self.assertTrue(rows, "the executor wrote nothing to the audit log")
        return rows

    def test_unknown_decision_id(self):
        rows = self.send_decision({"data": json.dumps({"decision_id": 987654321})})
        self.assertEqual(rows[0]["event"], "rejected")
        self.assertIn("unknown decision", rows[0]["details_json"])

    def test_old_decision_id_with_a_forged_action_is_only_seen_again(self):
        old = query("SELECT decision_id FROM handled_decisions ORDER BY decision_id LIMIT 1")
        if not old:
            self.skipTest("no handled decision in the database yet")
        before = router_sets()
        rows = self.send_decision({"data": json.dumps({"decision_id": old[0]["decision_id"],
                                                       "action": "quarantine_network",
                                                       "target_ip": "10.10.10.10"})})
        self.assertEqual(rows[0]["event"], "skipped_seen")
        self.assertEqual(router_sets(), before)

    def test_malformed_messages_never_stop_the_executor(self):
        start = max_id("actions")
        for fields in ({"data": "not json"}, {"other": "x"}, {"data": "[1,2]"},
                       {"data": json.dumps({"decision_id": "1; DROP TABLE decisions"})},
                       {"data": json.dumps({"decision_id": True})}):
            self.r.xadd("decisions", fields)
        rows = wait_for(lambda: [r for r in latest_actions(start) if r["event"] == "rejected"] or None, 30)
        self.assertTrue(rows)
        time.sleep(3)
        self.assertTrue(running("lab-executor"))
        self.assertEqual(run("docker", "inspect", "-f", "{{.RestartCount}}", "lab-executor").stdout.strip(), "0")
        self.assertTrue(query("SELECT COUNT(*) AS n FROM decisions")[0]["n"] >= 0)   # table still there

    def test_invalid_findings_are_not_stored_by_the_commander(self):
        before = max_id("findings")
        started = time.time()
        bad = {"title": "x" * 300, "attack_type": "port_scan", "severity": "high", "confidence": 2,
               "src_ip": "10.10.20.10; rm -rf /", "evidence": "e", "suggested_action": "nuke"}
        self.r.xadd("findings", {"data": json.dumps(bad)})
        self.r.xadd("findings", {"data": "{not json"})
        logs = wait_for(lambda: (lambda t: t if "skipped invalid finding" in t else None)(
            run("docker", "logs", "--since", f"{int(started)}", "lab-commander").stdout), 20, step=1)
        self.assertIsNotNone(logs, "the commander did not log the invalid finding")
        self.assertEqual(query("SELECT COUNT(*) AS n FROM findings WHERE id > ? AND title LIKE 'xxxx%'",
                               (before,))[0]["n"], 0)


if __name__ == "__main__":
    unittest.main()
