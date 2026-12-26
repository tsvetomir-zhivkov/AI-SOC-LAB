"""LIVE review tests (2026-12-23) of the running lab: what test_lab_live.py does not check.
Run on WSL, as root, in the LAB folder:

    agent/.venv/bin/python -m unittest tests_live.test_review_live -v       (or discover -s tests_live)

By default NO test here makes the sensors call the LLM, and none writes to data/soc.db:
  - the database as the programs use it IN their containers (the SSH sensors read-only)
  - the commander's tools, llm_cost.py, approvals.py list/trust and db.py stats in their containers
  - firewall.py's reading of the REAL router output (is_blocked, is_port_blocked, ...)
  - the router's nft table, counters and Suricata settings against docs/ARCHITECTURE.md
  - Redis itself (database 15 only, removed again): the shared LLM limit and the executor's
    consumer group behave like the fakes in the unit tests
  - rules that must hold for every row of the real database (read-only)
  - no request is left "waiting" after 5 minutes (the executor expires it)

LIVE_E2E=1 adds ONE real attack from Kali (about 10-20 LLM calls): ping, an nmap decoy scan with
the faked source 10.10.10.20, and hydra against client1 (the 9th password is right). It checks
every step up to the approval request, and that nothing is blocked without a human. It NEVER
approves or denies; the request expires by itself after 5 minutes (also checked).
What it leaves: findings, decisions, approvals (expired) and audit rows from that attack.
"""
import datetime
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))      # the helpers of test_lab_live.py
from test_lab_live import (AGENTS, DB, LAB, STATE, UNUSED_A, WEB, dexec, executor_python, fw,
                           inspect, lab_up, query, router_sets, run, wait_for)

LIVE_E2E = os.environ.get("LIVE_E2E") == "1"
APPROVAL_TIMEOUT = 5 * 60
ATTACKER, CLIENT2 = "10.10.20.10", "10.10.10.20"
COUNTERS = ("dnat_client1", "dnat_client2", "blocked_drops", "fwd_dnat_new", "fwd_out_to_in_drop",
            "fwd_other_drop", "input_drop", "spoofed_drops", "port_block_drops", "quarantine_drops",
            "ssh_mgmt_accept", "ssh_public_accept")


def py(container, code, timeout=60):
    """Run Python in a container; (returncode, stdout, stderr)."""
    r = dexec(container, "python", "-c", code, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


def iso_ago(seconds):
    return (datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(seconds=seconds)).isoformat(timespec="seconds")


def counters():
    with open(os.path.join(STATE, "counters.json")) as f:
        data = json.load(f)
    return {i["counter"]["name"]: i["counter"]["packets"] for i in data["nftables"] if "counter" in i}


def web_get(path):
    with urllib.request.urlopen(WEB + path, timeout=10) as r:
        return r.status, r.read().decode()


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class InContainerTest(unittest.TestCase):
    """The programs' own code, run in their own containers, on the real files."""

    def test_ssh_sensors_can_read_the_database_read_only(self):
        """failed_before needs the database; a WAL database on a read-only mount must still open."""
        code = ("import db, auth_sensor, time\n"
                "print(db.READ_ONLY)\n"
                "print(db.ssh_failed_since('10.10.20.10', '2000-01-01'))\n"
                "print(auth_sensor.failed_before_db('10.10.20.10', time.time()))")
        expected = query("SELECT COALESCE(SUM(failed_logins), 0) AS n FROM findings "
                         "WHERE source = 'ssh' AND src_ip = '10.10.20.10'")[0]["n"]
        for c in ("lab-sensor-ssh-client1", "lab-sensor-ssh-client2", "lab-sensor-ssh-router"):
            with self.subTest(container=c):
                code_, out, err = py(c, code)
                self.assertEqual(code_, 0, err)
                read_only, total, recent = out.split()
                self.assertEqual(read_only, "True")
                self.assertGreaterEqual(int(total), expected)      # new findings may arrive meanwhile
                self.assertNotEqual(recent, "None", "the sensor would fall back to its own memory")

    def test_commander_tools_on_the_real_logs(self):
        code = ("import json, time, tools\n"
                "t = time.time(); ev = tools.recent_events('10.10.20.10', 50); t = time.time() - t\n"
                "auth = {h: tools.auth_events('10.10.20.10', h, 5) for h in tools.SSH_HOSTS}\n"
                "hist = tools.ip_history('10.10.20.10')\n"
                "print(json.dumps({'n': len(ev), 'seconds': t, 'types': sorted({e['type'] for e in ev}),\n"
                "                  'auth': {h: type(v).__name__ for h, v in auth.items()},\n"
                "                  'hist_len': len(json.dumps(hist, default=str)),\n"
                "                  'hist_profile': hist['profile'] is not None}))")
        code_, out, err = py("lab-commander", code, timeout=90)
        self.assertEqual(code_, 0, err)
        r = json.loads(out)
        self.assertGreater(r["n"], 0, "no eve.json events for the attacker")
        self.assertLessEqual(r["n"], 50)
        self.assertLess(r["seconds"], 15, "recent_events is too slow for a tool step")
        self.assertEqual(r["auth"], {"client1": "list", "client2": "list", "router": "list"})
        self.assertTrue(r["hist_profile"])
        self.assertLessEqual(r["hist_len"], 3200)

    def test_tools_refuse_paths_and_bad_ips_in_the_container(self):
        code = ("import tools, json\n"
                "out = []\n"
                "for f, a in ((tools.auth_events, ('10.10.20.10', '../../etc')),\n"
                "             (tools.auth_events, ('10.10.20.10', '/etc/passwd'))):\n"
                "    out.append(f(*a))\n"
                "for a in (('/etc/passwd',), ('10.10.20.10; id',)):\n"
                "    try:\n"
                "        tools.recent_events(*a); out.append('ran')\n"
                "    except ValueError:\n"
                "        out.append('refused')\n"
                "print(json.dumps(out))")
        code_, out, err = py("lab-commander", code)
        self.assertEqual(code_, 0, err)
        r = json.loads(out)
        self.assertIn("unknown host", r[0]["error"])
        self.assertIn("unknown host", r[1]["error"])
        self.assertEqual(r[2:], ["refused", "refused"])

    def test_cost_report_runs(self):
        r = dexec("lab-commander", "python", "LLM/llm_cost.py", "120")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("calls", r.stdout)

    def test_approvals_list_and_trust_read_only(self):
        r = dexec("lab-executor", "python", "administrator/approvals.py", "list")
        self.assertEqual(r.returncode, 0, r.stderr)
        for row in query("SELECT id FROM approvals WHERE status = 'waiting'"):
            self.assertIn(f"#{row['id']} ", r.stdout)
        r = dexec("lab-executor", "python", "administrator/approvals.py", "trust")
        self.assertEqual(r.returncode, 0, r.stderr)
        for row in query("SELECT category, COUNT(*) AS n FROM outcomes GROUP BY category"):
            line = next((x for x in r.stdout.splitlines() if x.startswith(row["category"])), "")
            with self.subTest(category=row["category"]):
                self.assertTrue(line, r.stdout)
                if row["n"] < 10:                                   # trust needs 10 answers
                    self.assertIn("asks you", line)

    def test_db_stats_match_the_file(self):
        r = dexec("lab-commander", "python", "DB/db.py", "stats")
        self.assertEqual(r.returncode, 0, r.stderr)
        stats = dict(re.findall(r"^\s+(\w+)\s+(\d+)$", r.stdout, re.M))
        self.assertEqual(int(stats["lessons"]), query("SELECT COUNT(*) AS n FROM lessons")[0]["n"])
        self.assertEqual(int(stats["outcomes"]), query("SELECT COUNT(*) AS n FROM outcomes")[0]["n"])

    def test_one_image_for_all_agents(self):
        images = {c: inspect(c)["Config"]["Image"] for c in AGENTS}
        self.assertEqual(set(images.values()), {"lab-agents:latest"}, images)
        self.assertEqual(inspect("lab-web")["Config"]["Image"], "lab-web:latest")


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class FirewallReadsTheRealRouterTest(unittest.TestCase):
    """The executor's duplicate check parses the router's 'list' output: test it on the real one."""

    def tearDown(self):
        fw(("unblock_ip", UNUSED_A))
        fw(("unblock_port", UNUSED_A, "2201"))

    def check(self):
        code = ("import firewall\n"
                f"print(firewall.is_blocked('{UNUSED_A}'), firewall.is_blocked('10.10.20.9'),\n"
                f"      firewall.is_port_blocked('{UNUSED_A}', 2201), firewall.is_port_blocked('{UNUSED_A}', 2202),\n"
                "      firewall.is_quarantined())")
        code_, out, err = py("lab-executor", code)
        self.assertEqual(code_, 0, err)
        return out.split()

    def test_ip_and_port_blocks_are_seen_exactly(self):
        self.assertEqual(self.check(), ["False", "False", "False", "False", "False"])
        self.assertEqual(fw(("block_ip", UNUSED_A, "5"))[0], 0)
        self.assertEqual(self.check(), ["True", "False", "False", "False", "False"])
        self.assertEqual(fw(("unblock_ip", UNUSED_A))[0], 0)
        self.assertEqual(fw(("block_port", UNUSED_A, "2201", "5"))[0], 0)
        self.assertEqual(self.check(), ["False", "False", "True", "False", "False"])

    def test_executor_skips_a_decision_on_an_ip_the_router_already_blocks(self):
        """already_handled() on the real router (no decision is stored: the function is called alone)."""
        self.assertEqual(fw(("block_ip", UNUSED_A, "5"))[0], 0)
        code_, out, err = py("lab-executor", "import executor\n"
                                             f"print(executor.already_handled('block_ip', '{UNUSED_A}'))")
        self.assertEqual(code_, 0, err)
        self.assertIn("already blocked", out)


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class RouterMatchesTheDocsTest(unittest.TestCase):
    def test_chains_hooks_priorities_and_policies(self):
        text = run("docker", "exec", "lab-router", "nft", "list", "table", "inet", "lab", check=True).stdout
        for chain, line in (("antispoof", "type filter hook prerouting priority raw; policy accept;"),
                            ("port_blocks", "type filter hook prerouting priority mangle; policy accept;"),  # mangle = -150
                            ("prerouting", "type nat hook prerouting priority dstnat; policy accept;"),
                            ("forward", "type filter hook forward priority filter; policy drop;"),
                            ("input", "type filter hook input priority filter; policy drop;")):
            with self.subTest(chain=chain):
                body = re.search(rf"chain {chain} {{(.*?)\n\t}}", text, re.S).group(1)
                self.assertIn(line, body)
        forward = re.search(r"chain forward \{(.*?)\n\t\}", text, re.S).group(1)
        order = [forward.find(x) for x in ("@blocked", "@quarantine", "established,related", "ct status dnat",
                                           'name "fwd_out_to_in_drop"')]
        self.assertEqual(order, sorted(order), "forward rules are not in the documented order")
        self.assertNotIn(-1, order)

    def test_all_named_counters_are_exported_and_fresh(self):
        age = time.time() - os.path.getmtime(os.path.join(STATE, "counters.json"))
        self.assertLess(age, 30, "the state export stopped")
        self.assertEqual(set(counters()), set(COUNTERS))
        for name in ("blocked.json", "blocked_ports.json"):
            self.assertLess(time.time() - os.path.getmtime(os.path.join(STATE, name)), 30)

    def test_suricata_home_net_and_both_cards(self):
        conf = dexec("lab-router", "grep", "-E", r"^\s*HOME_NET:", "/etc/suricata/suricata.yaml").stdout
        self.assertIn('"[10.10.10.0/24,10.10.20.254]"', conf)
        cmd = dexec("lab-router", "sh", "-c", "tr '\\0' ' ' < /proc/$(pidof suricata)/cmdline").stdout
        self.assertIn("-i eth0", cmd)
        self.assertIn("-i eth2", cmd)

    def test_management_sshd_only_on_the_management_address(self):
        out = dexec("lab-router", "sh", "-c", "cat /proc/net/tcp").stdout
        listening = {line.split()[1] for line in out.splitlines()[1:] if line.split()[3] == "0A"}
        # 10.10.30.254:22 and 10.10.20.254:22 in /proc/net/tcp's little-endian hex; nothing on 0.0.0.0:22
        self.assertEqual({a for a in listening if a.endswith(":0016")}, {"FE1E0A0A:0016", "FE140A0A:0016"})


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class RealRedisTest(unittest.TestCase):
    """The unit tests use a fake Redis. Here the same code runs on the REAL Redis (database 15,
    so the lab's own counters and streams in database 0 are never touched)."""

    @classmethod
    def setUpClass(cls):
        import redis
        cls.r = redis.Redis(host="127.0.0.1", port=6379, db=15, decode_responses=True, socket_timeout=10)

    def setUp(self):
        self.assertEqual(self.r.dbsize(), 0, "database 15 is not empty: not ours, nothing is changed")
        self.addCleanup(self.r.flushdb)

    def test_shared_llm_limit_counts_and_pauses(self):
        code = ("import os, sys\n"
                f"sys.path[:0] = {[os.path.join(LAB, 'agent', d) for d in ('', 'LLM', 'DB')]!r}\n"
                "os.environ.update(LLM_MAX_PER_MINUTE='10', LLM_MAX_PER_DAY='1000', LLM_COMMANDER_SAME_PROJECT='1',\n"
                "                  LLM_SHARE_HIGH='0.8', LLM_SHARE_LOW='0.5')\n"
                "import redis, llm_limit\n"
                "c = redis.Redis(host='127.0.0.1', port=6379, db=15, decode_responses=True)\n"
                "now = 1_800_000_000\n"
                "low = [llm_limit.try_acquire('flow', now=now, client=c)[0] for _ in range(7)]\n"
                "high = [llm_limit.try_acquire('ssh-client1', now=now, client=c)[0] for _ in range(4)]\n"
                "boss = [llm_limit.try_acquire('commander', now=now, client=c)[0] for _ in range(4)]\n"
                "print(low.count(True), high.count(True), boss.count(True))\n"
                "llm_limit.pause('flow', 30, client=c)\n"
                "print(llm_limit.try_acquire('commander', client=c))\n"
                "print(0 < c.ttl('llm_limit:shared:pause') <= 30)")
        r = run(os.path.join(LAB, "agent", ".venv", "bin", "python"), "-c", code, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        counts, paused, ttl = r.stdout.strip().splitlines()
        # 10 per minute: low priority stops at 5, ssh at 8, the commander gets the last 2
        self.assertEqual(counts.split(), ["5", "3", "2"])
        self.assertIn("False", paused)
        self.assertEqual(ttl, "True")

    def test_consumer_group_redelivers_what_was_never_acked(self):
        """A message read but not acked (the executor crashed) comes back after a restart."""
        code = ("import sys\n"
                f"sys.path[:0] = {[os.path.join(LAB, 'agent', d) for d in ('', 'DB')]!r}\n"
                "import redis, redis_bus\n"
                "c = redis.Redis(host='127.0.0.1', port=6379, db=15, decode_responses=True)\n"
                "redis_bus.ensure_group('review_decisions', 'executor', c)\n"
                "for n in (1, 2, 3):\n"
                "    c.xadd('review_decisions', {'data': '{\"decision_id\": %d}' % n})\n"
                "c.xadd('review_decisions', {'data': 'not json'})\n"
                "def first(k):\n"
                "    got = []\n"
                "    for item in redis_bus.listen_group('review_decisions', 'executor', 'e1', block_ms=200, client=c):\n"
                "        if item is None:\n"
                "            break\n"
                "        got.append(item)\n"
                "        if len(got) == k:\n"
                "            break\n"
                "    return got\n"
                "a = first(1)\n"                                   # read 1, crash before ack
                "b = first(10)\n"                                  # restart: 1 again, then 2, 3
                "for mid, _ in b:\n"
                "    redis_bus.ack('review_decisions', 'executor', mid, c)\n"
                "print([d['decision_id'] for _, d in a], [d['decision_id'] for _, d in b])\n"
                "print(c.xpending('review_decisions', 'executor')['pending'])")
        r = run(os.path.join(LAB, "agent", ".venv", "bin", "python"), "-c", code, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.strip().splitlines()
        self.assertEqual(lines[-2], "[1] [1, 2, 3]")
        self.assertEqual(lines[-1], "0")                     # malformed one acked, the rest acked


@unittest.skipUnless(os.path.exists(DB), "no data/soc.db")
class DatabaseRulesTest(unittest.TestCase):
    """Rules that must hold for EVERY row of the real database (read-only)."""

    def test_links_point_to_existing_rows(self):
        for sql in ("SELECT COUNT(*) AS n FROM decision_findings df LEFT JOIN findings f ON f.id = df.finding_id WHERE f.id IS NULL",
                    "SELECT COUNT(*) AS n FROM decision_findings df LEFT JOIN decisions d ON d.id = df.decision_id WHERE d.id IS NULL",
                    "SELECT COUNT(*) AS n FROM approvals a LEFT JOIN decisions d ON d.id = a.decision_id WHERE a.decision_id IS NOT NULL AND d.id IS NULL",
                    "SELECT COUNT(*) AS n FROM handled_decisions h LEFT JOIN decisions d ON d.id = h.decision_id WHERE d.id IS NULL"):
            with self.subTest(sql=sql[:60]):
                self.assertEqual(query(sql)[0]["n"], 0)

    def test_every_decision_older_than_a_minute_was_handled_once(self):
        rows = query("SELECT d.id FROM decisions d LEFT JOIN handled_decisions h ON h.decision_id = d.id "
                     "WHERE h.decision_id IS NULL AND d.created_at < ?", (iso_ago(60),))
        self.assertEqual(rows, [], "the executor never handled these decisions")

    def test_executed_actions_stay_inside_the_hard_limits(self):
        import ipaddress
        for row in query("SELECT action, target, port FROM approvals WHERE status IN ('executed', 'executing', 'approved')"):
            with self.subTest(row=row):
                if row["action"] in ("block_ip", "block_port"):
                    self.assertIn(ipaddress.ip_address(row["target"]), ipaddress.ip_network("10.10.20.0/24"))
                    self.assertNotIn(row["target"], ("10.10.20.1", "10.10.20.254"))
                elif row["action"] == "isolate_host":
                    self.assertIn(row["target"], ("10.10.10.10", "10.10.10.20"))
                else:
                    self.assertEqual((row["action"], row["target"]), ("quarantine_network", "10.10.10.0/24"))
                self.assertEqual(row["port"] is not None, row["action"] == "block_port")

    def test_minutes_inside_5_to_240(self):
        bad = query("SELECT id, minutes FROM approvals WHERE action != 'quarantine_network' AND (minutes < 5 OR minutes > 240) "
                    "UNION ALL SELECT id, minutes FROM auto_actions WHERE minutes < 5 OR minutes > 240")
        self.assertEqual(bad, [])

    def test_every_approval_request_in_the_audit_log_has_its_row(self):
        ids = {r["approval_id"] for r in query("SELECT approval_id FROM actions WHERE event = 'approval_requested'")}
        have = {r["id"] for r in query("SELECT id FROM approvals")}
        self.assertEqual(ids - have, set())

    def test_every_answer_wrote_one_outcome_except_test_decisions(self):
        rows = query("""SELECT a.id, d.model, (SELECT COUNT(*) FROM outcomes o WHERE o.approval_id = a.id) AS n
                        FROM approvals a LEFT JOIN decisions d ON d.id = a.decision_id
                        WHERE a.status IN ('approved', 'denied', 'executing', 'executed', 'execution_failed')""")
        for row in rows:
            with self.subTest(approval=row["id"]):
                self.assertEqual(row["n"], 0 if row["model"] == "test-script" else 1)

    def test_spoofed_findings_never_grounded_an_executed_action(self):
        rows = query("""SELECT a.id, a.target FROM approvals a
                        WHERE a.status IN ('executed', 'approved', 'executing') AND a.action != 'quarantine_network'
                          AND NOT EXISTS (SELECT 1 FROM decision_findings df JOIN findings f ON f.id = df.finding_id
                                          WHERE df.decision_id = a.decision_id AND COALESCE(f.spoofed, 0) = 0
                                            AND (f.src_ip = a.target OR f.dst_ip = a.target))""")
        self.assertEqual(rows, [])


@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class ExpiryTest(unittest.TestCase):
    def test_nothing_waits_longer_than_5_minutes(self):
        """The executor runs check_pending every few seconds (30 s margin)."""
        old = query("SELECT id, created_at FROM approvals WHERE status = 'waiting' AND created_at < ?",
                    (iso_ago(APPROVAL_TIMEOUT + 30),))
        self.assertEqual(old, [])
        stuck = query("SELECT id FROM approvals WHERE status = 'executing' AND COALESCE(done_at, created_at) < ?",
                      (iso_ago(150),))
        self.assertEqual(stuck, [])

    def test_web_page_shows_every_waiting_request(self):
        status, html = web_get("/part/approvals")
        self.assertEqual(status, 200)
        for row in query("SELECT id FROM approvals WHERE status = 'waiting'"):
            self.assertIn(f'action="/approve/{row["id"]}"', html)
            self.assertIn(f'action="/deny/{row["id"]}"', html)


@unittest.skipUnless(LIVE_E2E, "a real attack from Kali with LLM calls: set LIVE_E2E=1")
@unittest.skipUnless(lab_up(), "the lab is not running (docker compose up -d)")
class EndToEndAttackTest(unittest.TestCase):
    """ONE real attack, every step checked. Never approves or denies anything."""

    @classmethod
    def setUpClass(cls):
        busy = query("SELECT id FROM approvals WHERE status IN ('waiting', 'approved', 'executing') AND target = ?",
                     (ATTACKER,))
        if busy:
            raise unittest.SkipTest(f"a request for {ATTACKER} is still open {busy}: wait until it expires")
        cls.start = iso_ago(2)
        cls.ids = {t: query(f"SELECT COALESCE(MAX(id), 0) AS n FROM {t}")[0]["n"]
                   for t in ("findings", "decisions", "approvals", "actions", "auto_actions")}
        cls.counters = counters()
        cls.sets_before = router_sets()
        cls.ping = dexec("lab_kali", "ping", "-c", "2", "-W", "1", "10.10.20.254", timeout=20)
        cls.nmap = dexec("lab_kali", "nmap", "-Pn", "-n", "-sS", "-p", "2201", "-D", f"{CLIENT2},ME",
                         "--max-retries", "0", "10.10.20.254", timeout=60)
        cls.hydra = dexec("lab_kali", "hydra", "-l", "lab", "-P", "/root/passwords.txt", "-t", "4", "-f", "-I",
                          "ssh://10.10.20.254:2201", timeout=180)
        cls.attack_done = time.time()

    def new(self, table, where="1=1", params=()):
        return query(f"SELECT * FROM {table} WHERE id > ? AND {where} ORDER BY id", (self.ids[table], *params))

    def ssh_finding(self):
        rows = wait_for(lambda: self.new("findings", "sensor = 'ssh-client1' AND src_ip = ?", (ATTACKER,)), 90)
        self.assertTrue(rows, "no ssh-client1 finding about the attacker within 90 s")
        return rows

    def decision(self):
        f = self.ssh_finding()[0]
        rows = wait_for(lambda: query("""SELECT d.* FROM decisions d JOIN decision_findings df ON df.decision_id = d.id
                                         WHERE df.finding_id = ?""", (f["id"],)), 180, step=3)
        self.assertTrue(rows, "the commander made no decision on the ssh finding within 180 s")
        return rows[0]

    def executor_event(self, decision_id):
        def look():
            # approval_requested names the approval (approval_id), the other events the decision
            asked = {r["id"] for r in query("SELECT id FROM approvals WHERE decision_id = ?", (decision_id,))}
            return [r for r in self.new("actions")
                    if json.loads(r["details_json"] or "{}").get("decision_id") == decision_id
                    or (r["approval_id"] in asked and r["event"] == "approval_requested")]
        rows = wait_for(look, 30)
        self.assertTrue(rows, f"the executor wrote nothing about decision #{decision_id}")
        return rows

    def test_1_the_attack_itself(self):
        self.assertNotEqual(self.ping.returncode, 0, "ping to the router must be dropped")
        self.assertIn("1 valid password found", self.hydra.stdout, self.hydra.stdout[-500:])
        grown = wait_for(lambda: counters()["spoofed_drops"] > self.counters["spoofed_drops"], 30)
        self.assertTrue(grown, "the faked 10.10.10.20 packets were not dropped at the outside card")
        self.assertGreater(counters()["dnat_client1"], self.counters["dnat_client1"])

    def test_2_ssh_sensor_reports_the_guessed_password(self):
        f = self.ssh_finding()[0]
        self.assertEqual((f["host"], f["source"], f["dst_port"], f["spoofed"]), ("client1", "ssh", 22, 0))
        self.assertGreaterEqual(f["failed_logins"], 1)
        print(f"\n    ssh finding #{f['id']}: [{f['severity']}] {f['title']} "
              f"(failed {f['failed_logins']}, count {f['count']})")
        self.assertIn(f["severity"], ("high", "critical"), "a guessed password is at least high")

    def test_3_commander_decides_on_the_attacker(self):
        d = self.decision()
        print(f"\n    decision #{d['id']}: {d['action']} {d['target_ip']} port={d['port']} "
              f"risk={d['risk']} needs_human={d['needs_human']}: {d['incident']}")
        self.assertIn(d["risk"], ("high", "critical"))
        if d["action"] in ("block_ip", "block_port"):
            self.assertEqual(d["target_ip"], ATTACKER)
        self.assertNotEqual(d["target_ip"], CLIENT2, "the faked decoy source must never be the target")

    def test_4_executor_asks_the_human_and_changes_nothing(self):
        d = self.decision()
        events = [r["event"] for r in self.executor_event(d["id"])]
        print(f"\n    executor on decision #{d['id']}: {events}")
        self.assertNotIn("acted_alone", events)
        if d["action"] in ("block_ip", "block_port", "isolate_host", "quarantine_network"):
            self.assertIn(events[0], ("approval_requested", "skipped_duplicate"))
        self.assertEqual(self.new("auto_actions"), [])
        self.assertEqual(router_sets().count(ATTACKER), self.sets_before.count(ATTACKER),
                         "the router changed without a human")

    def test_5_the_request_is_on_the_web_page(self):
        d = self.decision()
        self.executor_event(d["id"])
        rows = self.new("approvals", "decision_id = ? AND status = 'waiting'", (d["id"],))
        if not rows:
            self.skipTest("no waiting request for this decision (none needed, or already expired)")
        status, html = web_get("/part/approvals")
        self.assertEqual(status, 200)
        self.assertIn(f'action="/approve/{rows[0]["id"]}"', html)

    def test_6_faked_source_only_in_spoofed_findings(self):
        time.sleep(max(0, self.attack_done + 150 - time.time()))      # flow events come 1-2 min late
        rows = self.new("findings", "src_ip = ?", (CLIENT2,))
        print(f"\n    findings about the faked {CLIENT2}: {len(rows)} "
              f"{[(r['sensor'], r['spoofed'], r['title']) for r in rows]}")
        for r in rows:
            if "eth2" in (r["in_iface"] or ""):
                self.assertEqual(r["spoofed"], 1, r)
        self.assertEqual(self.new("approvals", "target = ?", (CLIENT2,)), [])

    def test_7_unanswered_request_expires_and_nothing_is_blocked(self):
        d = self.decision()
        self.executor_event(d["id"])
        rows = self.new("approvals", "decision_id = ?", (d["id"],))
        if not rows:
            self.skipTest("no request was made for this decision")
        created = datetime.datetime.fromisoformat(rows[0]["created_at"]).timestamp()
        time.sleep(max(0, created + APPROVAL_TIMEOUT + 20 - time.time()))
        [row] = query("SELECT status FROM approvals WHERE id = ?", (rows[0]["id"],))
        self.assertEqual(row["status"], "expired")
        self.assertEqual(router_sets().count(ATTACKER), self.sets_before.count(ATTACKER))
        self.assertEqual(query("SELECT COUNT(*) AS n FROM outcomes WHERE approval_id = ?", (rows[0]["id"],))[0]["n"], 0,
                         "an expired request must teach the trust nothing")


if __name__ == "__main__":
    unittest.main()
