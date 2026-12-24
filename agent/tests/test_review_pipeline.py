"""Review tests (2026-12-23): the CONTRACTS between the programs, the real log formats, and
a few edge cases the other test files do not cover.

  - every sensor's finding, as published, must pass the commander's own check
    (Finding.model_validate on the Redis data) and be storable in the database
  - one attack through ALL steps in one process: sensor grouping -> ai_sensor (fake LLM)
    -> "findings" -> commander main() (fake decide) -> "decisions" -> executor -> approvals
  - the real sshd logs and the real eve.json (read-only, skipped when missing)
  - an IP must never match a longer IP that starts with it (10.10.20.1 vs 10.10.20.10)
  - approvals.py unblock when SSH to the router fails

Temporary database, fake LLM, fake Redis, fake firewall. The real logs are only READ.
Usage (from the agent folder):  .venv/bin/python -m unittest tests.test_review_pipeline -v
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from types import SimpleNamespace as NS
from unittest import mock

import ai_sensor
import approvals
import commander
import db
import executor
import firewall
import tools
from agent_loop import tool_content
from auth_sensor import group_logins, parse_line
from dns_sensor import group_dns
from flow_sensor import group_flows
from http_sensor import group_http
from schemas import Decision, Finding
from suricata_sensor import groups_for
from windows import Window

LAB = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REAL_EVE = os.path.join(LAB, "logs", "suricata", "eve.json")
REAL_SSH = {h: os.path.join(LAB, "logs", "ssh", h, "sshd.log") for h in ("client1", "client2", "router")}
ATTACKER, C1, C2 = "10.10.20.10", "10.10.10.10", "10.10.10.20"
TS = "2026-12-23T10:00:00.123456+0000"


# ---------------------------------------------------------------- realistic events per sensor

def alert(src=ATTACKER, dst="10.10.10.10", port=22, sid=1000002, iface="eth0", ts=TS):
    return {"timestamp": ts, "event_type": "alert", "in_iface": iface, "src_ip": src,
            "src_port": 40000, "dest_ip": dst, "dest_port": port, "proto": "TCP",
            "alert": {"signature_id": sid, "signature": "LAB possible SSH brute force", "severity": 2}}


def flow(src=ATTACKER, dst="10.10.20.254", port=2201, iface="eth2", answered=True):
    return {"timestamp": TS, "event_type": "flow", "in_iface": iface, "src_ip": src, "dest_ip": dst,
            "dest_port": port, "proto": "TCP",
            "flow": {"pkts_toserver": 3, "pkts_toclient": 2 if answered else 0, "bytes_toserver": 180,
                     "bytes_toclient": 120 if answered else 0, "start": TS,
                     "end": "2026-12-23T10:00:01.123456+0000"}}


def http(src=ATTACKER, url="/../../etc/passwd", status=404, agent="Nikto/2.1.6"):
    return {"timestamp": TS, "event_type": "http", "in_iface": "eth0", "src_ip": src,
            "dest_ip": C1, "dest_port": 80,
            "http": {"http_method": "GET", "hostname": "client1", "url": url, "status": status,
                     "http_user_agent": agent}}


def dns(src=C1, name="aGVsbG8gd29ybGQgdGhpcyBpcyBkYXRh.tunnel.example"):
    return {"timestamp": TS, "event_type": "dns", "in_iface": "eth0", "src_ip": src,
            "dest_ip": "10.10.10.254", "dns": {"type": "query", "rrname": name, "rcode": "NOERROR"}}


def ssh_groups(fails=8, accepted=1, host="client1", server_ip=C1, ip=ATTACKER):
    t0 = 1_798_000_000.0
    events = [(t0 + i, "failed", "lab", ip) for i in range(fails)]
    events += [(t0 + fails + i, "accepted", "lab", ip) for i in range(accepted)]
    return group_logins(events, Window(600), host, server_ip)


def ai_answer(groups, severity="high", **extra):
    """What a well-behaved sensor LLM answers: one finding per source IP."""
    seen, out = set(), []
    for g in groups:
        if g["src_ip"] in seen:
            continue
        seen.add(g["src_ip"])
        out.append({"title": f"Activity from {g['src_ip']}", "attack_type": "brute_force",
                    "severity": severity, "confidence": 0.9, "src_ip": g["src_ip"],
                    "dst_ip": g.get("dst_ip"), "evidence": "numbers from the data",
                    "suggested_action": "block_source_ip", **extra})
    return {"findings": out}


class Fakes(unittest.TestCase):
    """A temporary database, a fake LLM for the sensors, a fake Redis and a fake router."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        db.use(os.path.join(self.dir, "soc.db"))
        self.addCleanup(db.use, os.path.join(self.dir, "closed.db"))
        self.bus = []                  # (stream, data) as the programs published it
        self.router = []               # requests that would go over SSH
        self.blocked = set()           # what the router blocks (after a successful request)
        self.llm_answer = None
        for p in (mock.patch.object(ai_sensor, "ask_raw_json", side_effect=self.fake_llm),
                  mock.patch.object(ai_sensor, "publish", side_effect=self.fake_publish),
                  mock.patch.object(ai_sensor.router_state, "blocked_ips", side_effect=lambda: set(self.blocked)),
                  mock.patch.object(ai_sensor, "log_dropped"),
                  mock.patch.object(firewall, "_router", side_effect=self.fake_router),
                  mock.patch.object(firewall, "is_blocked", side_effect=lambda ip: ip in self.blocked),
                  mock.patch.object(firewall, "is_port_blocked", return_value=False),
                  mock.patch.object(firewall, "is_quarantined", return_value=False),
                  mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)

    def fake_llm(self, system_prompt, summary, schema, sensor="?"):
        self.assertLessEqual(len(summary), ai_sensor.MAX_SUMMARY_CHARS)
        self.assertIn("UNTRUSTED", summary)
        return self.llm_answer

    def fake_publish(self, stream, data):
        json.dumps(data)                                        # must be JSON, like redis_bus
        self.bus.append((stream, data))
        return f"{len(self.bus)}-0"

    def fake_router(self, *args):
        self.router.append(args)
        if args[0] in ("block_ip", "isolate_host"):
            self.blocked.add(args[1])
        return True, "ok"

    def findings_on_bus(self):
        return [d for s, d in self.bus if s == "findings"]


# ---------------------------------------------------------------- 1. sensor -> commander contract

class SensorToCommanderContractTest(Fakes):
    """What a sensor publishes must pass the commander's check (Finding.model_validate):
    otherwise the commander logs "skipped invalid finding" and the attack is never decided on."""

    CASES = {
        "alerts": ("suricata_alert", lambda: groups_for([alert(), alert(), alert(port=2201, iface="eth2",
                                                                              dst="10.10.20.254")])),
        "flow": ("suricata_flow", lambda: group_flows([flow(port=p, answered=False) for p in range(1, 300)])),
        "http": ("suricata_http", lambda: group_http([http(), http(url="/?id=1' or '1'='1"), http(url="/")])),
        "dns": ("suricata_dns", lambda: group_dns([dns(), dns(name="x" * 120 + ".example")])),
        "ssh-client1": ("ssh", lambda: ssh_groups()),
    }

    def test_every_sensors_finding_passes_the_commanders_check_and_is_stored(self):
        for sensor, (source, make_groups) in self.CASES.items():
            with self.subTest(sensor=sensor):
                self.bus.clear()
                groups = make_groups()
                self.llm_answer = ai_answer(groups)
                published = ai_sensor.run_batch(sensor, source, "prompt", "data", "header", groups)
                self.assertTrue(published)
                for data in self.findings_on_bus():
                    checked = Finding.model_validate(data).model_dump()     # the commander's check
                    self.assertEqual((checked["source"], checked["sensor"]), (source, sensor))
                    self.assertFalse(checked["made_without_ai"])
                    self.assertIsInstance(db.add_finding(checked, stream_id=f"{sensor}-{id(data)}"), int)

    def test_odd_values_from_suricata_still_pass_the_commanders_check(self):
        """Long timestamps, odd card names and huge numbers are cleaned by code, so the
        published finding is never refused by the commander."""
        events = [alert(ts="2026-12-23T10:00:00.123456789012345678901234567890+0000", iface="ETH-weird_name!!"),
                  alert(ts=12345, iface="eth0"),
                  alert(ts=None, iface="a" * 60)]
        groups = groups_for(events)
        self.llm_answer = ai_answer(groups)
        ai_sensor.run_batch("alerts", "suricata_alert", "p", "alerts", "h", groups)
        [data] = self.findings_on_bus()
        checked = Finding.model_validate(data)
        self.assertEqual(checked.count, 3)
        self.assertLessEqual(len(checked.first_seen or ""), 43)
        self.assertEqual(checked.in_iface, "eth0")              # the junk card names are left out

    def test_ssh_finding_carries_host_and_failed_logins(self):
        groups = ssh_groups(fails=8, accepted=1)
        self.llm_answer = ai_answer(groups, severity="critical")
        ai_sensor.run_batch("ssh-client1", "ssh", "p", "ssh_logins", "h", groups)
        [data] = self.findings_on_bus()
        f = Finding.model_validate(data)
        self.assertEqual((f.host, f.failed_logins, f.count, f.dst_port), ("client1", 8, 9, 22))

    def test_llm_cannot_set_code_facts(self):
        groups = ssh_groups(fails=3, accepted=0)
        answer = ai_answer(groups)
        answer["findings"][0].update({"source": "suricata_alert", "spoofed": True, "host": "client2",
                                      "failed_logins": 0, "currently_blocked": True})
        self.llm_answer = answer
        ai_sensor.run_batch("ssh-client1", "ssh", "p", "ssh_logins", "h", groups)
        [data] = self.findings_on_bus()
        self.assertEqual((data["source"], data["spoofed"], data["host"], data["failed_logins"],
                          data["currently_blocked"]), ("ssh", False, "client1", 3, False))


# ---------------------------------------------------------------- 2. one attack through all steps

class WholePipelineTest(Fakes):
    """sensor -> ai_sensor -> "findings" -> commander main() -> database -> "decisions" -> executor.
    Only the two LLMs are fakes (the sensor's answer, the commander's decide())."""

    def run_commander(self, decision):
        """The commander's real main() on what the sensors published; decide() is a fake."""
        clock = [1_000_000.0]
        messages = [(f"{n + 1}-0", d) for n, d in enumerate(self.findings_on_bus())]

        def listen(stream):
            for item in messages:
                yield item
            for _ in range(3):                           # quiet: 5 s later it decides
                clock[0] += 3
                yield None

        seen = []
        with mock.patch.object(commander, "listen", side_effect=listen), \
                mock.patch.object(commander, "time", NS(time=lambda: clock[0])), \
                mock.patch.object(commander, "decide", side_effect=lambda new, *_: seen.append(new) or decision), \
                mock.patch.object(commander, "publish", side_effect=self.fake_publish), \
                mock.patch.object(commander, "beat"):
            commander.main()
        return seen

    def run_executor(self):
        for stream, data in list(self.bus):
            if stream == "decisions":
                executor.handle_message("9-0", data)

    def sensor_batch(self, sensor, source, groups, answer=None):
        self.llm_answer = answer or ai_answer(groups)
        return ai_sensor.run_batch(sensor, source, "p", "data", "h", groups)

    def events(self):
        return [r["event"] for r in db._rows("SELECT event FROM actions ORDER BY id")]

    def test_brute_force_ends_as_a_waiting_request_never_as_an_action(self):
        self.sensor_batch("ssh-client1", "ssh", ssh_groups(fails=8, accepted=1))
        decision = Decision(incident="SSH password guessed on client1", risk="critical", confidence=0.9,
                            reasoning="8 failures, then a success", action="block_ip",
                            target_ip=ATTACKER, duration_minutes=60, needs_human=True)
        [new] = self.run_commander(decision)
        self.assertEqual([f["src_ip"] for f in new], [ATTACKER])
        # the decision is stored, linked to the stored finding, and ONLY its id is published
        [d] = db._rows("SELECT * FROM decisions")
        self.assertEqual(db._rows("SELECT finding_id FROM decision_findings WHERE decision_id = ?", (d["id"],)),
                         [{"finding_id": 1}])
        self.assertEqual([data for s, data in self.bus if s == "decisions"], [{"decision_id": d["id"]}])
        self.run_executor()
        [p] = db.approvals_with_status("waiting")
        self.assertEqual((p["action"], p["target"], p["category"], p["minutes"]),
                         ("block_ip", ATTACKER, "block_ip:attacker", 60))
        self.assertEqual(self.router, [])                       # nothing changed without a human
        self.assertEqual(self.events(), ["approval_requested"])

    def test_decoy_scan_can_never_isolate_the_faked_client(self):
        """nmap -D 10.10.10.20: the faked inside source arrives on the outside card."""
        events = [flow(src=C2, port=p, iface="eth2", answered=False) for p in range(1, 120)]
        events += [flow(src=ATTACKER, port=p, iface="eth2", answered=False) for p in range(1, 120)]
        groups = group_flows(events)
        self.assertEqual({(g["src_ip"], g["spoofed"]) for g in groups}, {(C2, True), (ATTACKER, False)})
        self.sensor_batch("flow", "suricata_flow", groups)
        bad = Decision(incident="client2 scans us", risk="high", confidence=0.8, reasoning="r",
                       action="isolate_host", target_ip=C2, duration_minutes=60, needs_human=False)
        self.run_commander(bad)
        stored = {r["src_ip"]: r["spoofed"] for r in db._rows("SELECT src_ip, spoofed FROM findings")}
        self.assertEqual(stored, {C2: 1, ATTACKER: 0})
        self.run_executor()
        self.assertEqual(self.events(), ["rejected"])
        self.assertEqual((db.approvals_with_status("waiting"), self.router), ([], []))

    def test_invented_target_is_rejected(self):
        self.sensor_batch("ssh-client1", "ssh", ssh_groups())
        self.run_commander(Decision(incident="i", risk="high", confidence=0.9, reasoning="r",
                                    action="block_ip", target_ip="10.10.20.77", needs_human=False))
        self.run_executor()
        self.assertEqual(self.events(), ["rejected"])

    def test_sensor_llm_inventing_an_ip_never_reaches_the_commander(self):
        groups = ssh_groups()
        answer = ai_answer(groups)
        answer["findings"].append({**answer["findings"][0], "src_ip": "10.10.20.77"})
        self.sensor_batch("ssh-client1", "ssh", groups, answer)
        self.assertEqual([d["src_ip"] for d in self.findings_on_bus()], [ATTACKER])

    def test_already_blocked_attacker_gets_no_llm_call_and_no_request(self):
        self.blocked.add(ATTACKER)
        self.llm_answer = None                                 # would fail if it were called
        self.assertEqual(ai_sensor.run_batch("ssh-client1", "ssh", "p", "d", "h", ssh_groups()), [])
        self.assertEqual(self.bus, [])

    def test_a_second_decision_on_the_same_attacker_is_a_duplicate(self):
        self.sensor_batch("ssh-client1", "ssh", ssh_groups())
        decision = Decision(incident="i", risk="high", confidence=0.9, reasoning="r",
                            action="block_ip", target_ip=ATTACKER, needs_human=True)
        self.run_commander(decision)
        self.run_executor()
        self.bus.clear()                                     # the next batch is a new Redis stream part
        self.sensor_batch("ssh-client1", "ssh", ssh_groups(fails=5, accepted=0))
        self.run_commander(decision)
        self.run_executor()
        self.assertEqual(self.events(), ["approval_requested", "skipped_duplicate"])
        self.assertEqual(len(db.approvals_with_status("waiting")), 1)


# ---------------------------------------------------------------- 3. IP prefixes never mix

class IpPrefixTest(unittest.TestCase):
    """10.10.20.1 must never match lines or rows about 10.10.20.10 / 10.10.20.100."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_auth_events(self):
        os.makedirs(os.path.join(self.dir, "client1"))
        with open(os.path.join(self.dir, "client1", "sshd.log"), "w") as f:
            f.write("Failed password for lab from 10.10.20.10 port 4444 ssh2\n"
                    "Failed password for lab from 10.10.20.100 port 4445 ssh2\n"
                    "Connection closed by 10.10.20.10 port 4446 [preauth]\n")
        with mock.patch.object(tools, "SSH_LOG_DIR", self.dir):
            self.assertEqual(tools.auth_events("10.10.20.1", "client1"), [])
            self.assertEqual(len(tools.auth_events("10.10.20.10", "client1")), 2)

    def test_recent_events(self):
        path = os.path.join(self.dir, "eve.json")
        with open(path, "w") as f:
            for src in ("10.10.20.10", "10.10.20.100"):
                f.write(json.dumps(flow(src=src)) + "\n")
        with mock.patch.object(tools, "EVE_PATH", path):
            self.assertEqual(tools.recent_events("10.10.20.1"), [])
            self.assertEqual(len(tools.recent_events("10.10.20.10")), 1)

    def test_router_list_and_database(self):
        out = ("table inet lab {\n\tset blocked {\n\t\ttype ipv4_addr\n\t\tflags timeout\n"
               "\t\telements = { 10.10.20.10 timeout 30m expires 29m counter packets 0 bytes 0,\n"
               "\t\t\t     10.10.20.100 timeout 30m expires 29m counter packets 0 bytes 0 }\n\t}\n}\n"
               "table inet lab {\n\tset blocked_ports {\n\t\ttype ipv4_addr . inet_service\n"
               "\t\telements = { 10.10.20.10 . 2201 timeout 5m expires 4m }\n\t}\n}\n")
        with mock.patch.object(firewall, "_router", return_value=(True, out)), \
                mock.patch.object(firewall, "DRY_RUN", False):
            self.assertFalse(firewall.is_blocked("10.10.20.1"))
            self.assertTrue(firewall.is_blocked("10.10.20.100"))
            self.assertFalse(firewall.is_port_blocked("10.10.20.1", 2201))
            self.assertFalse(firewall.is_port_blocked("10.10.20.10", 220))
            self.assertTrue(firewall.is_port_blocked("10.10.20.10", 2201))
        db.use(os.path.join(self.dir, "soc.db"))
        self.addCleanup(db.use, os.path.join(self.dir, "closed.db"))
        fid = db.add_finding({"source": "ssh", "severity": "high", "title": "t", "src_ip": "10.10.20.10",
                              "failed_logins": 7})
        did = db.add_decision({"action": "block_ip", "target_ip": "10.10.20.1"}, finding_ids=[fid])
        self.assertFalse(db.target_in_findings(did, "10.10.20.1"))
        self.assertEqual(db.ssh_failed_since("10.10.20.1", "2000-01-01"), 0)
        self.assertEqual(db.ssh_failed_since("10.10.20.10", "2000-01-01"), 7)


# ---------------------------------------------------------------- 4. unblock when SSH fails

class UnblockWhenSshFailsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        db.use(os.path.join(self.dir, "soc.db"))
        self.addCleanup(db.use, os.path.join(self.dir, "closed.db"))
        for p in (mock.patch.object(firewall, "_router", return_value=(False, "ssh: connect timed out")),
                  mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)
        self.decision = {"incident": "x", "risk": "high", "confidence": 0.9, "action": "block_ip",
                         "target_ip": ATTACKER, "model": "claude"}

    def test_failed_ip_unblock_is_not_recorded_as_undone(self):
        db.add_auto_action(None, "block_ip", ATTACKER, 30, "block_ip:attacker", self.decision)
        approvals.unblock(ATTACKER, "")
        self.assertEqual(db._rows("SELECT status FROM auto_actions"), [{"status": "active"}])
        self.assertEqual(db.load_outcomes(), [])

    def test_failed_port_unblock_is_not_recorded_as_undone(self):
        db.add_auto_action(None, "block_port", ATTACKER, 30, "block_port:attacker",
                           {**self.decision, "action": "block_port", "port": 2201}, port=2201)
        approvals.unblock_port(ATTACKER, "2201", "")
        self.assertEqual(db._rows("SELECT status FROM auto_actions"), [{"status": "active"}])
        self.assertEqual(db.load_outcomes(), [])


# ---------------------------------------------------------------- 5. the real logs (read-only)

def tail_events(path, max_bytes=30 * 1024 * 1024):
    out = []
    for line in tools.tail_lines(path, 10**6, max_bytes=max_bytes):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


@unittest.skipUnless(all(os.path.exists(p) for p in REAL_SSH.values()), "no real sshd logs")
class RealSshLogTest(unittest.TestCase):
    def test_every_failed_and_accepted_line_is_parsed_with_its_ip(self):
        n = 0
        for host, path in REAL_SSH.items():
            with open(path, errors="replace") as f:
                for line in f:
                    kind = ("failed" if line.startswith("Failed ") else
                            "accepted" if line.startswith("Accepted ") else None)
                    parsed = parse_line(line)
                    with self.subTest(host=host, line=line.strip()[:80]):
                        if kind is None:
                            self.assertIsNone(parsed)
                            continue
                        n += 1
                        self.assertIsNotNone(parsed)
                        self.assertEqual(parsed[0], kind)
                        self.assertEqual(parsed[2], line.split(" from ")[-1].split()[0])
        self.assertGreater(n, 0, "no login lines in the real logs")


@unittest.skipUnless(os.path.exists(REAL_EVE), "no real eve.json")
class RealEveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = tail_events(REAL_EVE)

    def by_type(self, kind):
        return [e for e in self.events if e.get("event_type") == kind]

    def test_grouping_real_events_never_crashes_and_fits_the_summary(self):
        cases = {"alerts": (groups_for, "alert"), "flow": (group_flows, "flow"),
                 "http": (group_http, "http"), "dns": (group_dns, "dns")}
        with mock.patch.object(ai_sensor, "log_dropped"), mock.patch("suricata_sensor.log_dropped"):
            for name, (group, kind) in cases.items():
                events = self.by_type(kind)[-ai_sensor.MAX_FINDINGS * 250:]   # at most a batch (5000)
                with self.subTest(sensor=name, events=len(events)):
                    started = time.time()
                    groups = group(events)
                    self.assertLess(time.time() - started, 5)
                    for g in groups:
                        self.assertIsNotNone(g["src_ip"])
                        json.dumps(g)
                    text = ai_sensor.build_summary(name, "header", groups)
                    self.assertLessEqual(len(text), ai_sensor.MAX_SUMMARY_CHARS)
                    if groups:
                        self.assertIn(groups[0]["src_ip"], text)      # the most important group stays

    def test_commander_tools_on_the_real_file(self):
        ips = [e["src_ip"] for e in self.events[-2000:] if e.get("src_ip")]
        if not ips:
            self.skipTest("no events with a source IP")
        ip = max(set(ips), key=ips.count)
        with mock.patch.object(tools, "EVE_PATH", REAL_EVE):
            started = time.time()
            rows = tools.recent_events(ip, limit=50)
            self.assertLess(time.time() - started, 10)
            self.assertTrue(rows)
            self.assertLessEqual(len(rows), 50)
            content = tool_content(rows)
            self.assertLessEqual(len(content), 4000)
            self.assertIn("untrusted_data", json.loads(content))
            for kind in tools.EVENT_TYPES:
                for row in tools.recent_events(ip, limit=5, event_type=kind):
                    self.assertEqual(row["type"], kind)


if __name__ == "__main__":
    unittest.main()
