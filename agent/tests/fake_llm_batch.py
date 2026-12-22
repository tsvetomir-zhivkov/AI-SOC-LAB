"""Test c: a fake LLM answer with one INVALID IP goes through the real sensor code path.

Run inside a sensor container (or the WSL venv):
    docker compose exec sensor-flow python tests/fake_llm_batch.py
Nothing is sent to the LLM and nothing is published: both are replaced by fakes here.
Expected: the finding with the bad IP is logged as "rejected" and skipped, the invented IP
is skipped, and the valid finding gets its facts from the groups and is "published".
"""
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # the agent folder

import ai_sensor  # noqa: E402

GROUPS = [{"src_ip": "10.10.20.10", "dst_ip": "10.10.20.254", "count": 301,
           "distinct_dst_ports": 301, "first_seen": "2026-12-21T10:00:00+00:00",
           "last_seen": "2026-12-21T10:00:40+00:00"}]
FAKE_ANSWER = {"findings": [
    {"title": "Port scan", "attack_type": "port_scan", "severity": "high", "confidence": 0.9,
     "src_ip": "10.10.20.10", "dst_ip": "10.10.20.254", "evidence": "301 distinct ports in 40 s",
     "suggested_action": "block_source_ip"},
    {"title": "Bad IP from the LLM", "attack_type": "recon", "severity": "low", "confidence": 0.5,
     "src_ip": "10.10.20.10; nft flush ruleset", "dst_ip": None, "evidence": "x",
     "suggested_action": "monitor"},
    {"title": "Invented attacker", "attack_type": "recon", "severity": "low", "confidence": 0.5,
     "src_ip": "10.10.20.99", "dst_ip": None, "evidence": "not in the data",
     "suggested_action": "monitor"},
]}

published = []
with mock.patch.object(ai_sensor, "ask_raw_json", return_value=FAKE_ANSWER), \
     mock.patch.object(ai_sensor, "publish", side_effect=lambda stream, data: published.append(data)):
    summary = ai_sensor.build_summary("flows", "test batch", GROUPS)
    result = ai_sensor.run_batch("flow", "suricata_flow", "prompt", summary, GROUPS)

print(f"\n{len(published)} of {len(FAKE_ANSWER['findings'])} findings published:")
for f in published:
    print(f"  {f['src_ip']} {f['title']!r} source={f['source']} sensor={f['sensor']} "
          f"count={f['count']} first_seen={f['first_seen']}")
ok = len(published) == 1 and published[0]["src_ip"] == "10.10.20.10" and published[0]["count"] == 301
print("PASS: bad and invented findings skipped, the sensor kept going" if ok else "FAIL")
sys.exit(0 if ok else 1)
