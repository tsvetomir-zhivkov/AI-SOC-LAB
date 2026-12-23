"""The AI step shared by every sensor: groups -> summary -> LLM -> checked findings -> "findings".

Each sensor only reads its log, groups the events in code, and calls:

    run_batch(SENSOR, "suricata_flow", SYSTEM_PROMPT, "flows",
              "312 flow events in the last 60 s", groups)

Safety rules kept here, so no sensor can forget them:
  - groups from IPs the router blocks right now are left out (no LLM call for a blocked
    attacker's old activity)
  - the summary is UNTRUSTED data: wrapped with wrap() and clipped to MAX_SUMMARY_CHARS
  - the LLM only sees and fills the AI fields; code sets source/sensor/time and the facts
    (count, dst_port, host, first_seen, last_seen, in_iface, spoofed, ...) afterwards
  - a finding whose src_ip is not in the data is dropped (the LLM must not invent targets)
  - every finding is validated on its own: one bad finding is skipped, the rest are kept
  - a title or evidence that is too long is never cut: the AI is asked ONCE to shorten it;
    if it is still too long, a WARNING is printed and that finding is lost
  - no LLM answer (limit, 429, error): the sensor prints "NO AI: <sensor> is blind" and its
    groups are logged as dropped; a sensor never crashes because of the LLM. run_batch()
    still takes an optional fallback(groups) for findings made without AI (none uses it).
"""
import datetime
import re

from pydantic import ValidationError

import router_state
from llm import LLMUnavailable, ask_raw_json
from prompts import SHORTER
from redis_bus import publish
from schemas import Finding
from untrusted import clean, safe_int, safe_port, wrap
from llm_usage import log_dropped, log_fallback

STREAM = "findings"
MAX_SUMMARY_CHARS = 4000
MAX_FINDINGS = 20                 # per batch: a confused model cannot flood the commander

# The fields the LLM fills. All other Finding fields are set by code (see run_batch).
AI_FIELDS = ("title", "attack_type", "severity", "confidence", "src_ip", "dst_ip",
             "evidence", "suggested_action")

# Facts the sensor's code sets from its groups (never shown to or written by the LLM)
CODE_FACTS = ("count", "dst_port", "host", "first_seen", "last_seen", "in_iface", "spoofed",
              "currently_blocked", "failed_logins")
# Set by run_batch itself, not from the groups
CODE_SET = ("source", "sensor", "time", "made_without_ai")
HOST_NAME = re.compile(r"^[a-z0-9-]{1,32}$")
IFACE = re.compile(r"^[a-z0-9.-]{1,15}$")


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")



def ai_json_schema():
    """FindingList's JSON schema with only the AI fields: what the LLM is shown.

    Derived from schemas.FindingList, so there is still ONE schema; the code-only
    fields are removed so the model is never even asked about them.
    """
    from schemas import FindingList
    schema = FindingList.model_json_schema()
    finding = schema["$defs"]["Finding"]
    finding["properties"] = {k: v for k, v in finding["properties"].items() if k in AI_FIELDS}
    for name in ("title", "evidence"):            # Claude sees only the short limit in the
        finding["properties"][name].pop("maxLength", None)   # description; code still checks max_length
    finding["required"] = list(AI_FIELDS)          # strict mode: every field must be listed
    finding["additionalProperties"] = False
    schema["additionalProperties"] = False
    return schema


def build_summary(tag, header, groups, limit=MAX_SUMMARY_CHARS, sensor=None):
    """Header + the groups wrapped as untrusted data, at most `limit` characters.

    Callers sort `groups` most important first; if the text is too long, groups are
    dropped from the end and the summary says how many were left out (logged with
    log_dropped when `sensor` is given).
    """
    groups = list(groups)
    header = clean(header, 300)
    kept = len(groups)
    while True:
        dropped = len(groups) - kept
        note = (f"\n(clipped: {dropped} of {len(groups)} groups left out to stay under "
                f"{limit} characters)") if dropped else ""
        text = f"{header}\n{wrap(tag, groups[:kept])}{note}"
        if len(text) <= limit or kept == 0:
            if dropped and sensor:
                log_dropped(sensor, dropped, f"summary over {limit} characters")
            return text
        kept -= 1


def facts_from_groups(groups):
    """lookup(finding) -> the code facts for it, from the groups whose src_ip matches.

    Returns None for a finding whose src_ip is not in the data at all (the LLM made it up).
    Several groups with the same src_ip (ssh: one per user) are merged: counts are added,
    times give the earliest/latest, port and host are kept only if there is just one.
    spoofed / currently_blocked: true if ANY matched group says so (the careful choice:
    a finding that mixes faked and real traffic can never be the reason for an action).
    """
    groups = [g for g in groups if isinstance(g, dict)]

    def lookup(f):
        if f.src_ip is None:
            return {}
        matched = [g for g in groups if g.get("src_ip") == f.src_ip]
        if not matched:
            return None
        if f.dst_ip:
            matched = [g for g in matched if g.get("dst_ip") in (f.dst_ip, None)] or matched
        ports = {safe_port(g.get("dst_port")) for g in matched} - {None}
        hosts = {g.get("host") for g in matched if isinstance(g.get("host"), str) and HOST_NAME.match(g["host"])}
        firsts = [clean(g["first_seen"], 40) for g in matched if g.get("first_seen")]
        lasts = [clean(g["last_seen"], 40) for g in matched if g.get("last_seen")]
        cards = sorted({c for g in matched for c in (g.get("in_iface") or [])
                        if isinstance(c, str) and IFACE.match(c)})
        failed = [safe_int(g.get("failed")) for g in matched if "failed" in g]
        return {"count": sum(safe_int(g.get("count")) for g in matched),
                "dst_port": next(iter(ports)) if len(ports) == 1 else None,
                "host": next(iter(hosts)) if len(hosts) == 1 else None,
                "first_seen": min(firsts) if firsts else None,
                "last_seen": max(lasts) if lasts else None,
                "in_iface": ",".join(cards)[:40] or None,
                "spoofed": any(g.get("spoofed") is True for g in matched),
                "currently_blocked": any(g.get("currently_blocked") is True for g in matched),
                "failed_logins": sum(failed) if failed else None}
    return lookup


def check_findings(raw, source, sensor, facts=None, made_without_ai=False, too_long=None):
    """Valid Findings from the LLM's raw JSON answer. Bad items are logged and skipped.

    `facts` (from facts_from_groups) gives the code-only facts for each finding.
    `too_long`: a list; items rejected ONLY because title or evidence is too long are added
    to it, so the caller can ask the AI once to shorten them.
    """
    items = raw.get("findings") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        print(f"[{sensor}] answer has no 'findings' list: skipped", flush=True)
        return []
    if len(items) > MAX_FINDINGS:
        print(f"[{sensor}] {len(items)} findings, keeping the first {MAX_FINDINGS}", flush=True)
    out = []
    for i, item in enumerate(items[:MAX_FINDINGS]):
        if not isinstance(item, dict):
            print(f"[{sensor}] finding {i} is not an object: skipped", flush=True)
            continue
        # Only the AI fields: whatever the model wrote into source/sensor/time is dropped
        ai_part = {k: item[k] for k in AI_FIELDS if k in item}
        try:
            finding = Finding.model_validate(ai_part)
        except ValidationError as err:
            if too_long is not None and _only_too_long(err):
                too_long.append(ai_part)
                print(f"[{sensor}] finding {i} rejected: title or evidence too long", flush=True)
                continue
            print(f"[{sensor}] finding {i} rejected: {clean(err, 300)}", flush=True)
            continue
        update = {}
        if facts is not None:
            update = facts(finding)
            if update is None:
                print(f"[{sensor}] finding {i} skipped: src_ip {finding.src_ip} is not in the data",
                      flush=True)
                continue
        # Code sets the facts, always overwriting (values come from our own grouping code,
        # already cleaned there, so model_copy without re-validation is safe)
        update.update({"source": source, "sensor": sensor, "time": now_iso(),
                       "made_without_ai": made_without_ai})
        out.append(finding.model_copy(update=update))
    return out


def mark_blocked(groups, sensor):
    """Set the fact currently_blocked on every group; return the groups the LLM should see.
    Groups from blocked source IPs are left out (and counted as dropped)."""
    blocked = router_state.blocked_ips()
    for g in groups:
        g["currently_blocked"] = g.get("src_ip") in blocked
    kept = [g for g in groups if not g["currently_blocked"]]
    log_dropped(sensor, len(groups) - len(kept), "groups from IPs the router blocks: no LLM call")
    return kept


def _publish_all(sensor, findings):
    published = []
    for f in findings:
        print(f"  [{f.severity.upper()}] {f.title}\n     evidence: {f.evidence}", flush=True)
        try:
            publish(STREAM, f.model_dump())
        except Exception as err:                  # Redis down: log it, keep running
            print(f"[{sensor}] publish failed: {clean(err, 200)}", flush=True)
            continue
        published.append(f)
    return published



def _only_too_long(err):
    """True if every problem is a title or evidence over its max_length."""
    return all(e["type"] == "string_too_long" and e["loc"] in (("title",), ("evidence",))
               for e in err.errors())


def retry_too_long(sensor, source, system_prompt, summary, facts, items):
    """Ask the AI ONCE to shorten the findings rejected only for a too-long text."""
    print(f"[{sensor}] {len(items)} finding(s) too long: asking the AI once to shorten them", flush=True)
    try:
        raw = ask_raw_json(system_prompt, f"{summary}\n\n{SHORTER}\n{wrap('too_long', items)}",
                           ai_json_schema(), sensor=sensor)
    except Exception as err:                      # limit, 429, API down: never crash
        print(f"WARNING: [{sensor}] {len(items)} too-long finding(s) LOST: no second answer "
              f"({clean(err, 150)})", flush=True)
        return []
    still = []
    findings = check_findings(raw, source, sensor, facts, too_long=still)
    if still:
        print(f"WARNING: [{sensor}] {len(still)} finding(s) LOST: title or evidence still too long "
              f"after asking again", flush=True)
    return findings


def run_batch(sensor, source, system_prompt, tag, header, groups, fallback=None):
    """One LLM call for one batch of groups, then publish the valid findings.

    fallback(groups) -> raw finding dicts, used when no LLM answer is possible (optional; no
    sensor uses one now). Returns the published findings (possibly empty). Never raises.
    """
    groups = mark_blocked([g for g in groups if isinstance(g, dict)], sensor)
    if not groups:
        return []
    summary = build_summary(tag, header, groups, sensor=sensor)
    facts = facts_from_groups(groups)
    try:
        raw = ask_raw_json(system_prompt, summary, ai_json_schema(), sensor=sensor)
    except Exception as err:                      # limit, 429, API down: never crash
        reason = str(err) if isinstance(err, LLMUnavailable) else f"LLM error: {type(err).__name__}"
        print(f"NO AI: {sensor} is blind ({clean(reason, 200)})", flush=True)
        if fallback is None:
            log_dropped(sensor, len(groups), f"no LLM answer ({clean(reason, 80)})")
            return []
        try:
            raw = {"findings": fallback(groups)}
        except Exception as rule_err:             # a bug in a rule must not stop the sensor
            print(f"[{sensor}] fallback failed: {clean(rule_err, 200)}", flush=True)
            return []
        findings = check_findings(raw, source, sensor, facts, made_without_ai=True)
        if findings:
            log_fallback(sensor, len(findings), clean(reason, 80))
        else:
            log_dropped(sensor, len(groups), f"no LLM answer, fallback wrote no finding ({clean(reason, 80)})")
        return _publish_all(sensor, findings)
    too_long = []
    published = _publish_all(sensor, check_findings(raw, source, sensor, facts, too_long=too_long))
    if too_long:                                  # the good findings are already published
        published += _publish_all(sensor, retry_too_long(sensor, source, system_prompt, summary,
                                                         facts, too_long))
    return published
