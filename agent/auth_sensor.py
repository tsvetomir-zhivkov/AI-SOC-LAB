"""SSH sensor (rules only, NO LLM): reads one client's sshd log and reports login attacks.

One container per client. Brute force = FAIL_THRESHOLD failed logins in WINDOW seconds.
A successful login after a brute force is CRITICAL (the account is probably compromised).

Usage: python auth_sensor.py LOG_PATH --host client1 --server-ip 10.10.10.10
"""
import argparse
import datetime
import os
import re
import time
from collections import defaultdict

from emit import make_emitter
from eve_reader import follow
from heartbeat import beat
from untrusted import clean, safe_ip

WINDOW = 60                 # seconds to count failed logins in
FAIL_THRESHOLD = 5          # this many failures in WINDOW = brute force
COMPROMISE_WINDOW = 600     # a success within 10 min of a brute force is critical

# sshd puts "from <ip> port <n>" at the END of the line. The user name before it is chosen
# by the attacker (it could contain "from 10.10.10.254 port 1"), so the regex takes the
# LAST "from ... port ..." on the line: the greedy (.*) eats any fake one.
FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?\s*$")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (.*) from (\S+) port (\d+)(?: ssh2)?\s*$")


def parse_line(line):
    """('failed'|'accepted', user, ip) or None. The IP is validated."""
    for kind, pattern in (("failed", FAILED), ("accepted", ACCEPTED)):
        m = pattern.search(line.rstrip("\n"))
        if m:
            ip = safe_ip(m[2])
            return (kind, clean(m[1], 32), ip) if ip else None
    return None


def iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat(timespec="seconds")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log_path", nargs="?", default=os.environ.get("SSH_LOG", "../ssh-logs/client1/sshd.log"))
    ap.add_argument("--host", default=os.environ.get("SSH_HOST", "client1"))
    ap.add_argument("--server-ip", default=os.environ.get("SSH_SERVER_IP", "10.10.10.10"))
    args = ap.parse_args()
    server_ip = safe_ip(args.server_ip)
    emit = make_emitter(f"ssh-{args.host}")

    failures = defaultdict(list)   # ip -> times of recent failed logins
    users = defaultdict(set)       # ip -> user names it tried
    last_report = {}               # ip -> when we last reported a brute force
    print(f"SSH sensor: watching {args.log_path} for {args.host} ({server_ip}).", flush=True)

    def report(**fields):
        fields.setdefault("attack_type", "brute_force")
        emit(source="ssh", host=args.host, dst_ip=server_ip, dst_port=22, **fields)

    # sshd -E lines have no timestamps, so we use the time a line arrives
    for line in follow(args.log_path):
        beat()
        if not line:
            continue
        parsed = parse_line(line)
        if not parsed:
            continue
        kind, user, ip = parsed
        now = time.time()

        if kind == "failed":
            failures[ip] = [t for t in failures[ip] if now - t < COMPROMISE_WINDOW] + [now]
            if len(users[ip]) < 50:
                users[ip].add(user)
            recent = [t for t in failures[ip] if now - t < WINDOW]
            if len(recent) >= FAIL_THRESHOLD and now - last_report.get(ip, 0) > WINDOW:
                last_report[ip] = now
                report(severity="high", confidence=0.9, suggested_action="ask_human",
                       title=f"SSH brute force on {args.host} from {ip}", src_ip=ip,
                       count=len(recent), first_seen=iso(recent[0]), last_seen=iso(now),
                       evidence=f"{len(recent)} failed SSH logins in {WINDOW} s, "
                                f"users tried: {', '.join(sorted(users[ip]))}")
        else:
            recent = [t for t in failures[ip] if now - t < COMPROMISE_WINDOW]
            if len(recent) >= FAIL_THRESHOLD:
                report(severity="critical", confidence=0.95, suggested_action="ask_human",
                       title=f"Successful SSH login as '{user}' on {args.host} from {ip} after brute force",
                       src_ip=ip, count=len(recent), first_seen=iso(recent[0]), last_seen=iso(now),
                       evidence=f"login succeeded after {len(recent)} failed attempts in the last "
                                f"{COMPROMISE_WINDOW // 60} minutes: the account is probably compromised")
            else:
                report(severity="low", confidence=0.6, suggested_action="monitor", attack_type="benign",
                       title=f"SSH login as '{user}' on {args.host} from {ip}", src_ip=ip,
                       count=1, first_seen=iso(now), last_seen=iso(now),
                       evidence=f"successful login, {len(recent)} failed attempts before it")
        for old in [k for k, v in failures.items() if not v or now - v[-1] > COMPROMISE_WINDOW]:
            failures.pop(old, None), users.pop(old, None), last_report.pop(old, None)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
