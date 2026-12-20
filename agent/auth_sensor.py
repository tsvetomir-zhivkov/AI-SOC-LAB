"""Auth sensor: reads the SSH server's log and reports login attacks. No AI needed."""
import datetime
import re
import sys
import time
from collections import defaultdict

from bus import publish
from eve_reader import follow
from schemas import Finding
from summarize import clip

LOG_PATH = sys.argv[1] if len(sys.argv) > 1 else "../ssh-logs/sshd.log"
SERVER_IP = "172.30.0.10"   # the SSH log is on the client, so the target is always the client
WINDOW = 60                 # seconds to count failed logins in
FAIL_THRESHOLD = 5          # this many failures in WINDOW = brute force

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+) port")


def report(finding):
    """Validate, print and publish one finding."""
    record = {"sensor": "auth",
              "time": datetime.datetime.now().isoformat(timespec="seconds"),
              **finding.model_dump()}
    print(f"  [{finding.severity.upper()}] {finding.title}")
    print(f"     evidence: {finding.evidence}")
    publish("findings", record)


def main():
    failures = defaultdict(list)   # ip -> times of recent failed logins
    users = defaultdict(set)       # ip -> user names it tried
    last_report = {}               # ip -> when we last reported a brute force
    print(f"Auth sensor: watching {LOG_PATH}. Ctrl+C to stop.")

    for line in follow(LOG_PATH):
        if not line:
            continue
        now = time.time()

        if m := FAILED.search(line):
            user, ip = clip(m[1], 32), m[2]   # user names are chosen by the attacker: keep them short
            failures[ip] = [t for t in failures[ip] if now - t < WINDOW] + [now]
            users[ip].add(user)
            if len(failures[ip]) >= FAIL_THRESHOLD and now - last_report.get(ip, 0) > WINDOW:
                last_report[ip] = now
                report(Finding(
                    title=f"SSH brute force from {ip}",
                    attack_type="brute_force", severity="high", confidence=0.9,
                    source_ips=[ip], target_ips=[SERVER_IP],
                    evidence=f"{len(failures[ip])} failed SSH logins in {WINDOW} s, "
                             f"users tried: {clip(', '.join(sorted(users[ip])), 200)}",
                    suggested_action="ask_human"))

        elif m := ACCEPTED.search(line):
            user, ip = clip(m[1], 32), m[2]
            recent_failures = len([t for t in failures[ip] if now - t < 600])
            if recent_failures >= FAIL_THRESHOLD:
                report(Finding(
                    title=f"Successful SSH login as '{user}' from {ip} after brute force",
                    attack_type="brute_force", severity="critical", confidence=0.95,
                    source_ips=[ip], target_ips=[SERVER_IP],
                    evidence=f"login succeeded after {recent_failures} failed attempts "
                             f"in the last 10 minutes: the account is probably compromised",
                    suggested_action="ask_human"))
            else:
                report(Finding(
                    title=f"SSH login as '{user}' from {ip}",
                    attack_type="benign", severity="low", confidence=0.6,
                    source_ips=[ip], target_ips=[SERVER_IP],
                    evidence=f"successful login, {recent_failures} failed attempts before it",
                    suggested_action="monitor"))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")