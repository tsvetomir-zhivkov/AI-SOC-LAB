# AI SOC Lab: architecture description (for drawing diagrams)

This document describes a small "AI Security Operations Center" lab built with Docker on
WSL (Ubuntu). It is meant to be read by an AI assistant that will draw diagrams of it.
Everything below reflects the current code. At the end there is a list of suggested diagrams.

## 1. Purpose in one paragraph

An attacker container (Kali) attacks two protected client containers through a router that
acts like a company's internet gateway (NAT). The router runs a firewall (nftables) and an IDS
(Suricata). Six sensor programs read the logs, group the events in code, and ask a small LLM
to write security "findings". A commander program (an LLM agent with read-only tools and
long-term memory) combines findings into incidents and makes ONE decision per incident. An
executor program (no AI, fixed rules, its own container) checks hard safety limits and earned
trust, asks a human for approval when needed, and then changes the router's firewall over SSH
(block an IP, block one port for an IP, isolate a client, or quarantine the private network).
Redis is only the message bus; one SQLite database holds all history.

## 2. Networks and hosts

Three Docker bridge networks:

| Network | Subnet | Role | Members |
|---|---|---|---|
| attacker-net | 10.10.20.0/24 | "the internet" | Kali 10.10.20.10, router outside 10.10.20.254 (eth2) |
| lab-net | 10.10.10.0/24 | protected network | client1 10.10.10.10, client2 10.10.10.20, router inside 10.10.10.254 (eth0) |
| mgmt-net | 10.10.30.0/24 | management | Redis 10.10.30.2, executor 10.10.30.5 (fixed), router 10.10.30.254 (eth1), the other agent containers (automatic addresses only from 10.10.30.128/25) |

Docker gateways 10.10.x.1 exist on each network. The host (WSL) also reaches Redis via
127.0.0.1:6379.

### Router (container lab-router)
- **NAT gateway:** Kali can reach ONLY the public IP 10.10.20.254.
- **Port forwarding (DNAT), outside interface only:**
  - 10.10.20.254:2201 -> client1 10.10.10.10:22 (SSH)
  - 10.10.20.254:2202 -> client2 10.10.10.20:22 (SSH)
  - The attacker's real source IP is kept (no SNAT), so the client logs show 10.10.20.10.
- **nftables table `inet lab`:**
  - set `blocked`: IPv4 addresses, each with a timeout and its own packet counter
    (block_ip and isolate_host)
  - set `blocked_ports`: (IPv4 address . port), each with a timeout and a counter (block_port)
  - set `quarantine`: the private network while it is quarantined (no timeout)
  - chain port_blocks (filter, prerouting, priority -150 = BEFORE DNAT, so it sees the public
    port): drops packets from outside whose (source . port) is in `@blocked_ports`, also of
    open connections, counter port_block_drops
  - chain prerouting (nat): the two DNAT rules, with counters
  - chain antispoof (filter, prerouting, priority raw = before conntrack and DNAT): drops
    packets arriving on the outside card (eth2) with an inside source (10.10.10.0/24,
    10.10.30.0/24, 127.0.0.0/8), counter spoofed_drops
  - chain forward (policy drop), in this order:
    1. drop if source or destination is in `@blocked`
    1b. drop private network <-> outside while `@quarantine` holds the private network (before
        rule 2, so open connections are cut too), counter quarantine_drops
    2. accept established/related
    3. accept new connections created by DNAT (`ct status dnat`), only to the clients' port 22
    4. drop everything else from outside to inside
  - chain input (policy drop): loopback, established traffic, and SSH (port 22) only from the
    executor 10.10.30.5 to 10.10.30.254 on eth1; even ping is dropped
  - named counters: dnat_client1, dnat_client2, blocked_drops, fwd_dnat_new, fwd_out_to_in_drop,
    fwd_other_drop, input_drop, spoofed_drops, port_block_drops, quarantine_drops, ssh_mgmt_accept
- **SSH for the executor only:** sshd listens only on 10.10.30.254 and accepts only root from
  10.10.30.5, key only (no passwords), with a pinned host key. The key is `restrict`ed to one
  forced command, `fw_action`, which accepts only block_ip, isolate_host, unblock_ip,
  block_port, unblock_port, quarantine, unquarantine and list, and checks every value again
  (networks come from the router's own interfaces). No shell, no forwarding, no TTY.
  Keys are made once with scripts/make_keys.sh, live in ./keys (not in git, not in an image)
  and are mounted read-only.
- **Saved blocks:** after every change and when the router stops, the blocked IPs, blocked
  ports and the quarantine (with the remaining time) are saved to ./router-blocks/blocks.json
  (never into firewall.nft). At start the router loads firewall.nft first, then the saved
  blocks as one batch (all or nothing); expired ones are skipped, permanent ones kept. A
  broken file: a warning, and the router starts with firewall.nft only.
- **Suricata IDS:** listens on BOTH the inside (eth0) and the outside (eth2) interface.
  - HOME_NET = 10.10.10.0/24 plus 10.10.20.254. Custom rules: ICMP ping, SSH brute force
    (port scans are left to the flow sensor's distinct-port count).
  - Suricata captures BEFORE nftables, so it also sees spoofed packets that the router drops;
    every eve event carries in_iface, and the sensors mark such traffic "spoofed".
  - Logs are rotated by logrotate (copytruncate, 100 MB, 3 kept), checked every 10 minutes.
  - It writes eve.json (event types alert, flow, http, dns, ssh, anomaly) to the host folder
    ./logs/suricata.
- **State export:** a loop writes `nft -j list set inet lab blocked`, `... blocked_ports` and
  `nft -j list counters` every 10 s, atomically, to ./router-state/blocked.json,
  blocked_ports.json and counters.json (read-only info for the agents).

### Clients (lab-client1, lab-client2)
- Ubuntu with sshd (user "lab") and a tiny HTTP server on port 80.
- Their default route goes via the router 10.10.10.254. They have no route to the attacker
  network, and outbound traffic is not allowed yet.
- sshd logs go to ./logs/ssh/client1/sshd.log and ./logs/ssh/client2/sshd.log on the host.

### Kali (lab_kali)
- Attack tools: nmap, hydra, curl, nc. Its default route is via 10.10.20.254, and it has no
  route to 10.10.10.0/24.

## 3. Programs (Python, folder agent/)

All agent containers are built from ONE image (python:3.12-slim). Each container runs one
program, as a non-root user (uid 10001), with a read-only filesystem, no Linux capabilities,
on mgmt-net only. Logs are mounted read-only. Each container has a health check: the program
touches a heartbeat file in its loop. LLM API keys come only from agent/.env (env_file).

| Container | Program | Reads (read-only mounts) | Groups per | Batch |
|---|---|---|---|---|
| lab-sensor-alerts | suricata_agent.py | eve.json alert events | (src_ip, dst_ip, signature) | 10 s |
| lab-sensor-flow | flow_sensor.py | eve.json flow events | src_ip: distinct ports/hosts, connections, unanswered, bytes, time span | 60 s |
| lab-sensor-dns | dns_sensor.py | eve.json dns events | client: queries, NXDOMAIN, 10 oddest names (length, entropy) | 60 s |
| lab-sensor-http | http_sensor.py | eve.json http events | src_ip: requests, status codes, 404s, user agents, 10 most suspicious requests | 60 s |
| lab-sensor-ssh-client1 | auth_sensor.py | client1 sshd.log, data/soc.db (read-only) | (src_ip, user): failed, accepted, failed_before (10 min, both clients, from the database) | 30 s |
| lab-sensor-ssh-client2 | auth_sensor.py | client2 sshd.log, data/soc.db (read-only) | the same | 30 s |
| lab-commander | commander.py | eve.json, sshd logs (for its tools); data/soc.db read-write | - | 15 s of quiet, at most 45 s after the first finding, at once for a critical one, or 30 findings |

All sensors also read router-state/blocked.json: groups from IPs the
router blocks right now get no LLM call (fact currently_blocked; counted as "dropped").

**The executor (container lab-executor, 10.10.30.5):** the same agents image, non-root,
read-only, no capabilities, no Docker socket, no LLM keys and no logs. It gets only Redis,
./data (read-write) and its SSH key and the router's pinned host key (read-only). It changes
the firewall with `ssh root@10.10.30.254 -- <request>` (argument list, timeout, no shell).
The human's approval tool runs inside it:
`docker compose exec executor python approvals.py list`.
Test decisions: `docker compose exec executor python tests/send_test_decisions.py [ports]`.

### Shared modules
- `eve_reader.py`: follows a growing log file (handles partial lines, rotation, start
  position); `eve_batches()` hands out events of chosen types every N seconds.
- `summarize.py`: groups Suricata alerts.
- `ai_sensor.py`: THE shared AI step used by every sensor:
  1. `build_summary()` wraps the groups as untrusted data and clips them to 4000 characters
     (and says so when it does).
  2. One LLM call (`llm.ask_raw_json`) with a strict JSON schema that shows ONLY the AI fields.
  3. `check_findings()` validates each finding on its own: an invalid one is logged and
     skipped, and a finding whose src_ip is not in the data is dropped.
  4. Code sets the facts (source, sensor, time, count, dst_port, host, first_seen, last_seen)
     from the groups with `model_copy(update=...)`, overwriting anything the LLM wrote.
  5. Publish to the Redis stream "findings". It never crashes the sensor.
  6. If no LLM answer is possible (limit reached, 429 pause, API error), the sensor prints
     "NO AI: <sensor> is blind" and its groups are logged as dropped: no finding is written.
- `llm_limit.py`: ONE shared LLM budget in Redis for all agents (LLM_MAX_PER_MINUTE,
  LLM_MAX_PER_DAY in .env). Priority: commander, then ssh and alerts, then the rest. A 429
  starts a shared pause as long as the server asks; there are no fast retries.
- `router_state.py`: reads router-state/blocked.json (used by the sensors).
- `schemas.py`: the Pydantic models Finding, FindingList and Decision.
- `untrusted.py`: `clean()` (strips control characters, clips), `safe_ip()`, `safe_port()`,
  and `wrap()` (puts the "UNTRUSTED data" markers around data in prompts and escapes `<` `>`).
- `llm.py`: an OpenAI-compatible client (currently Gemini); `usage.py` logs every LLM call
  (sensor, tokens, seconds) to the stream "llm_usage"; `llm_cost.py` reports it.
- `agent_loop.py`: the commander's tool loop (max 6 steps). `tools.py`: read-only tools.
- `db.py`: the ONLY module with SQL (SQLite, WAL mode, busy timeout 5 s, parameterized
  queries).
- `firewall.py`: hard limits plus the SSH calls to the router. `trust.py`: earned autonomy.
  `approvals.py`: the human's CLI. `memory.py`: lessons from the human.

## 4. Data flow (the main pipeline)

```
Kali attack
  -> router (DNAT / drop) -> Suricata eve.json, client sshd.log, router-state JSON
  -> 6 sensors: read log -> group in code -> summary (<4000 chars, untrusted markers)
       -> LLM -> per-finding validation -> code sets facts
  -> Redis stream "findings"
  -> commander: validates each finding, stores it in SQLite, waits for 15 s of quiet,
       builds a prompt = new findings + findings from the last 15 min (short-term memory)
       + its last 10 decisions + "known about these IPs" (long-term memory from SQLite)
       + human lessons; LLM agent loop with read-only tools -> ONE Decision
     -> stores the decision (linked to its findings) in SQLite
  -> Redis stream "decisions" (the message carries ONLY decision_id)
  -> executor (container, no AI; consumer group "executor", so nothing is lost while it is stopped):
       0. load the decision from SQLite by id; each id is handled once (handled_decisions)
       1. hard limits (firewall.check_target): block_ip and block_port only 10.10.20.0/24
          (port 1-65535), isolate_host only 10.10.10.10 / 10.10.10.20, quarantine_network
          only the whole private network 10.10.10.0/24
       2. grounding: the target is in a NON-spoofed finding linked to the decision
          (quarantine_network: at least one non-spoofed finding is linked)
       3. duplicate check (already blocked, or already waiting for approval)
       4. trust check (trust.is_trusted per category); isolate_host, quarantine_network and
          test decisions never
          run alone; max 5 automatic actions per hour (counted in the database); every 5th
          trusted decision still asks (spot check)
       -> trusted: act alone (auto_actions table)
       -> not trusted: approval request (approvals table) -> human runs approvals.py
       -> ssh root@10.10.30.254 -- block_ip <ip> <minutes>   (or block_port <ip> <port> <minutes>,
          isolate_host <ip> <minutes>, quarantine <network>); 5 to 240 minutes, quarantine
          until undone. SSH fails -> "execution_failed", nothing else happens
  -> router drops the attacker
```

## 5. Message formats

**Redis stream "findings":** one Finding as JSON, in field "data".
- AI fields (written by the sensor's LLM): title (max 150), attack_type, severity
  (low/medium/high/critical), confidence (0-1), src_ip (one per finding), dst_ip,
  evidence (max 500), suggested_action (ignore/monitor/block_source_ip/ask_human).
- Code fields (set by the sensor's code): source (suricata_alert / suricata_http /
  suricata_flow / suricata_dns / ssh), sensor, time, count, dst_port,
  host (client1/client2), first_seen, last_seen, in_iface (router card), spoofed (inside
  source seen on the outside card), currently_blocked, failed_logins (ssh), made_without_ai.

**Redis stream "decisions":** only {"decision_id": N}. The Decision itself (incident, risk,
confidence, reasoning, action, target_ip, duration_minutes, needs_human) is in SQLite.

**Redis stream "llm_usage":** kind call (sensor, model, tokens, seconds), skipped (an LLM
call not made, with the reason), dropped (events/groups that never reached an LLM),
fallback (findings made without AI; no sensor uses a fallback now). `llm_cost.py` shows the totals.

## 6. Commander tools (read-only)
- `recent_events(ip, limit)`: the latest eve.json events for an IP.
- `auth_events(ip, host, limit)`: sshd log lines that mention an IP.
- `ip_history(ip, days)`: what the database knows about an IP (profile, findings by source,
  decisions, actions, human verdicts), max 3000 characters.

## 7. Database (data/soc.db, SQLite) and how the tables link

- findings (id, stream_id UNIQUE, source, sensor, severity, title, src_ip, dst_ip, dst_port,
  host, count, evidence, attack_type, confidence, first_seen, last_seen, received_at)
- decisions (id, incident, risk, confidence, reasoning, action, target_ip, duration_minutes,
  needs_human, model, created_at, port)
- decision_findings (decision_id -> decisions, finding_id -> findings): many-to-many
- approvals (id, decision_id -> decisions, action, target, minutes, category, status,
  created_at, decided_at, note, decision_json, spot_check, port)
  - status: waiting -> approved -> executing -> executed | execution_failed;
    waiting -> denied; waiting -> expired (after 30 min); approved -> expired (not carried
    out within 10 min). spot_check = 1 for the "every 5th trusted decision" requests
  - every status change is "UPDATE ... WHERE id=? AND status=?" with a rowcount check, so an
    answer is never applied twice
- auto_actions (id, decision_id -> decisions, action, target, minutes, category,
  status active -> expired | undone, created_at, expires_at, port)
- port is only set for block_port (schema version 3 added it)
- actions: the audit log of every executor event (event, action, target, approval_id,
  details_json)
- outcomes: the human's verdicts for trust (category, verdict approved/denied/undone,
  confidence, ...); "undone" = the human reversed an automatic action
- lessons: lessons the human adds for the commander
- handled_decisions: decision ids the executor has handled (each once; replay protection)
- findings also store in_iface, spoofed, currently_blocked, failed_logins, made_without_ai
- schema_version: bookkeeping
- VIEW ip_profiles: per IP: first/last seen, number of findings, decisions, executed actions,
  last action, last verdict

The commander writes findings and decisions. The executor and approvals.py write approvals,
auto_actions, actions and outcomes. trust.py reads outcomes.

## 8. Trust (earned autonomy)
- **Category** = action plus the target's network, e.g. "block_ip:attacker" or
  "isolate_host:lab".
- **A category becomes TRUSTED when** its last 30 human answers include at least 10, at least
  95% of them are approved, and none of the last 5 was denied or undone.
- **The executor acts alone only if** the category is trusted, the decision has
  needs_human = false, and fewer than 5 automatic actions happened in the last hour.
- **Undoing an automatic block** (approvals.py unblock / unblock_port) is recorded as
  "undone", which removes the trust again. approvals.py unquarantine ends a quarantine.
- **Never trusted:** isolate_host and quarantine_network (NEVER_AUTO) and test decisions (model "test-script",
  which are also never counted).
- **Spot checks:** every 5th trusted decision of a category still asks the human, so trust
  keeps getting fresh answers.

## 9. Security boundaries (good to show in a diagram)
- **Hard limits in code, never prompt text:** the router IPs (10.10.10.254, 10.10.20.254,
  10.10.30.254), the gateways 10.10.x.1 and the whole management network can never be
  blocked. block_ip and block_port only in 10.10.20.0/24; isolate_host only for the two
  clients; quarantine_network only the whole private network. The target must appear in a
  non-spoofed finding of the decision. Every block has a timeout (5-240 min); a quarantine
  lasts until the human ends it. The router's fw_action checks every value again.
- **Spoofing:** the router drops faked inside sources from outside; the sensors mark what
  Suricata saw of them as spoofed, and such findings can never ground an action.
- **The executor trusts the database, not Redis:** it reads only decision_id from the
  stream. (Redis itself has no password: anyone on mgmt-net can still read the streams,
  publish fake findings or flush Redis. Planned: Phase 4.)
- **Tools:** the commander's tools get only the arguments in their schema (no file paths).
- **Untrusted data:** everything from logs, Redis, findings and LLM output is cleaned,
  clipped, validated with Pydantic, and wrapped in "UNTRUSTED data" markers in prompts. LLM
  output is never executed.
- **The LLMs only report or decide.** Only the executor (fixed rules) changes the firewall,
  over SSH with a key that can run only fw_action, through argument lists (no shell).
- **Containers:** non-root, read-only, no capabilities, no Docker socket, logs read-only.
  Secrets only in .env files that are not in git.
- **Fail safe:** on any error, do nothing and log it. A timeout or a refusal means "not
  executed".

## 10. Suggested diagrams
1. **Network diagram:** the three subnets, the router in the middle with its three interfaces,
   Kali, the two clients, Redis and the agent containers on mgmt-net. Show the DNAT arrows
   2201 -> client1:22 and 2202 -> client2:22.
2. **Pipeline / data-flow diagram:** logs -> 6 sensors -> "findings" -> commander ->
   "decisions" -> executor -> SSH (fw_action) -> router sets blocked / blocked_ports /
   quarantine -> saved blocks file.
3. **Inside one sensor:** read log -> group in code -> summary (clipped, untrusted markers)
   -> LLM -> per-finding validation -> code sets facts -> publish.
4. **Commander prompt:** new findings + short-term memory (15 min) + past decisions + IP
   history + human lessons -> agent loop with 3 read-only tools -> Decision.
5. **Executor decision tree:** hard limits -> grounding -> duplicate -> trust -> act alone OR
   ask the human -> SSH -> fw_action -> nft.
6. **State machines:** approvals (waiting/approved/executed/denied/expired) and auto_actions
   (active/expired/undone).
7. **Database entity-relationship diagram:** the tables in section 7 and their links.
8. **Packet path through the router's nftables:** prerouting DNAT -> forward chain rules in
   order -> client; with the blocked set first.
9. **Trust boundaries:** what is untrusted (logs, LLM output, Redis data) and where it is
   validated.
