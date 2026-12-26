# Multi-Agent SOC LAB 🛡️
A small Security Operations Center (SOC) lab where AI agents detect suspicious events, decide what to do, and respond quickly with the approval of a network administrator.

## Overview
This project demonstrates how AI agents can be used to defend a small Local Area Network (LAN).
An attacker machine outside the private network attacks vulnerable hosts in the network through the router's public IP address.
An AI Alert Triage Analyst (ATA) continuously monitors the logs and reports suspicious activity as findings. An AI Commander then reads the findings, connects them into one incident, and makes a decision.
Depending on how much trust the system has earned over time, the action is either carried out automatically or a human must approve or deny it first.

> [!IMPORTANT]
> The lab is made for learning and runs in Docker containers on your own computer.
> It uses weak passwords on purpose, so never connect it to a real network. The agents call the Claude API,
> which costs money and requires your own API key.

## Technologies
* `Python`                        
* `Claude API`                     
* `Docker` and `Docker Compose`
* `SQLite`
* `Redis`
* `Flask`
* `nftables`
* `Suricata Intrusion Detection System (IDS)`
* `OpenSSH`
* `Bash` and `Linux`

## Network

| Network | Network Address | Machine | IP Address | Default Gateway | Simulates
|---|---|---|---|---|---|
| Attacker | `10.10.20.0/24` | hacker (Kali Linux) | `10.10.20.10` | `10.10.20.254` | An outside attacker from the internet |
| Attacker | `10.10.20.0/24` | hacker (Kali Linux) | `10.10.20.11` | `10.10.20.254` | An outside attacker from the internet |
| Attacker | `10.10.20.0/24` | hacker (Kali Linux) | `10.10.20.12` | `10.10.20.254` | An outside attacker from the internet |
| Client | `10.10.10.0/24` | client1 (Ubuntu) | `10.10.10.10` | `10.10.10.254` | A host on a local network (LAN) | 
| Client | `10.10.10.0/24` | client2 (Ubuntu) | `10.10.10.20` | `10.10.10.254` | A host on a local network (LAN) | 
| Management | `10.10.30.0/24` | Redis, AI agents, executor, administrator's tools (web page) | Redis `10.10.30.2`, executor `10.10.30.5` | Docker's gateway | A separate network consisting of all tools required to protect the local network (LAN) |

The router (Ubuntu machine) connects all three networks. It runs a firewall (nftables) and an Intrusion Detection System (Suricata).
There are several services which are reachable from the 'internet' (through the router's public IP address `10.10.20.254`):
* Port `22` - the SSH server of the router itself.
* Port `2201` - forwarded to the SSH server of client1.
* Port `2202` - forwarded to the SSH server of client2.

## Detection and Response Pipeline

* **Sensors** read the Suricata (alerts, flows, DNS, HTTP) and the SSH logs. Similar events are then grouped and sent to the ATA.
* **Alert Triage Analyst (AI)** analyzes the grouped events and reports suspicious activity to the commander as findings.
* **Commander (AI)** connects related findings into one incident. It can use tools to check previous logs, findings and decisions related to a specific IP address, and then it decides what should be done.
* **Executor** checks the decision against fixed rules, asks the human if approval is needed, and changes the firewall rules of the router over an SSH connection.
* **Network Administrator (Human)** approves or denies the proposed action on the local web page. Each answer affects how much the system is trusted to act on its own. 

```
┌────────────────────────────┐
│          Internet          │
└──────────────┬─────────────┘
               ▼
┌────────────────────────────┐
│           Router           │  network traffic to router, client1, client2 (LAN)
└──────────────┬─────────────┘
               ▼
┌────────────────────────────┐
│   Suricata IDS + SSH log   │  eve.json / sshd.log
└──────────────┬─────────────┘
               ▼
┌────────────────────────────┐
│          Sensors           │  read → group
└──────────────┬─────────────┘
               ▼
┌────────────────────────────┐
│  Alert Triage Analyst AI   │  create a finding → validate output
└──────────────┬─────────────┘
               ▼
┌────────────────────────────┐
│           Redis            │  publish to "findings" stream
└──────────────┬─────────────┘
               ▼
┌────────────────────────────┐
│         Commander          │  read memory → investigate findings → use tools → save to DB
└──────────────┬─────────────┘                         ▲                 │
               ▼                                       └───── loop ──────┘
┌────────────────────────────┐
│           Redis            │  publish to "decisions" stream
└──────────────┬─────────────┘
               ▼
┌────────────────────────────┐
│          Executor          │  check if allowed → check evidence → check duplicate → check trust 
└──────────────┬─────────────┘
               ├───────────────────────────┐
       trusted ▼                           ▼ not trusted
    ┌────────────────────┐      ┌────────────────────┐
    │    Auto action     │      │   Human approval   │  updates commander's trust
    └──────────┬─────────┘      └──────────┬─────────┘
               │                           │ approved · denied/expired → stop
               ├───────────────────────────┘
               ▼
┌────────────────────────────┐
│          Executor          │  execute action over SSH → save to DB
└──────────────┬─────────────┘
               ▼
┌────────────────────────────┐
│           Router           │  block IP/block port/isolate/quarantine/monitor/none
└────────────────────────────┘



┌────────────────────────────┐
│          Web page          │  admin tool: monitor findings, decisions and actions · approve / deny
└────────────────────────────┘
```

## Safety Rules
An AI can be wrong, and an attacker can write text into the logs to trick it. Therefore, the important rules are in the code and not in the prompts:
* **Hard limits:** the router and the management network can never be blocked.
* **Real evidence:** the target must appear in a finding that is not spoofed.
* **Untrusted data:** all text from the logs is cleaned and marked as untrusted before the AI sees it.
* **Checked answers:** every AI answer must match a strict schema, otherwise it is rejected.
* **Time limits:** a block lasts between 5 and 240 minutes. A request that is not answered within 5 minutes expires, and nothing is blocked.
* **Limited access:** the SSH key of the executor can run only one script on the router. The agents run without root rights and with a read-only file system.

## Trust factor
In the beginning, the system asks the human about every action. An action can run alone only after at least 10 answers, when at least 95% of them are approved and none of the last 5 is denied or undone. Even then:
* At most 5 automatic actions are allowed per hour.
* Every 5th trusted decision still asks the human.
* `isolate_host` and `quarantine_network` always ask the human.
 
> [!NOTE]
> Suricata sees the packets before the firewall drops them. Therefore, alerts from an already blocked address can still appear in the logs. The sensors skip them without calling the AI.

## Administrator's control
The network administrator has full control of the lab, including the firewall, the intrusion detection and the AI agents:
* **Firewall rules** - the port forwarding and the filtering rules of the router (`nftables`).
* **Suricata rules** - which network events create an alert.
* **Approvals** - approve or deny an action on the web page, and remove a block at any time.
* **Long-term memory** - lessons that the administrator gives to the Commander with `memory.py`. The Commander reads them before every decision.
* **AI settings** - the model, the effort and the maximum number of AI calls, set in `agent/.env`.

## Quick Start
You need Linux or WSL2 with Docker, and your own Claude API key. Run the commands as root:

```bash
git clone https://github.com/tsvetomir-zhivkov/Multi-Agent-SOC-LAB.git
cd Multi-Agent-SOC-LAB
cp agent/.env.example agent/.env
```

Fill in these values in `agent/.env:
* `LLM_MODEL`, `LLM_API_KEY` and `LLM_EFFORT` for the ATA
* `COMMANDER_MODEL`, `COMMANDER_API_KEY` and `COMMANDER_EFFORT` for the Commander

The lab was tested with these settings:
```dotenv
LLM_MODEL=claude-haiku-5-5
LLM_EFFORT=low

COMMANDER_MODEL=claude-sonnet-4-6
COMMANDER_EFFORT=medium
```

Start the lab

```bash
docker compose up -d --build
```

Then open the web page at `http://127.0.0.1:8080`.

### Attack the network (example)
Open a shell in the attacker container:

```bash
docker exec -it lab_kali1 bash
```

Then run a brute-force attack against the SSH server of client1, client2 or router:

```bash
hydra -l lab -P <password-list> ssh://10.10.20.254:2201
```

What should happen:
1. The SSH sensor reports a brute force attack.
2. The commander decides to block `10.10.20.10`.
3. The request appears on the `Approvals` page.
4. After `Approve`, the router blocks Kali.

## What I learned
* How to build and connect networks using Docker.
* How to create AI agents with tools, output schemas and agent loops.
* How to use Redis Streams for communication between programs.
* How to filter untrusted text to make AI agents safer.
* How to detect attacks using Suricata and SSH logs.
* How to plan, build, review and test software with AI coding assistants.

## Planned improvements
* Extend the network with more hosts.
* Optimize response time.
* Add a server with HTTP, DNS and FTP in the protected network.
* Add tools that let the commander log into a host and inspect its connections and processes.
* Let the commander teach the triage analyst which kinds of findings it should report.
* Let the commander write its own playbook with rules that it learns from the aministrator's answers.
* Develop an MCP server to enable compatibility with multiple AI models for future benchmarking.

## Video

▶️ [Watch the demo](demo/demo-video.mp4)

