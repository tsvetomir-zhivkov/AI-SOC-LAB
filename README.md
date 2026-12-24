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
| Client | `10.10.10.0/24` | client1 (Ubuntu) | `10.10.10.10` | `10.10.10.254` | A host on a local network (LAN) | 
| Client | `10.10.10.0/24` | client2 (Ubuntu) | `10.10.10.20` | `10.10.10.254` | A host on a local network (LAN) | 
| Management | `10.10.30.0/24` | Redis, AI agents, executor, administrator's tools (web page) | Redis `10.10.30.2`, executor `10.10.30.5` | Docker's gateway | A separate network consisting of all tools required to protect the local network (LAN) |

The router (Ubuntu machine) connects all three networks. It runs a firewall (nftables) and an Intrusion Detection System (Suricata).
There are several services which are reachable from the 'internet' (through the router's public IP address `10.10.20.254`):
* Port '22' - the SSH server of the router itself.
* Port '2201' - forwarded to the SSH server of client1.
* Port `2202` - forwarded to the SSH server of client2.

## Pipeline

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

## Earned trust
In the beginning, the system asks the human about every action. 

## Administrator's control

## Quick Start
You need your own Claude API key. Run the commands as root:

'''bash
git clone https://github.com/tsvetomir-zhivkov/AI-SOC-LAB.git
cd AI-SOC-LAB
cp agent/.env.example agent/.env
'''

Fill in these values in `agent/.env:
* `LLM_MODEL`, `LLM_API_KEY` and `LLM_EFFORT` for the ATA agent
* `COMMANDER_MODEL`, `COMMANDER_API_KEY` and `COMMANDER_EFFORT` for the Commander agent

The lab was tested with these settings:
LLM_MODEL=claude-haiku-5-5
LLM_EFFORT=low

COMMANDER_MODEL=claude-haiku-5-5
LLM_EFFORT=medium

'''bash
docker compose up -d --build
'''


## 




## Create in future
* Extend the network with more hosts.
* Add a server with HTTP, DNS and FTP in the protected network.
* Add tools that let the commander log into a host and check and control its connections and processes.
* Let the commander teach the triage analyst what kind of findings it should make.
* Let the commander write its own playbook with rules that the system learns from the answers of the human.
