# Multi-Agent SOC LAB
A small Security Operations Center (SOC) lab where AI agents detect 

## Overview
This project demonstrates how AI agents could be used in defending small Local Area Networks (LANs).
An attacker machine, outside the private network, attaks the hosts of the network through a router's public IP address.
An AI Alert Triage Analyst reads real-time logs and report suspicious activity as findings. Afterwards, an AI commander 
reads the findings, connects the reports into one incident and makes a decision.
Depending on the AI commander's trust level, it can automatically commit the action or it must ask human to 
either approve or deny it.

> [!IMPORTANT]
> The lab is made for learning and runs in a virtual environment on your own computer.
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

| Name | Network | Machines | Simulates
|---|---|---|---|
| Attacker | `10.10.20.0/24` | hacker (Kali Linux) | An outside attacker from the internet |
| LAN | `10.10.10.0/24` | client1 (Ubuntu); client2 (Ubuntu) | Hosts on a local network (LAN) | 
| Management | `10.10.30.0/24` | Redis, AI agents, executor, administrator's web page | An isolated network with the tools that protect the LAN |

The router (Ubuntu) connects all three networks, and it runs both the firewall and the IDS.

The attacker can reach only the public IP address of the router, `10.10.20.254`:
* Port '22' - the SSH server of the router itself
* Port '2201' - forwarded to the SSH server of the client1
* Port `2202` - forwarded to the SSH server of the client3

## Pipeline

* **Sensors** read the Suricata (alerts, flow, dns, http) and SSH logs. Similar logs are then seperated into groups and sent to the ATA AI.
* **Alert Triage Analyst (AI)** reads the grouped logs and reports it to the commander as a finding.
* **Commander (AI)** connects the related findings into one incident. It can use read-only tools to check previous logs, findings and decisions related to a specific IP address, and then it decides what should be done.
* **Executor** checks the decision against fixed rules, asks the human, and changes the firewall rules of the router over SSH connection.
* **Network Administrator (Human)** approves or denies an action proposal via the local web page. Its choise affects the Commanders gained trust.


```mermaid
flowchart TD
    A["Internet"] --> B["Network traffic through the router"]
    B --> C["Suricata IDS and SSH log<br/>eve.json / sshd.log"]
    C --> D["Sensors<br/>read, group"]
    D --> E["Alert Triage Analyst AI<br/>create a finding, validate output"]
    E --> F[("Redis<br/>findings stream")]
    F --> G["Commander<br/>read memory, investigate findings,<br/>use tools, save to DB"]
    G --> H[("Redis<br/>decisions stream")]
    H --> I["Executor<br/>hard limits, grounding,<br/>duplicate, trust"]
    I -->|trusted| J["Auto action"]
    I -->|not trusted| K["Human approval"]
    J --> L["SSH<br/>fw_action"]
    K -->|approved| L
    L --> M["Router<br/>block IP, block port,<br/>isolate, quarantine"]
```

```
Internet
  |
  ▼
Network traffic thrrough the router
  │
  ▼
Suricata IDS and SSH log ---- eve.json/sshd.log
  │
  ▼
Sensors ─ read → group
  │
  ▼
Alert Triage Analyst AI - create a finding → validate output
  │
  ▼
Redis ───── "findings" stream
  │
  ▼
Commander ─ read memory → investigate findings → use tools → save to db
  │
  ▼
Redis ───── "decisions" sream
  │
  ▼
Executor ── hard limits → grounding → duplicate → trust
  │
  ├─ trusted ───────► auto action ──────────┐
  └─ not trusted ───► human approval ───────┤
                                            │
  ┌─────────────────────────────────────────┘
  ▼
SSH ─────── fw_action
  │
  ▼
Router ──── block IP · block port · isolate · quarantine
```

## Quick Start
You need your own Claude API key. Run the commands as root:

'''bash
git clone https://github.com/tsvetomir-zhivkov/AI-SOC-LAB.git
cd AI-SOC-LAB
cp agent/.env.example agent/.env
'''

Fill in these values in `agent/.env:
* `LLM_MODEL`, `LLM_API_KEY` and `LLM_EFFORT` for the ATA agent
* `COMMANDER_MODEL`, `COMMANDER_API_KEY` and `COMMANDER_EFFORT` for the commander agent
The lab was tested with the model these settings:
...

'''bash
docker compose up -d --build
'''




## Create in future
* Extend the network with more hosts.
* Add a server with HTTP, DNS and FTP in the protected network.
* Add tools that let the commander log into a host and check and control its connections and processes.
* Let the commander teach the triage analyst what kind of findings it should make.
* Let the commander write its own playbook with rules that the system learns from the answers of the human.
