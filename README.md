# homelab-ai-soc

A zero-budget home SOC lab that combines **defensive security operations** (SIEM/XDR, vulnerability management, hardening, detection engineering) with **local AI-assisted alert triage**. Built entirely on two consumer PCs. Total spend: **$0**.

> Goal: demonstrate reproducible, evidence-backed SOC / detection-engineering skills — baseline hardening, attack simulation with ATT&CK-mapped detections, and an LLM-assisted triage pipeline that runs fully on-prem.

## Status

| Lab | Topic | Status | Write-up |
|---|---|---|---|
| 01 | Baseline hardening and vulnerability remediation (CIS Ubuntu 24.04) | Completed | [labs/01-baseline-hardening](labs/01-baseline-hardening/) |
| 02 | Attack simulation and custom detections (MITRE ATT&CK) | In Progress | [labs/02-detection-and-attack-simulation](labs/02-detection-and-attack-simulation/) |
| 03 | AI-assisted alert triage (Wazuh API + local LLM) | Planned | [labs/03-ai-alert-triage](labs/03-ai-alert-triage/) |

## Headline results

| Metric (ubuntu-endpoint-01) | Before | After |
|---|---|---|
| CIS Ubuntu 24.04 SCA score (Wazuh) | 50% | 60% |
| Critical vulnerabilities (Wazuh Vulnerability Detection) | 34 | 8 |
| High vulnerabilities | 780 | 344 |
| MITRE ATT&CK techniques with working detections | 0 | TBD (Lab 02) |
| Median alert triage time, manual vs. LLM-assisted | TBD | TBD (Lab 03) |

Before: Dec 18, 2026. After: Dec 31, 2026. Vulnerability counts are a dated snapshot and move as the CVE feed changes. The first scan reported 47%, a cold-boot artifact explained in [Lab 01](labs/01-baseline-hardening/).

Numbers are filled in only when the evidence is committed under each lab's `evidence/` folder.

## Architecture

```mermaid
flowchart LR
  subgraph MAIN["Main PC - Ryzen 7 7700X / RTX 4070 12GB"]
    TRI["triage.py (Lab 03)"]
    LLM["Local LLM (Ollama)"]
    TRI --> LLM
  end
  subgraph PVE["Proxmox VE - Ryzen 3 3200G / 16GB"]
    W["wazuh_server (manager + indexer + dashboard)"]
    E["ubuntu-endpoint-01 (Wazuh agent 001)"]
    K["Kali (on demand)"]
    V["victim-web (on demand)"]
  end
  E -- "agent 1514/1515" --> W
  K -. "attacks (isolated bridge)" .-> E
  K -. "attacks (isolated bridge)" .-> V
  TRI -- "REST API 55000 / indexer 9200" --> W
```

- **Management network (vmbr0):** Proxmox, Wazuh, agent traffic.
- **Isolated lab network (vmbr1):** a Linux bridge with no physical port. Attack traffic never touches the home LAN.
- **AI never leaves the building:** the LLM runs locally on the RTX 4070; alert data is not sent to any external API.

## Hardware and resource budget

| Node | Specs | Role |
|---|---|---|
| Main PC | Ryzen 7 7700X, 32GB DDR5, RTX 4070 12GB | Local LLM inference, triage scripts, development |
| HomeLab server | Ryzen 3 3200G (4C/4T), 16GB DDR4, 256GB NVMe + 1TB HDD | Proxmox VE: SIEM, endpoint, attacker, targets |

The 16GB ceiling is a design constraint, not an excuse: see [docs/resource-budget.md](docs/resource-budget.md) for how the VMs are sized and which ones run on demand.

## Labs

### Lab 01 - Baseline hardening and vulnerability remediation
Measure the starting posture of an Ubuntu 24.04 endpoint (CIS benchmark + vulnerability inventory), remediate in independent blocks, and record the score delta per block. Includes accepted-risk decisions, not just a bigger number.
**Deliverables:** before/after evidence, hardening script, per-block delta table, write-up.

### Lab 02 - Attack simulation and custom detections
Generate controlled events (SSH brute force, file integrity changes, privilege escalation, web attacks), write custom Wazuh rules, map them to MITRE ATT&CK, and document the triage of each alert.
**Deliverables:** attack playbooks, rule files in [`detections/`](detections/), ATT&CK coverage table, triage notes.

### Lab 03 - AI-assisted alert triage
A Python pipeline that pulls alerts from Wazuh, asks a local LLM for a structured incident summary and next steps, and is evaluated against analyst-written ground truth. Treats log content as untrusted input (prompt injection) and keeps a human in the loop.
**Deliverables:** pipeline source, prompts, evaluation set and results, limitations write-up.

## Skills demonstrated

| Area | Where |
|---|---|
| SIEM/XDR operations (Wazuh), log analysis | All labs |
| Vulnerability management and prioritization | Lab 01 |
| System hardening (CIS), configuration auditing | Lab 01 |
| Detection engineering, MITRE ATT&CK mapping | Lab 02 (planned) |
| Adversary simulation (controlled, isolated) | Lab 02 (planned) |
| Security automation (Python, REST APIs) | Lab 03 (planned) |
| Applied AI for security, LLM risk awareness | Lab 03 (planned) |
| Documentation and communication | One write-up per lab |

## Repository layout

```
homelab-ai-soc/
├── README.md
├── docs/
│   ├── architecture/        # diagrams and design notes
│   ├── interview-notes/     # talking points per lab
│   └── resource-budget.md   # RAM/CPU plan for the 16GB server
├── infra/
│   ├── proxmox/             # sanitized VM sizing and bridge config
│   └── wazuh/               # config snippets (ossec.conf, indexer tuning)
├── detections/
│   └── wazuh/               # custom rules/decoders (+ ATT&CK mapping)
└── labs/
    ├── 01-baseline-hardening/
    ├── 02-detection-and-attack-simulation/
    └── 03-ai-alert-triage/
```

## Reproducing this lab

1. Proxmox VE on the server; create `vmbr1` (Linux bridge, no physical ports) for the isolated lab network.
2. Deploy Wazuh 4.14 (all-in-one) and an Ubuntu 24.04 endpoint with the Wazuh agent.
3. Follow each lab's README in order. Every lab lists its prerequisites, commands, and expected evidence.

## Safety and scope

All attack simulation happens against VMs I own, on an isolated virtual network. Nothing here targets third-party systems. Credentials, API tokens, and raw logs are excluded from the repository; evidence is sanitized before commit.

## Author

**Josué Solís Leiva** - Computer Engineer (ULACIT), SSCP (ISC2), Cybersecurity Challenge Costa Rica national top 6, team (2025). Costa Rica.
leivmn@protonmail.com
