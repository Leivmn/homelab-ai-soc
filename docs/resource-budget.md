# Resource budget - Proxmox server (16GB RAM, 4C/4T)

RAM is never overcommitted (an OOM kill on the Wazuh indexer can corrupt the index). vCPUs may be shared.
Update the "Measured" column from real data (`qm status <vmid> --verbose`, `free -h` inside each guest).

| Guest | Type | Allocated | Measured (steady state) | Runs |
|---|---|---|---|---|
| Proxmox host | - | 2 GB reserved | TBD | always |
| wazuh_server | VM | 6 GB | TBD | always |
| ubuntu-endpoint-01 | VM | 2 GB (3 GB when Suricata is added) | TBD | always |
| kali (headless) | VM | 2 GB | TBD | on demand |
| victim-web (Docker) | LXC | 1 GB | TBD | on demand |

## Run profiles
- **Daily:** host + wazuh + endpoint.
- **Attack session:** daily + kali + victim-web.
- **Windows session (optional):** shut down endpoint, start Windows target (3-4 GB) + kali.

## Decisions
- Suricata runs on the endpoint (af-packet on the lab NIC, eve.json shipped by the Wazuh agent) instead of a dedicated VM.
- Attack traffic uses `vmbr1`, a bridge with no physical port.
