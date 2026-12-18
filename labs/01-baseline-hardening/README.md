# Lab 01 - Baseline Hardening and Vulnerability Remediation

**Target:** `ubuntu-endpoint-01` (Ubuntu 24.04 LTS, Wazuh agent 001)
**Tooling:** Wazuh 4.14 (Vulnerability Detection + SCA), CIS Ubuntu 24.04 Benchmark
**Status:** In progress

## 1. Objective
What posture problem am I solving, and how will I know it worked?

## 2. Environment
VM sizing, network, Wazuh version, benchmark/policy ID used.

## 3. Results

| Metric | Before | After |
|---|---|---|
| CIS SCA score | 47% | TBD |
| SCA checks passed / failed / not applicable | TBD | TBD |
| Critical vulnerabilities (agent 001) | 85 | TBD |
| Unique CVEs among criticals | TBD | TBD |
| Unique vulnerable packages among criticals | TBD | TBD |
| Running kernel | TBD (flagged package: linux-image-6.8.0-100-generic) | TBD |

## 4. Method - what changed and why

| Block | Controls | SCA delta | Rationale | Risk / side effects |
|---|---|---|---|---|
| patch + cleanup | | | | |
| fs | | | | |
| sysctl | | | | |
| ssh | | | | |
| firewall | | | | |
| auditd | | | | |
| sudo / perms | | | | |
| tmp | | | | |
| aide | | | | |

## 5. Accepted risks
Controls intentionally NOT applied, with the reason (e.g., separate partitions on an already-installed VM, intentional SSH password auth for Lab 02).

## 6. Findings and lessons learned

## 7. Interview pitch (90 seconds)
Problem -> approach -> result -> what I would do in production (config management, drift detection, remediation SLAs).

## 8. Evidence
Links to files in `evidence/before/` and `evidence/after/` (sanitized).
