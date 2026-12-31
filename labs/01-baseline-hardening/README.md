# Lab 01 - Baseline Hardening and Vulnerability Remediation

**Target:** `ubuntu-endpoint-01` (Ubuntu 24.04 LTS, Wazuh agent 001)
**Tooling:** Wazuh 4.14 (Vulnerability Detection + SCA), CIS Ubuntu 24.04 Benchmark
**Status:** Completed

## 1. Objective
Measure the security posture of a default Ubuntu 24.04 endpoint, reduce known vulnerabilities and CIS failures, and record the side effects of each change.

## 2. Environment
Proxmox VE VM with 2 vCPU and 2 GB RAM. Wazuh 4.14.13. SCA policy `cis_ubuntu24-04`.

## 3. Results

| Metric | Before (Dec 18) | After (Dec 31) |
|---|---|---|
| CIS SCA score | 50% (first scan: 47%, see Findings) | 60% |
| SCA checks passed / failed / not applicable | 120 / 117 / 42 | 159 / 104 / 16 |
| Critical vulnerabilities | 34 | 8 |
| High vulnerabilities | 780 | 344 |
| Running kernel | 6.8.0-149-generic | 6.8.0-163-generic |

Block-by-block score changes below come from the first run (kernel 155). The final state was measured on kernel 163.

## 4. Method - what changed and why

| Block | Controls | SCA delta | Rationale | Risk / side effects |
|---|---|---|---|---|
| patch + cleanup | apt-get full-upgrade + autoremove --purge + manual purge of residual previous kernel packages (linux-*-6.8.0-149* after dry-run check) + update-grub. Updated userland packages and the kernel (6.8.0-155, later 6.8.0-163). | 0% (50% → 50%); Critical 34→15 and High 780→488 on kernel 155, 8 and 344 on the final state | Remediate known CVEs in the kernel and system packages. Manual purge was required because APT retains the penultimate kernel by default, causing Wazuh to keep inventorying it and inflating vulnerability counts. | Requires system reboot (downtime). Potential driver/module incompatibility with the new kernel and loss of previous kernel fallback option in GRUB. |
| fs | Blacklisted and disabled loading (install /bin/false) for cramfs, freevxfs, hfs, hfsplus, jffs2, udf, and usb-storage via /etc/modprobe.d/60-cis-fs.conf (CIS 1.1.1.1–1.1.1.9), plus manual audit/blocking of afs. | 0% (50% → 50%, 120/117) | Defense-in-depth to prevent loading obscure filesystem parsers or USB storage drivers. Score remained flat because checks 35500–35508 already passed on the base image, while grouped check 35509 (CIS 1.1.1.10, Condition: all) requires blocking 12 modules simultaneously—including ext, fat, and fuse—which was intentionally omitted (risk acceptance) to avoid breaking root/system mounts. | Disables USB mass storage, CD/DVD (udf), and afs mounts if ever needed locally. |
| sysctl | Applied 25 kernel and network parameters via /etc/sysctl.d/60-cis-hardening.conf (sysctl --system), covering ASLR, ptrace restrictions, core dumps, IP forwarding, ICMP redirects, source routing, martian logging, reverse-path filtering, SYN cookies, and IPv6 RA (CIS 1.5.x, 3.3.x). | +3% (50% → 53%, 127/110) | Harden kernel memory layout against exploitation and prevent network-level attacks (IP spoofing, MITM via ICMP redirects, rogue IPv6 routers, and SYN floods). | Breaks packet routing/forwarding (cannot act as a router/VPN gateway or Docker host without ip_forward=1), blocks legitimate asymmetric routing (rp_filter=1), and prevents non-root debugging with gdb/strace (ptrace_scope=1). |
| ssh | Hardened SSH daemon via /etc/ssh/sshd_config.d/00-cis-hardening.conf (PermitRootLogin no, MaxAuthTries 4, LoginGraceTime 60, X11Forwarding no, AllowTcpForwarding no, idle timeouts, LogLevel VERBOSE, and legal banners in /etc/issue*) validated with sshd -t (CIS 5.1.x). Left PasswordAuthentication enabled for Lab 02 brute-force simulation. | +3% (53% → 56%, 134/103) | Prevent direct root logins, block SSH tunneling/port-forwarding pivots, enforce idle session timeouts, and generate verbose authentication logs for SIEM detection. | Breaks SSH port forwarding (-L/-R tunnels), X11 GUI forwarding, and scripts relying on direct root SSH; aggressive idle timeout (45s) can drop inactive sessions. |
| sudo / perms | Enforced use_pty and dedicated logging (/var/log/sudo.log) via /etc/sudoers.d/60-cis-hardening validated with visudo (CIS 5.2.x). Restricted /etc/crontab (600), /etc/cron.* directories (700), and replaced cron.deny/at.deny with an empty /etc/cron.allow (640) (CIS 2.4.x, 5.1.1). | +3% (56% → 59%, 140/97) (sudo: 0%, perms: +3%) | Prevent PTY session hijacking during privileged execution, centralize sudo audit logs for SIEM ingestion, and block non-root users from scheduling persistent cron/at jobs. | Non-root users can no longer create or run cron/at jobs unless explicitly added to /etc/cron.allow; interactive scripts run via sudo without a TTY may fail due to use_pty. |
| auditd | Installed auditd and audispd-plugins, enabled service, and loaded 24 kernel audit rules in /etc/audit/rules.d/50-cis-lab.rules (augenrules --load) monitoring sudoers, time changes, identity files (/etc/passwd, /etc/shadow), network/locale, logins, AppArmor, mounts, file deletions, and privilege escalation (execve) (CIS 6.3.x). | -2% (59% → 57%, 140→151 Passed, 97→111 Failed, 42→17 N/A) | Provide kernel-level syscall and file-access telemetry essential for SOC threat detection (Lab 02). Score anomaly: Installing auditd unlocked 25 previously Not applicable CIS checks; 11 passed immediately while 14 remaining sub-controls (e.g., privileged command execution rules, log retention actions, -e 2 immutability) increased the denominator. | High disk I/O and rapid /var/log/audit/audit.log growth under heavy syscall load; requires log rotation tuning to prevent filling /var/log (which can halt the system if configured to panic on full disk). |
| firewall | Installed and enabled ufw with default deny incoming, default allow outgoing, loopback interface rules (allow in on lo, deny in from 127.0.0.0/8 and ::1), and scoped SSH (22/tcp) strictly to LAN_SUBNET (CIS 4.x) | +1% (57% → 58%, 152/110) | Enforce host-based network perimeter filtering to block unauthorized inbound services and limit SSH management exposure to trusted subnets. | Blocks all other inbound services/ports unless explicitly whitelisted; requires adding an EXTRA_SSH_SRC rule later when the Kali attacker VM is deployed on another subnet. |
| tmp | Mounted /tmp via systemd tmp.mount (512M tmpfs) and /dev/shm via /etc/fstab (256M tmpfs) with nosuid,nodev,noexec flags (CIS 1.1.2.x). Verified apt compatibility via dry-run. | +1% (58% → 59%, 157/105) | Prevent execution of dropped malware/exploits (noexec), SUID privilege escalation (nosuid), and device node creation (nodev) in world-writable temporary directories. | Can break legacy installers or third-party scripts that extract and execute binaries directly from /tmp (requires temporary mount -o remount,exec /tmp if needed), and caps /tmp storage to 512 MB RAM. |
| aide | Installed aide and aide-common, initialized cryptographic file integrity database (aideinit -y -f), and enabled dailyaidecheck.timer (CIS 6.1.x). | +1% (59% → 60%, 157→159 Passed, 105→104 Failed, 17→16 N/A) | Establish a baseline cryptographic hash database of critical system binaries and configuration files to detect unauthorized tampering (complementary to Wazuh FIM). | High CPU/disk I/O during initial database generation and daily scans; requires manual baseline updates (aideinit) after legitimate system upgrades or configuration changes to prevent false positives. |

## 5. Accepted risks
- Separate partitions: not applied to an already installed VM.
- SSH password authentication: left enabled for the Lab 02 brute-force simulation.
- Grouped module check 35509: not satisfied, because it also requires blocking modules such as ext, fat and fuse.

## 6. Findings and lessons learned
- **The 47% baseline was wrong.** Ubuntu 24.04 starts SSH through `ssh.socket`. After a cold boot `/run/sshd` does not exist and `sshd -T` fails. Eight SSH checks then fail and one (35654) passes with no data. After an SSH login and an agent restart the same system scores 50%.
- APT keeps the previous kernel, and Wazuh keeps reporting its vulnerabilities until it is purged.
- Installing auditd turned many Not applicable checks into evaluated ones, so the score dropped before improving.
- Vulnerability counts change between scans as the feed changes, so each figure needs a date.

## 7. Method note
I did not write the hardening script. I ran it block by block and reviewed what each block changes.

## 8. Evidence
- Before: [SCA, first scan](evidence/before/sca-before.png), [SCA with SSH active](evidence/before/sca-before-ssh-active.png), [vulnerabilities](evidence/before/vuln-dashboard-before.png)
- After: [SCA](evidence/after/sca-after.png), [vulnerabilities](evidence/after/vuln-dashboard-after.png)
- [Hardening script](scripts/harden-ubuntu2404.sh)
