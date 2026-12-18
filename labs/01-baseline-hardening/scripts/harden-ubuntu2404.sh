#!/usr/bin/env bash
# harden-ubuntu2404.sh
# CIS Ubuntu 24.04 LTS (Level 1 Server) hardening, applied in INDEPENDENT blocks so that each
# block can be measured (Wazuh SCA score delta) and explained in an interview.
#
# Usage:  sudo ./harden-ubuntu2404.sh <block> [<block> ...]
# Blocks: baseline patch cleanup fs sysctl ssh firewall auditd sudo perms tmp aide
#
# RULES OF ENGAGEMENT
#  1. Snapshot the VM in Proxmox first and keep the Proxmox console open (SSH lockouts happen).
#  2. Run ONE block at a time. Restart wazuh-agent, wait for the next SCA scan, record the delta.
#  3. Lab 02 needs SSH password auth and port 22 reachable from Kali. This script does NOT disable
#     PasswordAuthentication; the firewall block lets you whitelist extra sources via EXTRA_SSH_SRC.
#  4. Written for Ubuntu 24.04. Read each block before running it; do not run on production hosts.
set -euo pipefail

log() { printf '\n[+] %s\n' "$*"; }
usage() {
  echo "Usage: sudo $0 <block> [<block> ...]"
  echo "Blocks: baseline patch cleanup fs sysctl ssh firewall auditd sudo perms tmp aide"
  exit 1
}

[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)."; exit 1; }
[[ $# -ge 1 ]] || usage

# --- baseline: capture the "before" state -------------------------------------------------
block_baseline() {
  local out="baseline-$(hostname)-$(date +%F_%H%M).txt"
  set +e
  {
    echo "### date";               date -Is
    echo "### os / kernel";        lsb_release -ds; uname -r
    echo "### upgradable packages"; apt list --upgradable 2>/dev/null
    echo "### installed kernels";  dpkg -l 'linux-image-*' | awk '/^ii/{print $2, $3}'
    echo "### listening sockets";  ss -tulpn
    echo "### enabled services";   systemctl list-unit-files --state=enabled --no-pager
    echo "### sshd effective config"; sshd -T | sort
    echo "### firewall";           ufw status verbose
    echo "### sysctl (selected)";  sysctl kernel.randomize_va_space kernel.yama.ptrace_scope net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects
    echo "### mount options";      findmnt -no TARGET,OPTIONS /tmp /dev/shm
  } > "$out" 2>&1
  set -e
  log "Baseline saved to $PWD/$out (sanitize before committing)"
}

# --- patch: full upgrade (reboot afterwards, then run 'cleanup') ---------------------------
block_patch() {
  apt-get update
  apt list --upgradable 2>/dev/null > "upgradable-$(date +%F).txt" || true
  DEBIAN_FRONTEND=noninteractive apt-get -y full-upgrade
  log "Done. REBOOT NOW (sudo reboot), then run: sudo $0 cleanup"
}

# --- cleanup: purge old kernels (Wazuh keeps flagging them while they are installed) -------
block_cleanup() {
  log "Running kernel: $(uname -r)"
  dpkg -l 'linux-image-*' | awk '/^ii/{print $2, $3}'
  read -r -p "Is the running kernel the newest installed one? [y/N] " a
  [[ "$a" == "y" ]] || { echo "Reboot into the new kernel first."; exit 1; }
  apt-get -y autoremove --purge
  log "Old kernel packages removed. Restart wazuh-agent to force a fresh inventory."
}

# --- fs: disable unused filesystems / usb-storage (CIS 1.1.1.x) ----------------------------
block_fs() {
  local f=/etc/modprobe.d/60-cis-fs.conf
  : > "$f"
  for m in cramfs freevxfs hfs hfsplus jffs2 udf usb-storage; do
    printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m" >> "$f"
    modprobe -r "$m" 2>/dev/null || true
  done
  log "Wrote $f"
}

# --- sysctl: kernel and network parameters (CIS 1.5.x, 3.3.x) -----------------------------
block_sysctl() {
  cat > /etc/sysctl.d/60-cis-hardening.conf <<'EOF'
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
EOF
  sysctl --system > /dev/null
  log "sysctl hardening applied"
}

# --- ssh: drop-in config (CIS 5.1.x). Does NOT touch PasswordAuthentication (needed by Lab 02) -
block_ssh() {
  local f=/etc/ssh/sshd_config.d/00-cis-hardening.conf
  echo "Authorized use only. Activity is monitored and logged." | tee /etc/issue /etc/issue.net > /dev/null
  cat > "$f" <<'EOF'
PermitRootLogin no
MaxAuthTries 4
LoginGraceTime 60
X11Forwarding no
AllowTcpForwarding no
PermitEmptyPasswords no
HostbasedAuthentication no
IgnoreRhosts yes
ClientAliveInterval 15
ClientAliveCountMax 3
LogLevel VERBOSE
Banner /etc/issue.net
EOF
  chmod 600 /etc/ssh/sshd_config
  if sshd -t; then
    systemctl reload ssh
    log "sshd reloaded. TEST A NEW SSH SESSION before closing the current one."
  else
    rm -f "$f"
    echo "sshd -t failed; drop-in removed, nothing changed."
    exit 1
  fi
}

# --- firewall: UFW default deny inbound (CIS 4.x) -----------------------------------------
# Required: export LAN_SUBNET=192.168.x.0/24   (the network you SSH from)
# Optional: export EXTRA_SSH_SRC="10.10.10.0/24"   (e.g., the Kali / lab bridge subnet for Lab 02)
block_firewall() {
  : "${LAN_SUBNET:?export LAN_SUBNET=<your subnet, e.g. 192.168.1.0/24> first}"
  apt-get install -y ufw
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow from "$LAN_SUBNET" to any port 22 proto tcp
  if [[ -n "${EXTRA_SSH_SRC:-}" ]]; then
    ufw allow from "$EXTRA_SSH_SRC" to any port 22 proto tcp
  fi
  ufw allow in on lo
  ufw deny in from 127.0.0.0/8
  ufw deny in from ::1
  ufw --force enable
  ufw status verbose
}

# --- auditd: install + core audit rules (CIS 6.3.x). Also feeds Lab 02 detections ---------
block_auditd() {
  apt-get install -y auditd audispd-plugins
  cat > /etc/audit/rules.d/50-cis-lab.rules <<'EOF'
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
-w /var/log/sudo.log -p wa -k sudo_log_file
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/network -p wa -k system-locale
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins
-w /etc/apparmor/ -p wa -k MAC-policy
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation
-a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation
EOF
  augenrules --load
  systemctl enable --now auditd
  log "auditd active. (Adding '-e 2' makes rules immutable until reboot: do it last, deliberately.)"
}

# --- sudo: use_pty + dedicated log file (CIS 5.2.x) ---------------------------------------
block_sudo() {
  local f=/etc/sudoers.d/60-cis-hardening
  printf 'Defaults use_pty\nDefaults logfile="/var/log/sudo.log"\n' > "$f"
  chmod 0440 "$f"
  if ! visudo -cf "$f" > /dev/null; then
    rm -f "$f"
    echo "Invalid sudoers drop-in; removed."
    exit 1
  fi
  log "sudo hardened"
}

# --- perms: cron/at access control and sshd_config permissions (CIS 2.4.x, 5.1.1) ---------
block_perms() {
  chown root:root /etc/crontab && chmod 600 /etc/crontab
  for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
    if [[ -d $d ]]; then chown root:root "$d"; chmod 700 "$d"; fi
  done
  rm -f /etc/cron.deny /etc/at.deny
  [[ -e /etc/cron.allow ]] || install -m 640 -o root -g crontab /dev/null /etc/cron.allow
  chmod 600 /etc/ssh/sshd_config
  log "permissions tightened"
}

# --- tmp: /tmp as tmpfs (nosuid,nodev,noexec) and hardened /dev/shm (CIS 1.1.2.x) ---------
# Risk: noexec on /tmp can break installers that execute from /tmp. Re-test apt after this block.
block_tmp() {
  install -m 644 /usr/share/systemd/tmp.mount /etc/systemd/system/tmp.mount
  sed -i 's|^Options=.*|Options=mode=1777,strictatime,nosuid,nodev,noexec,size=512M|' /etc/systemd/system/tmp.mount
  systemctl daemon-reload
  systemctl unmask tmp.mount 2>/dev/null || true
  systemctl enable --now tmp.mount
  grep -q '^tmpfs /dev/shm' /etc/fstab || \
    echo 'tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime,size=256M 0 0' >> /etc/fstab
  mount -o remount /dev/shm
  findmnt -no TARGET,OPTIONS /tmp /dev/shm
}

# --- aide: file integrity baseline (CIS 6.1.x). Overlaps with Wazuh FIM; useful to compare ---
block_aide() {
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends aide aide-common
  log "Initializing AIDE database (takes several minutes)"
  aideinit -y -f
  systemctl enable --now dailyaidecheck.timer 2>/dev/null || true
}

for b in "$@"; do
  if declare -F "block_$b" > /dev/null; then
    log "=== block: $b ==="
    "block_$b"
  else
    echo "Unknown block: $b"
    usage
  fi
done
