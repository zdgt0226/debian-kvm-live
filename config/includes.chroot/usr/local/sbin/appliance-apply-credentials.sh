#!/bin/bash
set -euo pipefail

# Move early initramfs boot status into /run
if [ -f /etc/appliance/.boot-status.json ]; then
    mv -f /etc/appliance/.boot-status.json /run/appliance-boot-status.json
elif [ ! -f /run/appliance-boot-status.json ]; then
    printf '{"status":"blank","tier1_source":"none","device":"","message":"No initramfs hydration record"}\n' > /run/appliance-boot-status.json
fi

# Ensure /etc/resolv.conf tracks systemd-resolved upstream DNS (live-build truncates /etc/resolv.conf on build end)
if [ ! -L /etc/resolv.conf ] || [ "$(readlink /etc/resolv.conf 2>/dev/null || true)" != "/run/systemd/resolve/resolv.conf" ]; then
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
fi

# Generate unique /etc/machine-id if stateless SquashFS booted blank
if [ ! -s /etc/machine-id ]; then
    if command -v systemd-machine-id-setup >/dev/null 2>&1; then
        systemd-machine-id-setup >/dev/null 2>&1 || true
    fi
    if [ ! -s /etc/machine-id ] && [ -r /proc/sys/kernel/random/uuid ]; then
        tr -d '-' < /proc/sys/kernel/random/uuid > /etc/machine-id
    fi
fi

# Set default hostname if absent, and enforce hydrated /etc/hostname immediately
if [ ! -s /etc/hostname ]; then
    echo "debian-kvm" > /etc/hostname
fi
hostname -F /etc/hostname >/dev/null 2>&1 || true

# Generate unique SSH host keys on first clean boot if not hydrated from state.tar.gz
if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then
    ssh-keygen -A >/dev/null 2>&1 || true
fi

# Apply persisted root shadow hash onto fresh SquashFS /etc/shadow
CRED_FILE="/etc/appliance/credentials.shadow"
if [ -s "${CRED_FILE}" ]; then
    chmod 0600 "${CRED_FILE}"
    chpasswd -e < "${CRED_FILE}" || true
fi

# Enforce initialized host hardening (lock live user, remove passwordless sudo & autologin,
# and stamp live-config markers before live-config.service runs so user-setup/sudo are skipped)
if [ -f /etc/appliance/initialized ] || [ -s "${CRED_FILE}" ]; then
    mkdir -p /var/lib/live/config
    touch /var/lib/live/config/user-setup /var/lib/live/config/live-debconfig_passwd /var/lib/live/config/sudo /var/lib/live/config/login >/dev/null 2>&1 || true
    passwd -l user >/dev/null 2>&1 || true
    usermod -s /usr/sbin/nologin user >/dev/null 2>&1 || true
    gpasswd -d user sudo >/dev/null 2>&1 || true
    rm -f /etc/sudoers.d/live /run/systemd/generator/getty@tty*.service.d/live-config_autologin.conf 2>/dev/null || true
fi

# Fix permissions on persisted SSH authorized_keys if present
if [ -f /root/.ssh/authorized_keys ]; then
    chmod 0700 /root/.ssh
    chmod 0600 /root/.ssh/authorized_keys
fi

# Reconcile persisted volatile journald & per-service LogNamespace policies before journald starts
if [ -f /etc/appliance/log-policy.json ]; then
    PYTHONPATH=/usr/local/lib/appliance-web python3 -c "import logs_policy_mgr; logs_policy_mgr.apply_log_policy_files_only()" >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

# Record baseline Tier 1 digest snapshot for unsaved-changes detection
PYTHONPATH=/usr/local/lib/appliance-web python3 -c "import persistence_mgr; persistence_mgr.write_last_saved_snapshot()" >/dev/null 2>&1 || true
