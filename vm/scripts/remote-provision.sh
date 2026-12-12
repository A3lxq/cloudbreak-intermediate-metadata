#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: the box's own real
# Flask services (app.py, internal_health.py, imds.py, secretsmgr.py)
# run as four separate systemd services instead of supervisord, no
# Docker anywhere -- a direct translation of this same box's own
# docker/entrypoint.sh + supervisord.conf (see
# ctf-orchestrator/boxes-src/cloudbreak-intermediate-metadata/docker/).
# Idempotent.
#
# Flags are STATIC (same convention as every other Halcyon-series VM):
# derived once from a fixed release secret at provisioning time, baked
# into this image -- not per-deployment-secret like the Docker build.
# Reuses the box's own real flags/generate_flags.py verbatim (scp'd in
# by provision.sh), so there's exactly one place the HMAC formula lives.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SSH_PASSWORD="NimbusDeploy-Rotate-Me-42!"  # fixed/narrative -- discoverable via the stolen Secrets Manager entry

echo "[*] Bringing up Nimbus Freight vendor portal..."

echo "== Fake cloud link-local metadata address on this guest's own loopback =="
# Needed NET_ADMIN in the Docker build only because of container
# network-namespace restrictions -- a VM guest running as root has no
# such restriction, so this is a plain `ip addr add`. Also added as the
# imds systemd service's own ExecStartPre below, since a plain `ip addr
# add` run here at provisioning time does NOT persist across a reboot
# (unlike a container, which is rebuilt fresh every start) -- an
# imported OVA that's power-cycled needs this re-applied every boot.
sudo ip addr add 169.254.169.254/32 dev lo scope host 2>/dev/null || true

echo "== Python venv + the app's real pip dependencies =="
sudo python3 -m venv /opt/venv
sudo /opt/venv/bin/pip install -q --no-cache-dir -r /tmp/app/requirements.txt

echo "== Deploying the app source =="
sudo mkdir -p /opt/app
sudo cp /tmp/app/app.py /tmp/app/imds.py /tmp/app/internal_health.py /tmp/app/secretsmgr.py /tmp/app/generate_flags.py /opt/app/
sudo rm -rf /opt/app/templates /opt/app/static
sudo cp -r /tmp/app/templates /tmp/app/static /opt/app/

flag() { /opt/venv/bin/python3 /opt/app/generate_flags.py "$1"; }

echo "== svc-deploy account (also the SSH foothold, password reused from the stolen Secrets Manager entry) =="
sudo id -u svc-deploy >/dev/null 2>&1 || sudo useradd -m -s /bin/bash svc-deploy
echo "svc-deploy:${SSH_PASSWORD}" | sudo chpasswd

HOME_DIR="/home/svc-deploy"
flag 7 | sudo tee "$HOME_DIR/user.txt" >/dev/null
sudo tee "$HOME_DIR/notes.txt" >/dev/null <<'EOF'
To-do:
- Ops left me passwordless sudo on 'nmap' for a one-off network-mapping
  script years ago. Never got around to asking for anything narrower.
EOF
sudo chown -R svc-deploy:svc-deploy "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== A root-only checkpoint, reachable via the 'nmap' GTFOBins trick (flag 8) =="
sudo tee /var/log/nmap-scan-audit.log >/dev/null <<EOF
[audit] svc-deploy's sudo nmap rule has never been scoped down
[audit] the IMDSv1 deploy-role credentials have never been rotated

Flag 8: $(flag 8)
EOF
sudo chown root:root /var/log/nmap-scan-audit.log
sudo chmod 600 /var/log/nmap-scan-audit.log

echo "== sudoers: svc-deploy may run 'nmap' as root, no password =="
echo "svc-deploy ALL=(ALL) NOPASSWD: /usr/bin/nmap" | sudo tee /etc/sudoers.d/svc-deploy >/dev/null
sudo chmod 440 /etc/sudoers.d/svc-deploy

echo "== Post-escalation checkpoint (flag 9) + final root flag (flag 10) =="
sudo mkdir -p /root
sudo tee /root/decommission_notes.txt >/dev/null <<EOF
IMDSv2 (session-token-required) was supposed to replace this ages ago.
Migration ticket's still sitting in the backlog.

Flag 9: $(flag 9)
EOF
sudo chmod 600 /root/decommission_notes.txt

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== Four systemd services, one per Flask app (replaces supervisord) =="
for svc in app internal_health imds secretsmgr; do
  IMDS_PRE=""
  # Leading "-" tells systemd to ignore this command's exit status --
  # a service restart (not just a fresh boot) hits "RTNETLINK answers:
  # File exists" since the address is already on lo, which would
  # otherwise block the service from ever restarting.
  [ "$svc" = "imds" ] && IMDS_PRE="ExecStartPre=-$(command -v ip) addr add 169.254.169.254/32 dev lo scope host"
  sudo tee "/etc/systemd/system/cb-metadata-${svc}.service" >/dev/null <<EOF
[Unit]
Description=cloudbreak-intermediate-metadata -- ${svc}
After=network.target

[Service]
${IMDS_PRE}
ExecStart=/opt/venv/bin/python3 /opt/app/${svc}.py
WorkingDirectory=/opt/app
Environment=CTF_SECRET=${CTF_SECRET}
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF
done
sudo systemctl daemon-reload
for svc in app internal_health imds secretsmgr; do
  sudo systemctl enable --now "cb-metadata-${svc}"
done

echo "== Enabling SSH password auth for svc-deploy only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-svc-deploy-password-auth.conf >/dev/null <<'EOF'
Match User svc-deploy
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-svc-deploy-password-auth.conf
sudo sshd -t

echo "== Restarting services =="
# Same sshd socket-activation gotcha confirmed on earlier boxes: kill
# any stray listener before restarting, or roughly half of new
# connections can be served by a stale process running an old sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."
