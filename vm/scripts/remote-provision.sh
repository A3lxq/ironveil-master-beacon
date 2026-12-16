#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: compiles the same
# beacond.c this box's own Docker build compiles, no Docker anywhere
# -- a direct translation of docker/entrypoint.sh. Idempotent.
#
# Flags are STATIC (same convention as every other VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py
# verbatim (scp'd in by provision.sh), so there's exactly one place
# the HMAC formula lives, not two.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="Nonce-Reuse-9@"  # fixed/narrative -- same value the FETCH/RELAY keystream-reuse attack leaks (matches the Docker build exactly)

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Ironveil Systems Beacon relay service..."

echo "== Compiling beacond =="
sudo gcc -O2 -o /opt/beacond /tmp/beacond.c -lssl -lcrypto
sudo strip /opt/beacond

echo "== Binary-patching flag 2 into the compiled beacond =="
sudo python3 - "$(flag 2)" <<'PYEOF'
import sys
real_flag = sys.argv[1].encode()
assert len(real_flag) == 15, f"flag must be exactly 15 bytes, got {len(real_flag)}"
placeholder = b"HLC{XXXXXXXXXX}"
with open("/opt/beacond", "rb") as f:
    data = f.read()
assert placeholder in data, "placeholder not found in binary -- build changed?"
data = data.replace(placeholder, real_flag)
with open("/opt/beacond", "wb") as f:
    f.write(data)
PYEOF
sudo chmod 755 /opt/beacond

echo "== svc_beacon account (also the SSH foothold) =="
sudo id -u svc_beacon >/dev/null 2>&1 || sudo useradd -m -s /bin/bash svc_beacon
echo "svc_beacon:${SVC_PASSWORD}" | sudo chpasswd

echo "== svc_beacon's home: SSH foothold (flag 6) + privesc hint (flag 7) =="
HOME_DIR="/home/svc_beacon"
flag 6 | sudo tee "$HOME_DIR/user.txt" >/dev/null

sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
To-do:
- Raised it again with the crypto team: beacond re-inits the cipher
  from the SAME key+nonce on every single message. They keep saying
  "it's CTR mode, it's fast, leave it." It is not fine.
- IT gave me passwordless sudo on 'find' ages ago so I can clean up
  relay logs without bugging ops for root. Never got around to
  asking for anything narrower.

Flag 7: $(flag 7)
EOF
sudo chown -R svc_beacon:svc_beacon "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== A root-only log, reachable via the 'find' GTFOBins trick (flag 8) =="
sudo mkdir -p /var/log
sudo tee /var/log/beacon_ops.log >/dev/null <<EOF
[ops] key + nonce are still both compiled-in constants, same as day one
[ops] svc_beacon password unchanged since provisioning

Flag 8: $(flag 8)
EOF
sudo chown root:root /var/log/beacon_ops.log
sudo chmod 600 /var/log/beacon_ops.log

echo "== sudoers: svc_beacon may run 'find' as root, no password =="
echo "svc_beacon ALL=(ALL) NOPASSWD: /usr/bin/find" | sudo tee /etc/sudoers.d/svc_beacon >/dev/null
sudo chmod 440 /etc/sudoers.d/svc_beacon

echo "== Post-escalation checkpoint (flag 9) + final root flag (flag 10) =="
sudo mkdir -p /root
sudo tee /root/audit_notes.txt >/dev/null <<EOF
Beacon was flagged for the proprietary-crypto review the moment
Wren's engagement started. KeyCycle's time-seeded bootstrap value
and VaultToken's ECB problem were each bad on their own -- a fixed
key AND a fixed nonce baked into the same binary is worse than both.

Flag 9: $(flag 9)
EOF
sudo chmod 600 /root/audit_notes.txt

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== systemd unit for beacond =="
sudo tee /etc/systemd/system/beacond.service >/dev/null <<EOF
[Unit]
Description=Ironveil Beacon relay daemon
After=network.target

[Service]
Environment=CTF_SECRET=${RELEASE_SECRET}
ExecStart=/opt/beacond
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable beacond
sudo systemctl restart beacond

echo "== Enabling SSH password auth for svc_beacon only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-svc-beacon-password-auth.conf >/dev/null <<'EOF'
Match User svc_beacon
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-svc-beacon-password-auth.conf
sudo sshd -t

# Same sshd socket-activation gotcha confirmed elsewhere on this
# platform: kill any stray listener before restarting, or roughly half
# of new connections can be served by a stale process running an old
# sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."
