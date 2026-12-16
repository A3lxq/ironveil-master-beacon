#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Nonce-Reuse-9@"  # fixed/narrative -- same value the FETCH/RELAY keystream-reuse attack leaks

echo "[*] Initializing Ironveil Systems Beacon relay service..."

# --- Binary-patch flag 2 into the compiled beacond, now that --------
# --- CTF_SECRET is actually known (it wasn't at image-build time) -----
python3 - "$(flag 2)" <<'PYEOF'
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
chmod 755 /opt/beacond

# --- Linux account (also the SSH foothold) ------------------------------
if ! id svc_beacon &>/dev/null; then
    useradd -m -s /bin/bash svc_beacon
fi
echo "svc_beacon:${SVC_PASSWORD}" | chpasswd

mkdir -p /run/sshd

# --- svc_beacon's home: SSH foothold (flag 6) + privesc hint (flag 7) -
HOME_DIR="/home/svc_beacon"
echo "$(flag 6)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
To-do:
- Raised it again with the crypto team: beacond re-inits the cipher
  from the SAME key+nonce on every single message. They keep saying
  "it's CTR mode, it's fast, leave it." It is not fine.
- IT gave me passwordless sudo on 'find' ages ago so I can clean up
  relay logs without bugging ops for root. Never got around to
  asking for anything narrower.

Flag 7: $(flag 7)
EOF
chown -R svc_beacon:svc_beacon "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'find' GTFOBins trick before --
# --- going for a full root shell (flag 8) -------------------------------
mkdir -p /var/log
cat << EOF > /var/log/beacon_ops.log
[ops] key + nonce are still both compiled-in constants, same as day one
[ops] svc_beacon password unchanged since provisioning
EOF
echo "" >> /var/log/beacon_ops.log
echo "Flag 8: $(flag 8)" >> /var/log/beacon_ops.log
chown root:root /var/log/beacon_ops.log
chmod 600 /var/log/beacon_ops.log

# --- sudoers: svc_beacon may run 'find' as root, no password ---------
cat << 'EOF' > /etc/sudoers.d/svc_beacon
svc_beacon ALL=(ALL) NOPASSWD: /usr/bin/find
EOF
chmod 440 /etc/sudoers.d/svc_beacon

# --- Post-escalation checkpoint (flag 9) + final root flag (flag 10) --
mkdir -p /root
cat << EOF > /root/audit_notes.txt
Beacon was flagged for the proprietary-crypto review the moment
Wren's engagement started. KeyCycle's time-seeded bootstrap value
and VaultToken's ECB problem were each bad on their own -- a fixed
key AND a fixed nonce baked into the same binary is worse than both.

Flag 9: $(flag 9)
EOF
chmod 600 /root/audit_notes.txt

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A

service ssh start
exec /opt/beacond
