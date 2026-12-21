#!/usr/bin/env bash
# Alharazin Security, H-05: run the verifier service under a SEPARATE OS identity (Linux with systemd).
#
# OWNER ACTION. Read this whole file first, then run it yourself:
#     sudo bash scripts/h05/setup-linux.sh <your-login-name> <path/to/engine.pyz>
# (engine.pyz: python3 scripts/build_engine.py; it must be the same build that made your fix plans.)
#
# It creates exactly:
#   - the system user and group alh-verify (no login shell, no password) and the group alh-verify-clients (you are added to it);
#   - /var/lib/alharazin-verifier (alh-verify, 0700): signing key, approved plans, evidence; nobody else can read it;
#   - /usr/local/libexec/alharazin-security/engine.pyz (root, 0644): the code the service runs, which your user cannot change;
#   - /etc/alharazin-verifier/config.json (root, 0644);
#   - /etc/systemd/system/alharazin-verifier.service, started now. Its socket is /run/alharazin-verifier/sock (group alh-verify-clients).
# It does not install Docker, change sudoers, or touch your files. Removal: docs/security/H05_VERIFIER.md.
if [ "$(id -u)" != "0" ]; then echo "setup-linux.sh: run it as root (sudo), after reading it; nothing was changed" >&2; exit 2; fi
set -euo pipefail
[ "$(uname -s)" = "Linux" ] || { echo "setup-linux.sh: Linux only" >&2; exit 2; }
command -v systemctl >/dev/null || { echo "setup-linux.sh: systemd is required" >&2; exit 2; }
OWNER="${1:?usage: setup-linux.sh <owner-login> <engine.pyz>}"
ENGINE="${2:?usage: setup-linux.sh <owner-login> <engine.pyz>}"
PY="${PYTHON:-/usr/bin/python3}"
VUSER=alh-verify
VGROUP=alh-verify-clients
STATE=/var/lib/alharazin-verifier
LIB=/usr/local/libexec/alharazin-security
CONFD=/etc/alharazin-verifier
UNIT=/etc/systemd/system/alharazin-verifier.service

id "$OWNER" >/dev/null 2>&1 || { echo "no such user: $OWNER" >&2; exit 2; }
[ "$OWNER" != "root" ] && [ "$OWNER" != "$VUSER" ] || { echo "the owner must be your normal login, not root or $VUSER" >&2; exit 2; }
[ -f "$ENGINE" ] && [ ! -L "$ENGINE" ] || { echo "engine archive not found (or a symlink): $ENGINE" >&2; exit 2; }
[ "$(stat -c %u "$PY")" = "0" ] || { echo "$PY is not owned by root; use a root-owned python3 (PYTHON=...)" >&2; exit 2; }
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "python 3.9 or newer is required" >&2; exit 2; }
OWNER_UID="$(id -u "$OWNER")"

getent group "$VGROUP" >/dev/null || groupadd --system "$VGROUP"
id "$VUSER" >/dev/null 2>&1 || useradd --system --user-group --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$VUSER"
usermod -aG "$VGROUP" "$OWNER"
install -d -o "$VUSER" -g "$VUSER" -m 0700 "$STATE"
install -d -o root -g root -m 0755 "$LIB" "$CONFD"
install -o root -g root -m 0644 "$ENGINE" "$LIB/engine.pyz"
cat > "$CONFD/config.json" <<EOF
{"schema": "alharazin-verifier-config/1", "client_uid": $OWNER_UID, "socket": "/run/alharazin-verifier/sock", "state_dir": "$STATE"}
EOF
chown root:root "$CONFD/config.json"; chmod 0644 "$CONFD/config.json"
cat > "$UNIT" <<EOF
[Unit]
Description=Alharazin Security verifier (H-05 separation)
After=network.target

[Service]
User=$VUSER
Group=$VGROUP
RuntimeDirectory=alharazin-verifier
RuntimeDirectoryMode=0750
UMask=0077
ExecStart=$PY -I $LIB/engine.pyz verifier serve --config $CONFD/config.json
Restart=on-failure
RestartPreventExitStatus=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
ReadWritePaths=$STATE

[Install]
WantedBy=multi-user.target
EOF
chown root:root "$UNIT"; chmod 0644 "$UNIT"
systemctl daemon-reload
systemctl enable --now alharazin-verifier.service

cat <<EOF
Done. Next (all owner steps):
 1. Log out and in again (or 'newgrp $VGROUP') so your user is in $VGROUP.
 2. Docker for the verifier (not done here; without it every verification is refused, fail closed): rootless Docker for $VUSER,
    e.g. 'sudo loginctl enable-linger $VUSER' and dockerd-rootless-setuptool.sh run as $VUSER; load the digest-pinned images your plans
    name; add "docker_host": "unix:///run/user/$(id -u "$VUSER")/docker.sock" to $CONFD/config.json; 'sudo systemctl restart alharazin-verifier'.
    Do not add $VUSER or your own user to the 'docker' group: that group gives root without a password, and doctor fails on it.
 3. Approve a plan (only plans you authorized; the file name is its fingerprint):
    sudo install -o $VUSER -g $VUSER -m 0400 <plan.json> $STATE/plans/<sha256>.json
 4. Check: alharazin-security verifier doctor --socket /run/alharazin-verifier/sock --expect-user $VUSER
EOF
