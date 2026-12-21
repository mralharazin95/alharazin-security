#!/usr/bin/env bash
# Alharazin Security, H-05: run the verifier service under a SEPARATE OS identity (macOS, launchd).
#
# OWNER ACTION. Read this whole file first, then run it yourself:
#     sudo bash scripts/h05/setup-macos.sh <your-short-user-name> <path/to/engine.pyz>
# (engine.pyz: python3 scripts/build_engine.py; it must be the same build that made your fix plans.)
#
# It creates exactly:
#   - the hidden user and group _alhverify (no shell, no password, uid/gid in 450-499) and the group _alhvclients (you are added to it);
#   - /usr/local/var/alharazin-verifier (_alhverify, 0700): signing key, approved plans, evidence; nobody else can read it;
#   - /usr/local/var/run/alharazin-verifier (_alhverify:_alhvclients, 0750): the socket;
#   - /usr/local/libexec/alharazin-security/engine.pyz (root, 0644): the code the service runs, which your user cannot change;
#   - /usr/local/etc/alharazin-verifier/config.json (root, 0644);
#   - /Library/LaunchDaemons/org.alharazin.verifier.plist, loaded now.
# It does not install Docker, change sudoers, or touch your files. Removal: docs/security/H05_VERIFIER.md. Untested on a real Mac (see there).
if [ "$(id -u)" != "0" ]; then echo "setup-macos.sh: run it as root (sudo), after reading it; nothing was changed" >&2; exit 2; fi
set -euo pipefail
[ "$(uname -s)" = "Darwin" ] || { echo "setup-macos.sh: macOS only" >&2; exit 2; }
OWNER="${1:?usage: setup-macos.sh <owner-short-name> <engine.pyz>}"
ENGINE="${2:?usage: setup-macos.sh <owner-short-name> <engine.pyz>}"
PY="${PYTHON:-/Library/Developer/CommandLineTools/usr/bin/python3}"
VUSER=_alhverify
VGROUP=_alhvclients
STATE=/usr/local/var/alharazin-verifier
RUN=/usr/local/var/run/alharazin-verifier
LIB=/usr/local/libexec/alharazin-security
CONFD=/usr/local/etc/alharazin-verifier
PLIST=/Library/LaunchDaemons/org.alharazin.verifier.plist

id "$OWNER" >/dev/null 2>&1 || { echo "no such user: $OWNER" >&2; exit 2; }
[ "$OWNER" != "root" ] && [ "$OWNER" != "$VUSER" ] || { echo "the owner must be your normal login, not root or $VUSER" >&2; exit 2; }
[ -f "$ENGINE" ] && [ ! -L "$ENGINE" ] || { echo "engine archive not found (or a symlink): $ENGINE" >&2; exit 2; }
[ "$(stat -f %u "$PY")" = "0" ] || { echo "$PY is not owned by root (Homebrew pythons belong to your user); use PYTHON=<root-owned python3>" >&2; exit 2; }
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "python 3.9 or newer is required" >&2; exit 2; }
OWNER_UID="$(id -u "$OWNER")"

used_ids() { dscl . -list /Users UniqueID | awk '{print $2}'; dscl . -list /Groups PrimaryGroupID | awk '{print $2}'; }
pick_id() {
  local i=450
  while used_ids | grep -qx "$i"; do i=$((i + 1)); [ "$i" -lt 500 ] || { echo "no free id in 450-499" >&2; exit 2; }; done
  echo "$i"
}
dscl . -read "/Groups/$VUSER" >/dev/null 2>&1 || dseditgroup -o create -i "$(pick_id)" -r "Alharazin Security verifier" "$VUSER"
GID="$(dscl . -read "/Groups/$VUSER" PrimaryGroupID | awk '{print $2}')"
if ! dscl . -read "/Users/$VUSER" >/dev/null 2>&1; then
  VID="$(pick_id)"
  dscl . -create "/Users/$VUSER"
  dscl . -create "/Users/$VUSER" UniqueID "$VID"
  dscl . -create "/Users/$VUSER" PrimaryGroupID "$GID"
  dscl . -create "/Users/$VUSER" UserShell /usr/bin/false
  dscl . -create "/Users/$VUSER" NFSHomeDirectory /var/empty
  dscl . -create "/Users/$VUSER" RealName "Alharazin Security verifier"
  dscl . -create "/Users/$VUSER" Password '*'
  dscl . -create "/Users/$VUSER" IsHidden 1
fi
dscl . -read "/Groups/$VGROUP" >/dev/null 2>&1 || dseditgroup -o create -i "$(pick_id)" -r "Alharazin Security verifier clients" "$VGROUP"
dseditgroup -o edit -a "$OWNER" -t user "$VGROUP"
dseditgroup -o edit -a "$VUSER" -t user "$VGROUP"

install -d -o root -g wheel -m 0755 "$LIB" "$CONFD" /usr/local/var/run
install -d -o "$VUSER" -g "$VUSER" -m 0700 "$STATE"
install -d -o "$VUSER" -g "$VGROUP" -m 0750 "$RUN"          # BSD: the socket inherits this directory's group
install -o root -g wheel -m 0644 "$ENGINE" "$LIB/engine.pyz"
cat > "$CONFD/config.json" <<EOF
{"schema": "alharazin-verifier-config/1", "client_uid": $OWNER_UID, "socket": "$RUN/sock", "state_dir": "$STATE"}
EOF
chown root:wheel "$CONFD/config.json"; chmod 0644 "$CONFD/config.json"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>org.alharazin.verifier</string>
  <key>UserName</key><string>$VUSER</string>
  <key>GroupName</key><string>$VUSER</string>
  <key>ProgramArguments</key>
  <array><string>$PY</string><string>-I</string><string>$LIB/engine.pyz</string><string>verifier</string><string>serve</string><string>--config</string><string>$CONFD/config.json</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
  <key>Umask</key><integer>63</integer>
  <key>WorkingDirectory</key><string>$STATE</string>
  <key>EnvironmentVariables</key><dict><key>HOME</key><string>$STATE</string><key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin</string></dict>
  <key>StandardErrorPath</key><string>$STATE/service.log</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"; chmod 0644 "$PLIST"
plutil -lint "$PLIST"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"

cat <<EOF
Done. Next (all owner steps):
 1. Log out and in again so your user is in $VGROUP.
 2. Docker for the verifier (not done here; without it every verification is refused, fail closed): Docker Desktop belongs to your user, so
    $VUSER needs its own engine (for example a Colima or Podman machine started as $VUSER) with the digest-pinned images your plans name;
    add "docker_host": "unix://<its socket>" to $CONFD/config.json and run 'sudo launchctl kickstart -k system/org.alharazin.verifier'.
 3. Approve a plan (only plans you authorized; the file name is its fingerprint):
    sudo install -o $VUSER -g $VUSER -m 0400 <plan.json> $STATE/plans/<sha256>.json
 4. Check: alharazin-security verifier doctor --socket $RUN/sock --expect-user $VUSER
    Your user is an admin: doctor will warn that an agent which obtains sudo can become $VUSER. Run the coding agent as a non-admin user.
EOF
