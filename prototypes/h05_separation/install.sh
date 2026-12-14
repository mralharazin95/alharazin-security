#!/bin/sh
# H-05 prototype install/removal. DISPOSABLE CONTAINERS ONLY: it creates and deletes OS users, groups and directories, so it refuses to
# run anywhere but inside a Linux container that was explicitly marked disposable. It never runs on the owner's macOS host.
#   install.sh install separated|same-user <src-dir>
#   install.sh remove
#   install.sh verify-removed
# Idempotent: install twice gives the same state; remove twice is a no-op the second time.
set -eu

refuse() { echo "install.sh: REFUSING: $*" >&2; exit 2; }
[ "$(uname -s)" = "Linux" ] || refuse "not Linux (this never runs on the macOS host)"
[ -f /.dockerenv ] || [ -f /run/.containerenv ] || refuse "no /.dockerenv or /run/.containerenv: not inside a container"
[ "${H05_DISPOSABLE:-}" = "1" ] || refuse "H05_DISPOSABLE=1 not set: the container was not declared disposable"
[ "$(id -u)" = "0" ] || refuse "must start as root inside the container (to create the users), then every component drops to its own uid"

USERS="alh-verify alh-ctl alh-agent alh-same alh-intruder"
STATE=/var/lib/alh-verify-fs/state   # service state; run_tests.sh mounts /var/lib/alh-verify-fs as its own tmpfs (review F2)
DIRS="/opt/alh-h05 $STATE /var/lib/alh-ctl /var/lib/alh-snap /run/alh-verify /home/alh-agent /home/alh-same"
CONF=/etc/alh-h05.json

mkuser() {  # name, extra useradd args...
  n=$1; shift
  id -u "$n" >/dev/null 2>&1 || useradd "$@" "$n"
}

as_user() { u=$1; shift; setpriv --reuid="$u" --regid="$u" --init-groups --no-new-privs --inh-caps=-all "$@"; }

install_() {
  mode=$1; src=$2
  getent group alh-sock >/dev/null || groupadd --system alh-sock
  if [ "$mode" = separated ]; then
    mkuser alh-verify --system --no-create-home --shell /usr/sbin/nologin --user-group --groups alh-sock
    mkuser alh-ctl    --system --no-create-home --shell /usr/sbin/nologin --user-group --groups alh-sock
    mkuser alh-agent  --create-home --shell /bin/sh --user-group
    SVC=alh-verify CTL=alh-ctl AGENT=alh-agent
  elif [ "$mode" = same-user ]; then
    mkuser alh-same   --create-home --shell /bin/sh --user-group --groups alh-sock
    SVC=alh-same CTL=alh-same AGENT=alh-same
  else
    refuse "unknown mode $mode"
  fi
  # test-only principal: member of the socket group (so it can reach the socket) but NOT the configured client uid -> SO_PEERCRED test
  mkuser alh-intruder --system --no-create-home --shell /usr/sbin/nologin --user-group --groups alh-sock

  install -d -o root -g root -m 0755 /opt/alh-h05
  for f in common.py service.py client.py attacks.py; do install -o root -g root -m 0644 "$src/$f" /opt/alh-h05/$f; done
  # key 0400 + ledger + head: service only, on a filesystem of its own when /var/lib/alh-verify-fs is a separate mount, so the agent
  # cannot exhaust the space the service writes to by inflating the snapshot or the controller state (review F2)
  install -d -o root -g root -m 0755 /var/lib/alh-verify-fs
  install -d -o "$SVC" -g "$SVC" -m 0700 "$STATE"
  install -d -o "$SVC" -g alh-sock -m 0750 /run/alh-verify            # socket dir: service + socket group only
  install -d -o "$CTL" -g "$CTL" -m 0700 /var/lib/alh-ctl             # controller state (pending nonce, last accepted seq)
  # snapshot: controller writes, service reads, agent nothing. setgid (files inherit the service group) is set while root still owns the
  # dir: without CAP_FSETID a later chmod by root cannot set it on a dir whose group root is not in; chown keeps it on directories.
  mkdir -p /var/lib/alh-snap && chown root:root /var/lib/alh-snap && chmod 2750 /var/lib/alh-snap && chown "$CTL:$SVC" /var/lib/alh-snap
  AH=$(getent passwd "$AGENT" | cut -d: -f6)
  chmod 0755 "$AH"
  install -d -o "$AGENT" -g "$AGENT" -m 0755 "$AH/ws"                  # agent workspace: controller may read it to snapshot

  python3 -I -B - "$mode" "$SVC" "$CTL" "$AGENT" "$AH" <<'EOF'
import grp, json, os, pwd, sys
mode, svc, ctl, agent, ah = sys.argv[1:]
cfg = {"mode": mode, "service_uid": pwd.getpwnam(svc).pw_uid, "client_uid": pwd.getpwnam(ctl).pw_uid,
       "agent_uid": pwd.getpwnam(agent).pw_uid, "sock_gid": grp.getgrnam("alh-sock").gr_gid,
       "users": {"service": svc, "controller": ctl, "agent": agent, "intruder": "alh-intruder"},
       "sock": "/run/alh-verify/sock", "state_dir": "/var/lib/alh-verify-fs/state", "snapshot": "/var/lib/alh-snap",
       "ctl_state": "/var/lib/alh-ctl", "agent_home": ah, "agent_ws": ah + "/ws"}
tmp = "/etc/alh-h05.json.tmp"
with open(tmp, "w") as f:
    json.dump(cfg, f, indent=1)
os.chmod(tmp, 0o644)
os.rename(tmp, "/etc/alh-h05.json")
EOF
  as_user "$SVC" python3 -I -B /opt/alh-h05/service.py init
  echo "install.sh: installed ($mode)"
}

remove_() {
  for u in $USERS; do
    uid=$(id -u "$u" 2>/dev/null) || continue
    for p in /proc/[0-9]*; do
      if [ "$(stat -c %u "$p" 2>/dev/null)" = "$uid" ]; then kill -KILL "${p#/proc/}" 2>/dev/null || true; fi
    done
  done
  sleep 0.3
  for u in $USERS; do if id -u "$u" >/dev/null 2>&1; then userdel "$u"; fi; done
  for g in $USERS alh-sock; do if getent group "$g" >/dev/null; then groupdel "$g"; fi; done
  rm -rf $DIRS "$CONF" "$CONF.tmp"
  rmdir /var/lib/alh-verify-fs 2>/dev/null || true        # a mountpoint stays (owned by the container runtime); a plain dir goes
  echo "install.sh: removed"
}

verify_removed() {
  bad=0
  for u in $USERS; do if id -u "$u" >/dev/null 2>&1; then echo "left: user $u"; bad=1; fi; done
  for g in $USERS alh-sock; do if getent group "$g" >/dev/null; then echo "left: group $g"; bad=1; fi; done
  for d in $DIRS $CONF; do if [ -e "$d" ]; then echo "left: $d"; bad=1; fi; done
  if [ $bad = 0 ]; then echo "install.sh: verified clean"; fi
  return $bad
}

case "${1:-}" in
  install) install_ "$2" "$3" ;;
  remove) remove_ ;;
  verify-removed) verify_removed ;;
  *) echo "usage: install.sh install separated|same-user <src> | remove | verify-removed" >&2; exit 64 ;;
esac
