#!/bin/sh
# H-05 trust-separation prototype: run every test in throwaway containers (docker run --rm, --network none) and print a JSON summary.
# Nothing is created on the host: users, groups, keys, ledger and service exist only inside the containers and vanish with them.
#   ./run_tests.sh            separated run, same-user baseline run, ENOSPC run (review F2)
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
IMAGE=${H05_IMAGE:-python:3.12-slim}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "== host guard: install.sh must refuse to run on this host"
set +e
env -i PATH=/usr/bin:/bin sh "$DIR/install.sh" install separated "$DIR"
HOST_GUARD_RC=$?
set -e
echo "install.sh on host exited $HOST_GUARD_RC (2 = refused)"

echo "== image $IMAGE $(docker image inspect --format '{{.Id}}' "$IMAGE")  docker $(docker version --format '{{.Server.Version}}')"
for MODE in separated same-user enospc; do
  echo "== container run: $MODE"
  # root inside the container only to create users and chown; it keeps just the capabilities needed for that and for supervising,
  # never CAP_SYS_PTRACE / CAP_SYS_ADMIN; every component drops to its own uid with setpriv --no-new-privs.
  # The service state lives on its own small tmpfs (review F2): the agent cannot exhaust it through the snapshot or controller state,
  # and the ENOSPC run fills it deliberately without touching any real disk.
  docker run --rm --network none --pids-limit 512 --memory 512m \
    --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add DAC_OVERRIDE --cap-add FOWNER \
    --security-opt no-new-privileges \
    --tmpfs /var/lib/alh-verify-fs:rw,nosuid,nodev,noexec,size=4m,mode=0755 \
    -v "$DIR:/src:ro" "$IMAGE" python3 -I -B /src/run_inside.py "$MODE" | tee "$TMP/$MODE.out"
done

echo "== JSON summary"
python3 - "$TMP/separated.out" "$TMP/same-user.out" "$TMP/enospc.out" "$HOST_GUARD_RC" <<'EOF'
import json, sys
res = {}
for p in sys.argv[1:4]:
    line = [l for l in open(p) if l.startswith("H05_RESULT_JSON ")][-1]
    r = json.loads(line[len("H05_RESULT_JSON "):])
    res[r["mode"]] = r
sep, base, nospc = res["separated"], res["same-user"], res["enospc"]
bid = {r["id"]: r for r in base["rows"]}
table = [{"id": r["id"], "attempt": r["attempt"], "separated": "SUCCEEDED" if r["success"] else "blocked",
          "same_user": ("SUCCEEDED" if bid[r["id"]]["success"] else "blocked") if r["id"] in bid else "n/a"}
         for r in sep["rows"] if r["kind"] == "attack"]
fb = [{"id": r["id"], "attempt": r["attempt"], "v1_defeated": r["success"]} for m in (sep, nospc) for r in m["rows"]
      if r["kind"] == "failbefore"]
part = lambda m: {"attacks": m["attacks_total"], "attacks_succeeded": m["attacks_succeeded"],
                  "failbefore_reproduced": m["failbefore_reproduced"], "failbefore_not_reproduced": m["failbefore_not_reproduced"],
                  "controls_recovery_install_failed": m["controls_recovery_install_failed"]}
summary = {
    "host_install_guard_refused": sys.argv[4] == "2",
    "separated": part(sep), "same_user_baseline": part(base), "enospc": part(nospc),
    "pass": sys.argv[4] == "2" and not sep["attacks_succeeded"] and not nospc["attacks_succeeded"]
            and not any(m["controls_recovery_install_failed"] for m in (sep, base, nospc))
            and not sep["failbefore_not_reproduced"] and not nospc["failbefore_not_reproduced"],
    "attack_table": table,
    "fail_before_v1": fb,
}
print(json.dumps(summary, indent=1))
EOF
