#!/bin/sh
# Same for every arm: copy the arm's skills into the tmpfs HOME (the image keeps them read-only), then run the probe or the harness.
# stdout = the harness's own JSON; the last stderr line is the container's cgroup usage, read by the runner.
set -eu
mkdir -p "$HOME/.claude/skills"
for d in /opt/arm/skills/*/; do
  [ -d "$d" ] && cp -R "$d" "$HOME/.claude/skills/"
done
if [ "${1:-}" = "probe" ]; then
  exec python3 -I -B /opt/cmp/probe.py probe
fi
set +e
"$@"
rc=$?
python3 -I -B /opt/cmp/probe.py cgroup >&2
exit $rc
