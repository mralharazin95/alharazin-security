"""Optional container sandbox for the commands that execute agent-written code (project tests and
security tests) and, with --sandbox-scope all, for the scanner and repair-agent subprocesses. Off by default. `auto` uses Docker when it works and otherwise runs unsandboxed and says so
in the evidence label. Only an explicit `docker` mode fails closed when Docker is missing.

The sandbox is not a proof of safety either: it limits what a test run can reach (no network, no capabilities,
read-only root, bounded memory and processes). By default (scope 'tests') the scanner and the repair agent are NOT run inside it; scope 'all' boxes them too and the report states which parts ran boxed.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional

MODES = ("off", "auto", "docker")


RUN_TAG_RE = re.compile(r"[a-z0-9][a-z0-9-]{3,63}")   # the runner's tag (alhrun-<8 hex>-<32 hex> = 48) must fit


@dataclass
class Sandbox:
    effective: str = "none"  # "docker" or "none"
    requested: str = "auto"
    image: str = "python:3.12-slim"
    binary: str = "docker"
    reason: str = ""
    role_mounts: dict = field(default_factory=dict)  # role -> [(host_dir_or_file, container_path, 'ro'|'rw')]; explicit, validated by parse_mount
    role_images: dict = field(default_factory=dict)  # role -> image (pin a tag or digest; e.g. a scanner image with semgrep)

    def label(self) -> str:
        return "docker (no network, caps dropped, read-only root)" if self.effective == "docker" else "unsandboxed"

    def wrap(self, argv: List[str], workdir: str, network: str = "none", workdir_mode: str = "rw",
             mounts: Optional[List[tuple]] = None, image: Optional[str] = None) -> List[str]:
        """Docker argv for `argv`. `workdir` is mounted at /work; `mounts` is a list of (host_dir, container_dir, 'ro'|'rw').
        network is 'none' (default) or 'bridge' (only for an agent that must reach a model API; the evidence label says so)."""
        if self.effective != "docker":
            return argv
        if network not in ("none", "bridge"):
            raise ValueError("network must be 'none' or 'bridge'")
        if workdir_mode not in ("ro", "rw"):
            raise ValueError("workdir_mode must be 'ro' or 'rw'")
        uid = os.getuid() if hasattr(os, "getuid") else 1000
        gid = os.getgid() if hasattr(os, "getgid") else 1000
        tmp = "/tmp"  # container-native: the only writable place inside the container (a small tmpfs); never the host tempdir  # nosec B108
        vols: List[str] = []
        for host, cont, mode in (mounts or []):
            vols += ["-v", f"{host}:{cont}:{mode}"]
        name = []
        tag = os.environ.get("ALHARAZIN_RUN_TAG", "")
        if RUN_TAG_RE.fullmatch(tag):
            # RR-4: a run tag set by the trusted runner names every container, so the runner can remove ones that outlive its timeout
            import secrets as _secrets
            name = ["--name", f"{tag}-{_secrets.token_hex(4)}"]
        return [self.binary, "run", "--rm"] + name + ["--network", network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--pids-limit", "256", "--memory", "1g", "--cpus", "2", "--read-only", "--tmpfs", f"{tmp}:rw,size=256m",
                "-u", f"{uid}:{gid}", "-e", f"HOME={tmp}", "-v", f"{workdir}:/work:{workdir_mode}"] + vols + ["-w", "/work", image or self.image] + argv


RESERVED_CONTAINER_PATHS = ("/work", "/out", "/brief")
FORBIDDEN_HOST_SUBSTR = ("docker.sock",)


def parse_mount(spec: str, default_mode: str = "ro") -> tuple:
    """'HOST:CONTAINER[:ro|rw]' -> (host, container, mode). Container paths must be absolute and not collide with the engine's own
    mounts; the host path must exist; the Docker socket and the filesystem root are refused; relative paths are refused so a mount never
    depends on the current directory. Default mode is read-only."""
    parts = spec.split(":")
    mode = default_mode
    if len(parts) >= 3 and parts[-1] in ("ro", "rw"):
        mode = parts[-1]; parts = parts[:-1]
    if len(parts) != 2:
        raise ValueError("mount must look like HOST:CONTAINER[:ro|rw]: " + spec)
    host, cont = parts
    if not os.path.isabs(host) or not os.path.isabs(cont):
        raise ValueError("mount paths must be absolute: " + spec)
    host = os.path.realpath(host)
    if host == os.sep or any(x in host for x in FORBIDDEN_HOST_SUBSTR):
        raise ValueError("refusing to mount the filesystem root or the Docker socket: " + spec)
    if not os.path.exists(host):
        raise ValueError("mount source does not exist on this machine: " + host)
    cont = os.path.normpath(cont)
    if cont == os.sep or any(cont == r or cont.startswith(r + "/") for r in RESERVED_CONTAINER_PATHS):
        raise ValueError("container path collides with an engine mount (/work, /out, /brief) or is the root: " + spec)
    return (host, cont, mode)


def docker_works(binary: str = "docker") -> Optional[str]:
    """Return None if the Docker daemon answers, else the reason it does not."""
    exe = shutil.which(binary)
    if not exe:
        return f"{binary} not found on PATH"
    try:
        p = subprocess.run([exe, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return str(e)
    return None if p.returncode == 0 else ("docker daemon not reachable: " + (p.stderr or p.stdout).strip()[:120])


def resolve(mode: str = "auto", image: str = "python:3.12-slim", binary: str = "docker") -> Sandbox:
    if mode not in MODES:
        raise ValueError(f"sandbox mode must be one of {MODES}")
    sb = Sandbox(requested=mode, image=image, binary=binary)
    if mode == "off":
        sb.reason = "disabled by user"
        return sb
    why = docker_works(binary)
    if why is None:
        sb.effective = "docker"
        return sb
    if mode == "docker":
        raise RuntimeError("--sandbox docker was requested but Docker is not usable (" + why + "). Failing closed: nothing was run.")
    sb.reason = why
    return sb


if __name__ == "__main__":  # self-check: python3 -m alharazin_security.sandbox [off|auto|docker]
    import sys
    mode = sys.argv[1] if len(sys.argv) > 1 else "auto"
    try:
        sb = resolve(mode)
    except (ValueError, RuntimeError) as e:
        print(f"sandbox: ERROR: {e}")
        sys.exit(2)
    print(f"requested={sb.requested} effective={sb.effective} reason={sb.reason or '-'} label={sb.label()}")
    if sb.effective == "docker":
        p = subprocess.run(sb.wrap(["python", "-c", "import sys; print('sandbox-ok python', sys.version.split()[0])"], os.getcwd()),
                           capture_output=True, text=True, timeout=600)
        print((p.stdout or p.stderr).strip()[:400])
        sys.exit(0 if p.returncode == 0 and "sandbox-ok" in p.stdout else 1)
    print("Docker not in use; test commands would run unsandboxed and the report says so.")
