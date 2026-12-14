"""Dependency source review (verification cycle, matrix row 23). Optional, OFF by default, stdlib only.

Purpose: let a reviewer read the source of a specific vulnerable dependency version (for example to check whether the vulnerable
function is the one the application calls). Rules, all enforced here:
  - offline by default: nothing is retrieved unless the caller passes allow_network=True (CLI: --allow-network, an explicit approval;
    exactly the bool True, any non-bool value raises ValueError) AND a pinned sha256 for the exact artifact; without both the request is refused, never retried another way
  - trusted sources only: https on files.pythonhosted.org (PyPI) or registry.npmjs.org (npm); no redirects to other hosts; no proxy
    variables are honoured; a size cap on the download (20 MiB) and a timeout
  - the artifact's sha256 must equal the pinned value BEFORE anything is extracted
  - extraction refuses absolute paths, `..`, symlinks, hard links, devices and FIFOs, and caps the entry count (5000, directories
    included), each file (5 MiB), the total (100 MiB, counted from bytes actually read; tar is streamed and its whole decompressed
    stream is bounded) and the compression ratio (200x past 8 MiB); nothing is ever executed, imported, installed or built
  - the output root is opened component by component without following user-owned symlinks (root-owned system links such as
    macOS /var are allowed); files and directories are created relative to directory descriptors with O_NOFOLLOW/O_EXCL in a fresh
    staging directory that is renamed into place only after everything validated; a refusal leaves no partial output
  - provenance (source URL or local path, sha256, sizes, refusals) is written next to the extracted tree; the extracted code is
    UNTRUSTED data for reviewers
A local archive (`local_path`) is accepted for offline review; it still needs the pinned sha256.

CLI (`alharazin-security dep-source`, see `cli()` below): strict per-ecosystem package/version validation, the artifact URL is
derived from (npm) or checked against (PyPI) the exact package and version on the ecosystem's own trusted host, and every run,
refused or not, writes an `alharazin-depsource/1` evidence record. Exit codes: 0 ok, 2 refused or invalid input, 3 sha256 mismatch.
"""
import hashlib
import io
import json
import os
import re
import secrets
import stat
import tarfile
import time
import zipfile
from typing import Dict, Optional
from urllib.parse import urlparse

TRUSTED_HOSTS = ("files.pythonhosted.org", "registry.npmjs.org")
MAX_DOWNLOAD = 20 << 20
MAX_FILES, MAX_FILE, MAX_TOTAL = 5000, 5 << 20, 100 << 20      # entries (directories included), one file, all content
MAX_RATIO, RATIO_FLOOR = 200, 8 << 20                       # uncompressed/compressed cap, enforced once past 8 MiB
TAR_OVERHEAD = 16 << 20                                     # tar headers + padding allowed on top of MAX_TOTAL
CHUNK = 64 << 10


class Refused(Exception):
    pass


class IntegrityError(Refused):
    """The artifact's sha256 differs from the pinned value (nothing was extracted)."""


def _fetch(url: str, timeout: int = 60) -> bytes:
    u = urlparse(url)
    if u.scheme != "https" or u.hostname not in TRUSTED_HOSTS or u.username or u.password or (u.port not in (None, 443)):
        raise Refused(f"untrusted source {url!r}: only https on {', '.join(TRUSTED_HOSTS)}")
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            raise Refused("redirects are not followed")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    with opener.open(urllib.request.Request(url, headers={"User-Agent": "alharazin-security-depsource"}), timeout=timeout) as r:
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise Refused("download larger than 20 MiB")
    return data


def _safe_name(name: str) -> str:
    n = name.replace("\\", "/")
    if n.startswith("/") or any(p == ".." for p in n.split("/")) or "\0" in n or (len(n) > 1 and n[1] == ":"):
        raise Refused(f"unsafe path in archive: {name!r}")
    return "/".join(p for p in n.split("/") if p not in ("", "."))


_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _opendir(name: str, dir_fd: int) -> int:
    return os.open(name, _DIR, dir_fd=dir_fd)


def _open_dest_dir(path: str) -> int:
    """Open (creating missing parts, 0700) the directory `path` one component at a time with O_NOFOLLOW, relative to the
    previous directory descriptor. A symlink on the way is followed only when root owns it and it sits in a root-owned
    directory no one else can write (system links such as macOS /tmp and /var); any other symlink is refused."""
    todo = [c for c in os.path.abspath(path).split("/") if c][::-1]
    fd, steps = os.open("/", _DIR), 0
    try:
        while todo:
            comp = todo.pop()
            steps += 1
            if steps > 256:
                raise Refused(f"too many symlinks or retries resolving the destination {path!r}")
            try:
                nfd = _opendir(comp, fd)
            except FileNotFoundError:
                try:
                    os.mkdir(comp, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                todo.append(comp)                                  # open it on the next turn (re-checked like any other)
                continue
            except OSError:
                st, ds = os.stat(comp, dir_fd=fd, follow_symlinks=False), os.fstat(fd)
                if not stat.S_ISLNK(st.st_mode):
                    raise Refused(f"destination component {comp!r} of {path!r} is not a directory")
                if st.st_uid != 0 or ds.st_uid != 0 or ds.st_mode & 0o022:
                    raise Refused(f"destination {path!r} goes through a symlink not owned by root ({comp!r}); use the real path")
                target = os.readlink(comp, dir_fd=fd)
                if target.startswith("/"):
                    os.close(fd)
                    fd = os.open("/", _DIR)
                todo.extend([c for c in target.split("/") if c][::-1])
                continue
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _remove_at(parent_fd: int, name: str) -> None:
    """Remove `name` under parent_fd recursively without following symlinks (best effort)."""
    try:
        fd = _opendir(name, parent_fd)
    except OSError:
        try:
            os.unlink(name, dir_fd=parent_fd)
        except OSError:
            pass
        return
    try:
        for e in list(os.scandir(fd)):
            if e.is_dir(follow_symlinks=False):
                _remove_at(fd, e.name)
            else:
                os.unlink(e.name, dir_fd=fd)
    except OSError:
        pass
    finally:
        os.close(fd)
    try:
        os.rmdir(name, dir_fd=parent_fd)
    except OSError:
        pass


class _Bounded:
    """Read-only view of a (decompressed) stream that refuses once more than `cap` bytes have been read."""
    def __init__(self, f, cap: int):
        self.f, self.cap, self.n = f, cap, 0

    def read(self, size: int = -1) -> bytes:
        left = self.cap - self.n + 1
        b = self.f.read(left if size is None or size < 0 else min(size, left))
        self.n += len(b)
        if self.n > self.cap:
            raise Refused("archive expands beyond the uncompressed size or compression-ratio limit")
        return b


def _decompressed(data: bytes):
    import bz2
    import gzip
    import lzma
    raw = io.BytesIO(data)
    if data[:2] == b"\x1f\x8b":
        return gzip.GzipFile(fileobj=raw, mode="rb")
    if data[:3] == b"BZh":
        return bz2.BZ2File(raw, "rb")
    if data[:6] == b"\xfd7zXZ\x00":
        return lzma.LZMAFile(raw, "rb")
    return raw


def _extract(data: bytes, root_fd: int) -> Dict:
    """Extract into the directory open as root_fd (a fresh staging directory). Every member (directories included) counts
    against MAX_FILES; content bytes are counted as they are read, in chunks, against MAX_FILE, MAX_TOTAL and the ratio cap."""
    import lzma
    import zlib
    members, files, total = 0, 0, 0
    ratio_cap = max(MAX_RATIO * len(data), RATIO_FLOOR)

    def member(name: str) -> str:
        nonlocal members
        members += 1
        if members > MAX_FILES:
            raise Refused(f"archive has more than {MAX_FILES} entries")
        return _safe_name(name)

    def write(rel: str, src) -> None:
        nonlocal files, total
        parts, fds, d = rel.split("/"), [], root_fd
        try:
            for p in parts[:-1]:
                try:
                    os.mkdir(p, 0o700, dir_fd=d)
                except FileExistsError:
                    pass
                d = _opendir(p, d)                                 # O_NOFOLLOW|O_DIRECTORY: a planted symlink fails here
                fds.append(d)
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400, dir_fd=d)
            files, size = files + 1, 0
            with os.fdopen(fd, "wb") as fh:
                while True:
                    chunk = src.read(CHUNK) if src else b""
                    if not chunk:
                        break
                    size, total = size + len(chunk), total + len(chunk)
                    if size > MAX_FILE or total > MAX_TOTAL:
                        raise Refused("archive exceeds the per-file or total size limits")
                    if total > ratio_cap:
                        raise Refused("archive exceeds the compression-ratio limit")
                    fh.write(chunk)
        finally:
            for x in fds:
                os.close(x)

    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                infos = z.infolist()                               # zip has a central directory; count before reading
                if len(infos) > MAX_FILES:
                    raise Refused(f"archive has more than {MAX_FILES} entries")
                for i in infos:
                    rel = member(i.filename)
                    mode = (i.external_attr >> 16) & 0o170000
                    if mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                        raise Refused(f"special entry in archive: {i.filename!r}")
                    if i.is_dir() or not rel:
                        continue
                    if i.file_size > MAX_FILE:
                        raise Refused("archive member larger than 5 MiB")
                    with z.open(i) as f:
                        write(rel, f)
        else:
            stream = _Bounded(_decompressed(data), min(MAX_TOTAL + TAR_OVERHEAD, ratio_cap))
            with tarfile.open(fileobj=stream, mode="r|") as tf:   # streamed: one header at a time, never getmembers()
                for m in tf:
                    rel = member(m.name)
                    if m.isdir():
                        continue
                    if not m.isreg():                              # symlinks, hard links, devices, FIFOs
                        raise Refused(f"link or special entry in archive: {m.name!r}")
                    if m.size > MAX_FILE:
                        raise Refused("archive member larger than 5 MiB")
                    f = tf.extractfile(m)
                    if rel:
                        write(rel, f)
    except (OSError, EOFError, tarfile.TarError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, NotImplementedError,
            RuntimeError) as e:
        raise Refused(f"archive refused during extraction: {e}") from e
    return {"files": files, "entries": members, "bytes": total}


def review_source(out_dir: str, ecosystem: str, name: str, version: str, sha256: str, url: Optional[str] = None,
                  local_path: Optional[str] = None, allow_network: bool = False, account: Optional[Dict] = None) -> Dict:
    """Retrieve (or read locally), verify and safely extract one dependency artifact for review. Raises Refused on any rule.
    allow_network must be exactly True to approve network retrieval (or False); any other value raises ValueError.
    `account`, when given, receives the source, the bytes read and the actual sha256 as soon as they are known (also on refusal)."""
    if not isinstance(allow_network, bool):
        raise ValueError(f"allow_network must be True or False, not {allow_network!r}")
    if not isinstance(sha256, str) or len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
        raise Refused("a pinned sha256 (64 lowercase hex) is required")
    for v in (ecosystem, name, version):
        if not isinstance(v, str) or not v or len(v) > 200 or ".." in v or v.startswith("/") or "\0" in v or "\\" in v:
            raise Refused("ecosystem, name and version must be plain strings")
    if local_path:
        if not stat.S_ISREG(os.stat(local_path).st_mode):
            raise Refused("the local archive must be a regular file")
        with open(local_path, "rb") as fh:
            data = fh.read(MAX_DOWNLOAD + 1)
        if len(data) > MAX_DOWNLOAD:
            raise Refused("archive larger than 20 MiB")
        source = {"kind": "local", "path": os.path.basename(local_path)}
    else:
        if not allow_network:
            raise Refused("network retrieval is off by default; pass allow_network=True (CLI --allow-network) to approve it")
        if not url:
            raise Refused("a URL on a trusted registry is required")
        data = _fetch(url)
        source = {"kind": "network", "url": url}
    got = hashlib.sha256(data).hexdigest()
    if account is not None:
        account.update(source=source, bytes_in=len(data), sha256_actual=got)
    if got != sha256:
        raise IntegrityError(f"sha256 mismatch: expected {sha256}, got {got}; nothing extracted")
    safe = f"{ecosystem}-{name}-{version}".replace("/", "_").replace("@", "")
    dest = os.path.join(out_dir, "dependency-sources", safe)
    parent_fd = _open_dest_dir(os.path.dirname(dest))
    try:
        try:
            os.stat(safe, dir_fd=parent_fd, follow_symlinks=False)
            raise Refused(f"{dest} already exists")
        except FileNotFoundError:
            pass
        # Everything is built in a fresh staging directory beside the destination and renamed into place only after it all
        # validated; any refusal removes the staging directory, so no partial output remains. (rename() over a directory that
        # appeared meanwhile succeeds only if it is empty, which loses nothing; a non-empty one or a symlink makes it fail.)
        staging = f".staging-{secrets.token_hex(8)}"
        os.mkdir(staging, 0o700, dir_fd=parent_fd)
        try:
            sfd = _opendir(staging, parent_fd)
            try:
                os.mkdir("src", 0o700, dir_fd=sfd)
                src_fd = _opendir("src", sfd)
                try:
                    stats = _extract(data, src_fd)
                finally:
                    os.close(src_fd)
                prov = {"ecosystem": ecosystem, "name": name, "version": version, "sha256": got, "size": len(data), "source": source,
                        "extracted": stats, "executed": False,
                        "note": "untrusted third-party code, extracted for reading only; nothing was run or installed"}
                pfd = os.open("provenance.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=sfd)
                with os.fdopen(pfd, "w", encoding="utf-8") as fh:
                    json.dump(prov, fh, indent=1)
            finally:
                os.close(sfd)
            try:
                os.rename(staging, safe, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            except OSError as e:
                raise Refused(f"cannot move the extracted tree into place at {dest}: {e}") from e
        except BaseException:
            _remove_at(parent_fd, staging)
            raise
    finally:
        os.close(parent_fd)
    return dict(prov, path=dest)


# --- CLI: `alharazin-security dep-source` (matrix row 23) -------------------------------------------------------------------
SCHEMA = "alharazin-depsource/1"
_NAME = {"pypi": re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?"),                       # PEP 508 project name
         "npm": re.compile(r"(?:@[a-z0-9][a-z0-9._-]{0,99}/)?[a-z0-9][a-z0-9._-]{0,99}")}             # npm name, optional scope
_VERSION = {"pypi": re.compile(r"[0-9][0-9A-Za-z.+!_-]{0,63}"),
            "npm": re.compile(r"[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-[0-9A-Za-z.-]{1,64})?(?:\+[0-9A-Za-z.-]{1,64})?")}
_PYPI_URL = re.compile(r"https://files\.pythonhosted\.org/packages/(?:[A-Za-z0-9_.+!-]+/)+([A-Za-z0-9_.+!-]+)")


def validate_request(ecosystem: str, name: str, version: str) -> None:
    """Exact package and version only: ecosystem grammar, fullmatch (no trailing newline), no '..', no URL, path or option."""
    if ecosystem not in _NAME:
        raise Refused(f"ecosystem must be one of {sorted(_NAME)}")
    if not isinstance(name, str) or not _NAME[ecosystem].fullmatch(name) or ".." in name:
        raise Refused(f"invalid {ecosystem} package name {name!r}: a plain registry name is required (no URL, path, '..' or option)")
    if not isinstance(version, str) or not _VERSION[ecosystem].fullmatch(version) or ".." in version:
        raise Refused(f"invalid {ecosystem} version {version!r}: one exact version is required (no range, path or '..')")


def _norm(s: str) -> str:
    return re.sub(r"[-_.]+", "-", s).lower()


def artifact_url(ecosystem: str, name: str, version: str, url: Optional[str]) -> str:
    """The only URL the CLI may fetch: npm's is derived from name and version; PyPI's must be a files.pythonhosted.org file
    whose name is this exact project and version (sdist or wheel)."""
    if ecosystem == "npm":
        if url:
            raise Refused("for npm the URL is derived from --package and --version on registry.npmjs.org; --url is not accepted")
        return f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
    if not url:
        raise Refused("PyPI needs --url: the exact https://files.pythonhosted.org/packages/... file URL of this version")
    m = _PYPI_URL.fullmatch(url)
    if not m or ".." in url:
        raise Refused(f"untrusted or malformed PyPI URL {url!r}: only https://files.pythonhosted.org/packages/... file URLs")
    fn, dist, ver = m.group(1), "", None
    if fn.endswith(".whl"):
        parts = fn[:-4].split("-")
        if len(parts) in (5, 6):
            dist, ver = parts[0], parts[1]
    else:
        for ext in (".tar.gz", ".zip"):
            if fn.endswith(ext):
                dist, _, ver = fn[:-len(ext)].rpartition("-")
    if not dist or _norm(dist) != _norm(name) or ver != version:
        raise Refused(f"the URL file {fn!r} is not {name} {version} (sdist .tar.gz/.zip or wheel)")
    return url


def _write_evidence(out: str, ev: Dict) -> str:
    """Write the record to <out>/depsource-evidence/<UTC time>-<random>.json: a fresh file (O_EXCL), no symlinks followed."""
    d = os.path.join(out, "depsource-evidence")
    fd = _open_dest_dir(d)
    try:
        name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + f"-{secrets.token_hex(4)}.json"
        ffd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        with os.fdopen(ffd, "w", encoding="utf-8") as fh:
            json.dump(ev, fh, indent=1)
    finally:
        os.close(fd)
    return os.path.join(d, name)


def cli(a) -> int:
    """`dep-source`: argparse namespace with ecosystem, package, version, sha256, out, archive, url, allow_network.
    Network use needs the explicit --allow-network flag; no environment variable or config can turn it on."""
    import sys
    t0, acct = time.monotonic(), {}
    ev = {"schema": SCHEMA, "ecosystem": a.ecosystem, "package": a.package, "version": a.version, "sha256_pinned": a.sha256,
          "network_approved": a.allow_network is True, "status": "refused", "exit_code": 2, "source": None,
          "sha256_actual": None, "sha256_verified": False, "refusals": [], "tree": None, "provenance": None,
          "resources": {"bytes_downloaded": 0, "bytes_read_local": 0, "bytes_extracted": 0, "entries": 0, "files": 0,
                        "duration_seconds": None},
          "limits": {"max_download_bytes": MAX_DOWNLOAD, "max_entries": MAX_FILES, "max_file_bytes": MAX_FILE,
                     "max_total_bytes": MAX_TOTAL, "max_ratio": MAX_RATIO, "ratio_floor_bytes": RATIO_FLOOR},
          "executed": False,
          "execution_statement": "nothing from the package was executed, imported, installed or built (no setup.py, no npm "
                                 "scripts); the extracted files are untrusted data for reading only"}
    try:
        validate_request(a.ecosystem, a.package, a.version)
        if a.archive and a.allow_network:
            raise Refused("give either --archive (offline) or --allow-network, not both")
        if a.archive:
            if a.url:
                raise Refused("--url is only used with --allow-network")
            kw = {"local_path": a.archive}
        elif a.allow_network is not True:
            raise Refused("offline by default: give a local --archive, or approve retrieval explicitly with --allow-network; "
                          "nothing was fetched")
        else:
            kw = {"url": artifact_url(a.ecosystem, a.package, a.version, a.url), "allow_network": True}
        r = review_source(a.out, a.ecosystem, a.package, a.version, a.sha256, account=acct, **kw)
        ev.update(status="ok", exit_code=0, sha256_verified=True, tree=os.path.join(r["path"], "src"),
                  provenance=os.path.join(r["path"], "provenance.json"))
        ev["resources"].update(bytes_extracted=r["extracted"]["bytes"], entries=r["extracted"]["entries"],
                               files=r["extracted"]["files"])
    except IntegrityError as e:
        ev.update(status="integrity_failure", exit_code=3)
        ev["refusals"].append(str(e))
    except (Refused, ValueError, OSError) as e:
        ev["refusals"].append(str(e) if isinstance(e, Refused) else f"{type(e).__name__}: {e}")
    src = acct.get("source")
    if src:
        ev["source"] = dict(src, path=os.path.abspath(a.archive)) if src["kind"] == "local" else src
        ev["sha256_actual"] = acct["sha256_actual"]
        ev["resources"]["bytes_downloaded" if src["kind"] == "network" else "bytes_read_local"] = acct["bytes_in"]
    ev["resources"]["duration_seconds"] = round(time.monotonic() - t0, 3)
    try:
        ev["evidence_file"] = _write_evidence(a.out, ev)
    except (Refused, OSError) as e:
        ev["refusals"].append(f"evidence record not written: {e}")
        ev.update(status="refused" if ev["exit_code"] == 0 else ev["status"], exit_code=ev["exit_code"] or 2)
    print(json.dumps(ev, indent=1))
    for msg in ev["refusals"]:
        print(f"alharazin-security: dep-source refused: {msg}", file=sys.stderr)
    return ev["exit_code"]
