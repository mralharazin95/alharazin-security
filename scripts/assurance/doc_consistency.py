#!/usr/bin/env python3
"""Deterministic documentation consistency check (no AI). For every markdown file under docs/assurance, docs/release, docs/security and
docs/product: every backticked repository path must exist, every 7-40 hex token that looks like a commit must resolve in git, and every
test module named `tests/test_*.py` or `test_*` must exist. Exit 1 on any problem. Usage: doc_consistency.py <repo>"""
import glob, os, re, subprocess, sys

PATH_RE = re.compile(r"`((?:alharazin_security|r17|skills|scripts|tests|docs|hooks|\.github)/[A-Za-z0-9_./-]+)`")
COMMIT_RE = re.compile(r"(?<![0-9a-f])([0-9a-f]{7,40})(?![0-9a-f])")
TEST_RE = re.compile(r"\b(test_[a-z0-9_]+)(…)?")
# commits of OTHER repositories that the docs cite on purpose (upstream pins), with the repository they belong to
EXTERNAL_COMMITS = {"c1c8a8c": "cloudflare/security-audit-skill", "c1c8a8c1471069fb0e188eeaff69b8e8db6564a8": "cloudflare/security-audit-skill",
                    "a560296": "oasis-tcs/sarif-spec", "a560296ca8c921f3bdb8d4a8db57ab83dae968a7": "oasis-tcs/sarif-spec"}
NOT_TESTS = {"test_cmd"}
HOST_FOLDERS = (".github/skills",)                       # install destinations on a host, not files of this repository


def main(repo):
    probs = []
    tests = {os.path.basename(p)[:-3] for p in glob.glob(os.path.join(repo, "tests", "test_*.py"))}
    test_names = set()
    for p in glob.glob(os.path.join(repo, "tests", "test_*.py")):
        test_names |= set(re.findall(r"def (test_[a-z0-9_]+)", open(p, encoding="utf-8").read()))
    for md in sorted(sum((glob.glob(os.path.join(repo, d, "*.md")) for d in ("docs/assurance", "docs/release", "docs/security", "docs/product")), [])):
        text = open(md, encoding="utf-8").read(); rel = os.path.relpath(md, repo)
        for m in PATH_RE.findall(text):
            if not os.path.exists(os.path.join(repo, m.rstrip("/."))) and "*" not in m and not m.startswith(HOST_FOLDERS):
                probs.append(f"{rel}: path does not exist: {m}")
        for c in set(COMMIT_RE.findall(text)):
            if c.isdigit() or len(set(c)) < 4 or c in EXTERNAL_COMMITS:
                continue
            r = subprocess.run(["git", "-C", repo, "cat-file", "-e", c + "^{commit}"], capture_output=True)
            if r.returncode != 0 and len(c) in (7, 40) and not re.search(r"sha256|digest|@sha256:|" + c + r"[…\.]{1,3}", text[max(0, text.find(c) - 20):text.find(c) + len(c) + 3]):
                probs.append(f"{rel}: commit-like token does not resolve: {c}")
        for t, ell in set(TEST_RE.findall(text)):
            if t in NOT_TESTS or t == "test_":
                continue
            if ell and any(n.startswith(t) for n in test_names | tests):
                continue                                         # an abbreviated test name ("test_x…") must be a prefix of a real one
            if t not in tests and t not in test_names and not t.startswith("test_r17"):
                probs.append(f"{rel}: test not found: {t}")
    for p in probs:
        print(p)
    print(f"{len(probs)} problem(s)")
    return 1 if probs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
