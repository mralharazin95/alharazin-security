"""0.6.0 WP-S2 part 1: identity-checked reads of untrusted target files (matrix row 48; upstream security-audit-skill d6b2b07/23adadf
text-reviewed, not executed). `_io.same_file` (a device ID of 0 is unknown, a file ID of 0 never matches), `_io.open_regular` (lstat, open
O_NOFOLLOW|O_NONBLOCK, fstat, identity), `_io.read_regular` (size cap) and the readers converted to them: FIFO, symlink, symlink swap,
device, directory, oversized file. Fixture: tests/fixtures/v060/s2 (synthetic); special files are planted at run time."""
import errno, os, shutil, stat, sys, tempfile, threading, types, unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from alharazin_security import _io, adapters, arch, cli, evidence, provenance, repair, reportmodel, secretscan, sourcecov, triage

FIX = os.path.join(ROOT, "tests", "fixtures", "v060", "s2", "tree")
FAKE_KEY = "AKIA" + "QZXWVUTSRPONMLKJ"          # synthetic, built at run time (AKIA + 16 upper-case alphanumerics)
_real_open = os.open


def st(ino=5, dev=7, birth=None):
    s = types.SimpleNamespace(st_ino=ino, st_dev=dev, st_mode=stat.S_IFREG | 0o644)
    if birth is not None:
        s.st_birthtime = birth
    return s


def finishes(fn, fifo=None, timeout=5.0):
    """Runs fn in a thread; True when it returns in time. A reader stuck opening `fifo` is released by opening its write end."""
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("r", fn()), daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive() and fifo:
        try:
            os.close(_real_open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            pass
        t.join(2)
        return False
    return not t.is_alive()


def swap_on_open(name, action):
    """os.open wrapper: the first open of a path ending in `name` runs `action` first (a swap between the lstat and the open)."""
    done = []

    def fake(path, flags, mode=0o777, *, dir_fd=None):
        if not done and os.fspath(path).endswith(name):
            done.append(1)
            action()
        return _real_open(path, flags, mode, dir_fd=dir_fd)
    return mock.patch("os.open", side_effect=fake)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.join(self.tmp, "tree")
        shutil.copytree(FIX, self.root)
        self.outside = os.path.join(self.tmp, "outside-secret.txt")
        with open(self.outside, "w") as fh:
            fh.write(f'aws_key = "{FAKE_KEY}"\n')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def p(self, rel):
        return os.path.join(self.root, rel)

    def fifo(self, rel):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo on this platform")
        os.mkfifo(self.p(rel))
        return self.p(rel)


class SameFile(unittest.TestCase):
    def test_same_ino_and_dev_match(self):
        self.assertTrue(_io.same_file(st(), st()))

    def test_dev_zero_is_unknown_not_a_mismatch(self):            # upstream d6b2b07: Windows lstat may report dev 0
        self.assertTrue(_io.same_file(st(dev=0), st(dev=9)))
        self.assertTrue(_io.same_file(st(dev=9), st(dev=0)))

    def test_known_devs_must_match(self):
        self.assertFalse(_io.same_file(st(dev=1), st(dev=2)))

    def test_ino_zero_names_no_file(self):                          # upstream 23adadf: no file ID, no identity
        self.assertFalse(_io.same_file(st(ino=0), st(ino=0)))

    def test_ino_mismatch(self):
        self.assertFalse(_io.same_file(st(ino=5), st(ino=6)))

    def test_birth_time_compared_only_when_both_have_one(self):
        self.assertFalse(_io.same_file(st(birth=1.0), st(birth=2.0)))
        self.assertTrue(_io.same_file(st(birth=1.0), st()))


class OpenRegular(Base):
    def test_regular_file_is_read(self):
        with _io.open_regular(self.p("app.py"), "r", encoding="utf-8") as fh:
            self.assertIn("def handler", fh.read())

    def test_dir_fd_relative_open(self):
        dfd = os.open(self.root, os.O_RDONLY)
        try:
            with _io.open_regular("app.py", "rb", dir_fd=dfd) as fh:
                self.assertIn(b"handler", fh.read())
            os.symlink(self.outside, self.p("leak.py"))
            with self.assertRaises(OSError):
                _io.open_regular("leak.py", "rb", dir_fd=dfd)
        finally:
            os.close(dfd)

    def test_symlink_is_refused(self):
        os.symlink(self.outside, self.p("leak.py"))
        with self.assertRaisesRegex(OSError, "not a regular file"):
            _io.open_regular(self.p("leak.py"), "rb")

    def test_fifo_is_refused_without_blocking(self):
        f = self.fifo("pipe.py")
        box = []
        self.assertTrue(finishes(lambda: box.append(self.assertRaises(OSError, _io.open_regular, f, "rb")), fifo=f))

    def test_device_is_refused(self):
        if not os.path.exists("/dev/null"):
            self.skipTest("no /dev/null")
        with self.assertRaisesRegex(OSError, "not a regular file"):
            _io.open_regular("/dev/null", "rb")

    def test_directory_is_refused(self):
        with self.assertRaisesRegex(OSError, "not a regular file"):
            _io.open_regular(self.p("pkg"), "rb")

    def test_no_file_id_is_refused(self):
        real = os.lstat(self.p("app.py"))
        fake = types.SimpleNamespace(st_mode=real.st_mode, st_ino=0, st_dev=real.st_dev)
        with mock.patch("os.lstat", return_value=fake), self.assertRaisesRegex(OSError, "no file ID"):
            _io.open_regular(self.p("app.py"), "rb")

    def test_dev_zero_from_lstat_still_opens(self):                # the Windows case of d6b2b07: refusing would refuse every file
        real = os.lstat(self.p("app.py"))
        fake = types.SimpleNamespace(st_mode=real.st_mode, st_ino=real.st_ino, st_dev=0)
        with mock.patch("os.lstat", return_value=fake), _io.open_regular(self.p("app.py"), "rb") as fh:
            self.assertIn(b"handler", fh.read())

    def test_regular_file_swapped_after_lstat_is_refused(self):
        other = self.p("other.py")
        with open(other, "w") as fh:
            fh.write("swapped = 1\n")
        with swap_on_open("app.py", lambda: os.replace(other, self.p("app.py"))):
            with self.assertRaisesRegex(OSError, "changed while it was opened"):
                _io.open_regular(self.p("app.py"), "rb")

    def test_symlink_swapped_after_lstat_is_refused(self):
        def swap():
            os.unlink(self.p("app.py"))
            os.symlink(self.outside, self.p("app.py"))
        with swap_on_open("app.py", swap), self.assertRaises(OSError) as cm:
            _io.open_regular(self.p("app.py"), "rb")
        self.assertIn(cm.exception.errno, (errno.ELOOP, errno.EMLINK, None))

    def test_fifo_swapped_after_lstat_is_refused_without_blocking(self):
        f = self.p("app.py")

        def swap():
            os.unlink(f)
            os.mkfifo(f)
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo")
        res = []

        def run():
            with swap_on_open("app.py", swap):
                try:
                    _io.open_regular(f, "rb")
                    res.append("read")
                except OSError as e:
                    res.append(str(e))
        self.assertTrue(finishes(run, fifo=f))
        self.assertIn("not a regular file", res[0])


class ReadRegular(Base):
    def test_cap(self):
        with open(self.p("big.txt"), "wb") as fh:
            fh.write(b"x" * 101)
        self.assertEqual(len(_io.read_regular(self.p("big.txt"), 101)), 101)
        with self.assertRaises(OSError) as cm:
            _io.read_regular(self.p("big.txt"), 100)
        self.assertEqual(cm.exception.errno, errno.EFBIG)


class SourceCoverageReader(Base):
    def test_regular_ok(self):
        self.assertEqual(sourcecov.read_source(self.root, "app.py")[1], "ok")

    def test_oversized_is_named_not_analysed(self):
        with open(self.p("huge.py"), "wb") as fh:
            fh.write(b"#" * (sourcecov.MAX_SOURCE_BYTES + 1))
        text, status, detail = sourcecov.read_source(self.root, "huge.py")
        self.assertEqual((text, status), ("", "oversized"))
        self.assertIn("NOT analysed", detail)

    def test_symlink_to_outside_is_not_read(self):              # before WP-S2: open() followed the link
        os.symlink(self.outside, self.p("leak.py"))
        text, status, _ = sourcecov.read_source(self.root, "leak.py")
        self.assertEqual((text, status), ("", "unreadable"))

    def test_fifo_does_not_block(self):                          # before WP-S2: open() on a FIFO blocked the scan
        f = self.fifo("pipe.py")
        out = []
        self.assertTrue(finishes(lambda: out.append(sourcecov.read_source(self.root, "pipe.py")), fifo=f))
        self.assertEqual(out[0][1], "unreadable")

    def test_device_and_directory_unreadable(self):
        self.assertEqual(sourcecov.read_source("/dev", "null")[1], "unreadable")
        self.assertEqual(sourcecov.read_source(self.root, "pkg")[1], "unreadable")


class ArchReader(Base):
    def test_fifo_named_py_does_not_block(self):                 # before WP-S2: arch.build blocked on open()
        f = self.fifo("pipe.py")
        out = []
        self.assertTrue(finishes(lambda: out.append(arch.build(self.root, ["app.py", "pipe.py"])), fifo=f))

    def test_symlink_not_parsed(self):
        with open(self.outside, "w") as fh:
            fh.write("def leaked_route():\n    pass\n")
        os.symlink(self.outside, self.p("leak.py"))
        doc = arch.build(self.root, ["app.py", "leak.py"])
        self.assertNotIn("leaked_route", repr(doc))


class SecretScanReader(Base):
    def test_symlink_swapped_after_checks_is_not_read(self):    # before WP-S2: the swapped-in link was followed and its secret reported
        victim = self.p("config.py")
        with open(victim, "w") as fh:
            fh.write("x = 1\n")
        real_getsize = os.path.getsize

        def getsize(path):
            n = real_getsize(path)
            if os.fspath(path) == victim:
                os.unlink(victim)
                os.symlink(self.outside, victim)
            return n
        with mock.patch("os.path.getsize", side_effect=getsize):
            raw = secretscan._tree_raw(self.root)
        self.assertFalse([r for r in raw if FAKE_KEY in repr(r)], raw)

    def test_regular_secret_still_found(self):                    # positive: the converted reader still reads regular files
        with open(self.p("config.py"), "w") as fh:
            fh.write(f'key = "{FAKE_KEY}"\n')
        self.assertTrue(any("config.py" in repr(r) for r in secretscan._tree_raw(self.root)))


class EvidenceReaders(Base):
    def test_sha256_file_refuses_symlink(self):
        os.symlink(self.outside, self.p("leak.py"))
        with self.assertRaises(OSError):
            evidence.sha256_file(self.p("leak.py"))
        self.assertEqual(len(evidence.sha256_file(self.p("app.py"))), 64)

    def test_snapshot_fifo_swapped_after_scan_is_excluded_without_blocking(self):   # before WP-S2: open without O_NONBLOCK blocked
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo")
        real_scandir = os.scandir
        victim = self.p("app.py")

        class Scan:
            def __init__(self, path):
                self.it = real_scandir(path)
                self.entries = list(self.it)
                for e in self.entries:
                    e.stat(follow_symlinks=False)          # cached, as the copy loop reads it
                if os.path.realpath(path) == os.path.realpath(self.root_dir):
                    os.unlink(victim)
                    os.mkfifo(victim)

            def __enter__(self):
                return iter(self.entries)

            def __exit__(self, *a):
                self.it.close()
        Scan.root_dir = self.root
        dst = os.path.join(self.tmp, "snap")
        out = []
        with mock.patch("os.scandir", side_effect=Scan):
            self.assertTrue(finishes(lambda: out.append(evidence.snapshot_tree(self.root, dst)), fifo=victim))
        self.assertIn("app.py", out[0])
        self.assertFalse(os.path.exists(os.path.join(dst, "app.py")))
        self.assertTrue(os.path.exists(os.path.join(dst, "pkg", "settings.py")))


class OtherReaders(Base):
    def test_provenance_hash_does_not_follow_a_swapped_symlink(self):   # before WP-S2: the link was followed and its bytes hashed
        walk = lambda: mock.patch("alharazin_security.audit._walk", return_value=iter(["app.py", "pkg/settings.py"]))
        os.unlink(self.p("app.py"))
        shutil.copy(self.outside, self.p("app.py"))
        with walk():
            copied = provenance.source_hash(self.root)
        os.unlink(self.p("app.py"))
        os.symlink(self.outside, self.p("app.py"))
        with walk():
            swapped = provenance.source_hash(self.root)
        self.assertNotEqual(copied, swapped)                      # hashed as unreadable, never as the outside file's bytes

    def test_review_gate_refuses_symlinked_pinned_test(self):
        import hashlib, json
        with open(self.outside, "rb") as fh:
            want = hashlib.sha256(fh.read()).hexdigest()
        os.symlink(self.outside, self.p("test_sec.py"))
        rec = os.path.join(self.tmp, "review.json")
        with open(rec, "w") as fh:
            json.dump({"reviewer": "r", "tests": {"test_sec.py": want}}, fh)
        self.assertTrue(repair.review_gate(rec, self.root, [], []))
        with open(self.p("app.py"), "rb") as fh:
            ok = hashlib.sha256(fh.read()).hexdigest()
        with open(rec, "w") as fh:
            json.dump({"reviewer": "r", "tests": {"app.py": ok}}, fh)
        self.assertEqual(repair.review_gate(rec, self.root, [], []), [])

    def test_config_hash_ignores_symlinked_config(self):
        base = cli.config_hash("semgrep", self.root, ["rules.yml"])
        os.symlink(self.outside, self.p("rules.yml"))
        self.assertEqual(cli.config_hash("semgrep", self.root, ["rules.yml"]), base)
        os.unlink(self.p("rules.yml"))
        with open(self.p("rules.yml"), "w") as fh:
            fh.write("rules: []\n")
        self.assertNotEqual(cli.config_hash("semgrep", self.root, ["rules.yml"]), base)

    def test_small_readers_return_none_for_fifo_and_symlink(self):
        f = self.fifo("pipe.py")
        os.symlink(self.outside, self.p("leak.py"))
        out = []

        def run():
            for path in (f, self.p("leak.py")):
                out.append((reportmodel.read_data_file(path, 1 << 20), adapters._read_manifest(path), triage._read(path),
                            repair._read_nofollow(path)))
        self.assertTrue(finishes(run, fifo=f))
        self.assertEqual(out, [(None, None, None, None)] * 2)
        self.assertIsNotNone(triage._read(self.p("app.py")))
        self.assertIsNotNone(adapters._read_manifest(self.p("app.py")))
        self.assertIsNone(reportmodel.read_data_file(self.p("app.py"), 3))   # over the cap


if __name__ == "__main__":
    unittest.main()
