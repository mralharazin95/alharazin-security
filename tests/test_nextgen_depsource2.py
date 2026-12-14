"""Regression tests for review findings M-11, M-12, M-13 on alharazin_security/depsource.py (dependency source review).

Every archive is synthetic and built in memory; the network function is mocked (the real network is never touched)."""
import gzip
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from alharazin_security import depsource as DS  # noqa: E402


def tar_bytes(members, gz=True):
    """members: (name, data, kind) with kind 'f' (file), 'd' (dir) or 'sym' (data = link target)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz" if gz else "w") as tf:
        for name, data, kind in members:
            ti = tarfile.TarInfo(name)
            if kind == "d":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, data
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def zip_bytes(members, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in members:
            z.writestr(name, data)
    return buf.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.out = os.path.join(self.tmp, "out")
        self.addCleanup(lambda: (subprocess.run(["chmod", "-R", "u+rwx", self.tmp]), shutil.rmtree(self.tmp, ignore_errors=True)))

    def save(self, data, name="a.bin"):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p, hashlib.sha256(data).hexdigest()

    def review(self, data, out=None, name="x"):
        p, sha = self.save(data)
        return DS.review_source(out or self.out, "PyPI", name, "1", sha, local_path=p)

    def assert_no_output(self, out=None):
        ds = os.path.join(out or self.out, "dependency-sources")
        left = os.listdir(ds) if os.path.isdir(ds) else []
        self.assertEqual(left, [], "a refusal must leave no partial output (nor staging directories)")


class M11NetworkApproval(Base):
    def test_m11_network_approval_must_be_exactly_true(self):
        data = tar_bytes([("pkg/a.py", b"x = 1\n", "f")])
        sha = hashlib.sha256(data).hexdigest()
        url = "https://files.pythonhosted.org/packages/x/pkg-1.tar.gz"
        with mock.patch.object(DS, "_fetch", return_value=data) as fetch:
            for v in ("false", "False", "0", "no", 1, "yes", [1], None):
                with self.assertRaises(ValueError, msg=repr(v)):
                    DS.review_source(os.path.join(self.out, "n"), "PyPI", "pkg", "1", sha, url=url, allow_network=v)
            fetch.assert_not_called()
            with self.assertRaises(DS.Refused):
                DS.review_source(os.path.join(self.out, "f"), "PyPI", "pkg", "1", sha, url=url, allow_network=False)
            fetch.assert_not_called()
            r = DS.review_source(os.path.join(self.out, "t"), "PyPI", "pkg", "1", sha, url=url, allow_network=True)
            fetch.assert_called_once_with(url)
            self.assertTrue(os.path.isfile(os.path.join(r["path"], "src", "pkg", "a.py")))


class M12Destination(Base):
    def test_m12_user_owned_symlink_in_destination_ancestry_is_refused(self):
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.mkdir(elsewhere)
        data = tar_bytes([("pkg/a.py", b"x = 1\n", "f")])
        link = os.path.join(self.tmp, "link")                       # output root itself reached through a user symlink
        os.symlink(elsewhere, link)
        with self.assertRaises(DS.Refused):
            self.review(data, out=os.path.join(link, "out"))
        os.makedirs(self.out)                                       # an existing dependency-sources that is a user symlink
        os.symlink(elsewhere, os.path.join(self.out, "dependency-sources"))
        with self.assertRaises(DS.Refused):
            self.review(data)
        self.assertEqual(os.listdir(elsewhere), [], "nothing may be written through the redirecting symlink")
        # root-owned system links (macOS /var -> private/var) are still accepted: use the unresolved temp path
        plain = tempfile.mkdtemp()
        self.addCleanup(lambda: (subprocess.run(["chmod", "-R", "u+rwx", plain]), shutil.rmtree(plain, ignore_errors=True)))
        r = self.review(data, out=os.path.join(plain, "out"))
        self.assertTrue(os.path.isfile(os.path.join(r["path"], "src", "pkg", "a.py")))

    def test_m12_racing_symlink_cannot_redirect_into_a_sibling_with_the_same_prefix(self):
        # The destination /…/src and a sibling /…/src-evil share a string prefix. A directory swapped for a symlink to the sibling
        # while extraction runs must not receive any file: containment is a path boundary, and directories are opened without
        # following links, relative to directory descriptors.
        data = tar_bytes([("a.py", b"a = 1\n", "f"), ("pkg/x.py", b"x = 1\n", "f")])
        planted = []
        orig = tarfile.TarFile.extractfile

        def racing_extractfile(tf, member):
            if getattr(member, "name", member) == "pkg/x.py" and not planted:
                for d, _dirs, files in os.walk(self.out):
                    if "a.py" in files:
                        evil = d + "-evil"
                        os.mkdir(evil)
                        os.symlink(evil, os.path.join(d, "pkg"))
                        planted.append(evil)
                        break
            return orig(tf, member)

        with mock.patch.object(tarfile.TarFile, "extractfile", racing_extractfile):
            try:
                self.review(data)
            except DS.Refused:
                pass
        self.assertTrue(planted, "the race was not staged")
        self.assertFalse(os.path.exists(os.path.join(planted[0], "x.py")), "a file escaped into the sibling directory")

    def test_m12_refusal_leaves_no_partial_output(self):
        cases = [tar_bytes([("pkg/a.py", b"a = 1\n", "f"), ("pkg/b.py", b"b = 1\n", "f"), ("../escape.py", b"x", "f")]),
                 tar_bytes([("pkg/a.py", b"a = 1\n", "f"), ("pkg/link", "/etc/passwd", "sym")])]
        for i, data in enumerate(cases):
            out = os.path.join(self.out, str(i))
            with self.assertRaises(DS.Refused):
                self.review(data, out=out)
            self.assert_no_output(out)


class M13Limits(Base):
    def test_m13_every_member_counts_including_directories(self):
        dirs = [(f"d{i}/", b"", "d") for i in range(DS.MAX_FILES + 1)]
        with self.assertRaises(DS.Refused):
            self.review(tar_bytes(dirs), out=os.path.join(self.out, "t"))
        self.assert_no_output(os.path.join(self.out, "t"))
        with self.assertRaises(DS.Refused):
            self.review(zip_bytes([(f"d{i}/", b"") for i in range(DS.MAX_FILES + 1)]), out=os.path.join(self.out, "z"))
        self.assert_no_output(os.path.join(self.out, "z"))

    def test_m13_tar_is_streamed_refusal_before_reading_all_metadata(self):
        # first entry is refused (symlink); thousands of headers follow. They must not all be parsed before the refusal.
        members = [("link", "/etc/passwd", "sym")] + [(f"d{i}/", b"", "d") for i in range(DS.MAX_FILES + 500)]
        data = tar_bytes(members)
        parsed = []
        orig = tarfile.TarInfo.fromtarfile.__func__

        def counting(cls, tf):
            parsed.append(1)
            return orig(cls, tf)

        with mock.patch.object(tarfile.TarInfo, "fromtarfile", classmethod(counting)):
            with self.assertRaises(DS.Refused):
                self.review(data)
        self.assertLessEqual(len(parsed), 10, f"{len(parsed)} tar headers were parsed before the refusal")
        self.assert_no_output()

    def test_m13_uncompressed_bytes_bounded_while_reading(self):
        # A GNU long-name header whose payload is 130 MiB of zeros (~130 KiB compressed): header/payload bytes that are not
        # regular-file content must still count against the uncompressed bound.
        n = 130 << 20
        hdr = tarfile.TarInfo("././@LongLink")
        hdr.type, hdr.size = tarfile.GNUTYPE_LONGNAME, n
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9) as g:
            g.write(hdr.tobuf(tarfile.GNU_FORMAT))
            chunk = b"\0" * (1 << 20)
            for _ in range(n >> 20):
                g.write(chunk)
            ti = tarfile.TarInfo("a.py")
            ti.size = 2
            g.write(ti.tobuf(tarfile.GNU_FORMAT) + b"a\n" + b"\0" * 510 + b"\0" * 1024)
        with self.assertRaises(DS.Refused):
            self.review(buf.getvalue())
        self.assert_no_output()

    def test_m13_compression_ratio_is_bounded(self):
        z4 = b"\0" * (4 << 20)                                      # each file and the total are under the absolute limits
        files = [(f"pkg/f{i}.bin", z4) for i in range(3)]
        with self.assertRaises(DS.Refused):
            self.review(tar_bytes([(n, d, "f") for n, d in files]), out=os.path.join(self.out, "t"))
        self.assert_no_output(os.path.join(self.out, "t"))
        with self.assertRaises(DS.Refused):
            self.review(zip_bytes(files), out=os.path.join(self.out, "z"))
        self.assert_no_output(os.path.join(self.out, "z"))

    def test_m13_zip_sizes_come_from_bytes_read_and_refusal_is_clean(self):
        # a central directory that understates a member's size: refused as Refused (not a raw zipfile error), no partial output
        data = bytearray(zip_bytes([("pkg/a.py", b"a = 1\n"), ("pkg/b.py", b"b" * 4096)]))
        cd = data.rfind(b"PK\x01\x02")                              # central directory entry of the last member (pkg/b.py)
        data[cd + 24:cd + 28] = (16).to_bytes(4, "little")          # declared uncompressed size: 16 bytes
        with self.assertRaises(DS.Refused):
            self.review(bytes(data))
        self.assert_no_output()


if __name__ == "__main__":
    unittest.main()
