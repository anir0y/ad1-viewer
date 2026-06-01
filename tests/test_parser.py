"""Self-contained tests for the AD1 parser.

Builds a minimal but structurally valid AD1 v4 logical image in memory (no real
evidence file required) and round-trips it through the parser. Run either:

    python3 -m unittest tests.test_parser     # from repo root
    python3 tests/test_parser.py
"""
import os
import struct
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ad1.parser import AD1  # noqa: E402
from server import analysis  # noqa: E402

BASE = 0x200


def build_sample_ad1(files):
    """Build a one-level AD1 image: root 'SAMPLE' containing the given files.

    `files` is a list of (name, payload_bytes). Returns the raw image bytes.
    Layout uses fixed, generous offsets so the regions never overlap.
    """
    buf = bytearray(0x4000)

    # --- segmented header ---
    buf[0:16] = b"ADSEGMENTEDFILE\x00"
    struct.pack_into("<Q", buf, 0x28, BASE)  # logical image header at 0x200

    # --- logical image header ---
    buf[0x200:0x210] = b"ADLOGICALIMAGE\x00\x00"
    struct.pack_into("<I", buf, BASE + 0x18, 0x10000)        # chunk size
    path = b"SAMPLE"
    struct.pack_into("<I", buf, BASE + 0x2C, len(path))      # path length
    buf[BASE + 0x5C : BASE + 0x5C + len(path)] = path

    # first child object starts at abs 0x300 (rel 0x100)
    struct.pack_into("<I", buf, BASE + 0x24, 0x100)

    # Each child gets a 0x200-byte slot for header+name+chunkdesc+zlib.
    obj_abs = 0x300
    for i, (name, payload) in enumerate(files):
        nb = name.encode("utf-8")
        is_last = i == len(files) - 1
        next_abs = 0 if is_last else obj_abs + 0x200
        desc_abs = obj_abs + 0x80          # chunk descriptor
        data_abs = obj_abs + 0xA0          # zlib stream

        struct.pack_into("<Q", buf, obj_abs + 0x00, 0 if is_last else next_abs - BASE)
        struct.pack_into("<Q", buf, obj_abs + 0x08, 0)               # child (file)
        struct.pack_into("<Q", buf, obj_abs + 0x10, 0)               # meta
        struct.pack_into("<Q", buf, obj_abs + 0x18, desc_abs - BASE)  # chunk desc
        struct.pack_into("<Q", buf, obj_abs + 0x20, len(payload))     # size
        struct.pack_into("<I", buf, obj_abs + 0x2C, len(nb))          # name len
        buf[obj_abs + 0x30 : obj_abs + 0x30 + len(nb)] = nb

        comp = zlib.compress(payload)
        struct.pack_into("<Q", buf, desc_abs + 0x00, 1)               # num chunks
        struct.pack_into("<Q", buf, desc_abs + 0x08, data_abs - BASE)  # chunk rel
        buf[data_abs : data_abs + len(comp)] = comp

        obj_abs += 0x200

    return bytes(buf)


class TestAD1Parser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = [
            ("hello.txt", b"hello world from anir0y\n"),
            ("readme.txt", b"AD1 Viewer test payload " * 8),
        ]
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".ad1", delete=False)
        cls.tmp.write(build_sample_ad1(cls.files))
        cls.tmp.flush()
        cls.tmp.close()
        cls.img = AD1(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.img.close()
        os.unlink(cls.tmp.name)

    def test_root(self):
        self.assertEqual(self.img.root.name, "SAMPLE")
        self.assertTrue(self.img.root.is_dir)
        self.assertEqual(len(self.img.root.children), 2)

    def test_names_and_types(self):
        names = sorted(c.name for c in self.img.root.children)
        self.assertEqual(names, ["hello.txt", "readme.txt"])
        for c in self.img.root.children:
            self.assertTrue(c.is_file)

    def test_sizes_match_declared(self):
        by_name = {c.name: c for c in self.img.root.children}
        for name, payload in self.files:
            self.assertEqual(by_name[name].size, len(payload))

    def test_content_roundtrip(self):
        by_name = {c.name: c for c in self.img.root.children}
        for name, payload in self.files:
            self.assertEqual(self.img.read_file(by_name[name]), payload)

    def test_analysis_helpers(self):
        h = analysis.hashes(b"hello world from anir0y\n")
        self.assertEqual(h["size"], 24)
        self.assertEqual(len(h["md5"]), 32)
        self.assertFalse(analysis.is_executable(b"hello"))
        self.assertTrue(analysis.is_executable(b"MZ\x90\x00"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
