"""Pure-stdlib parser for the AccessData AD1 logical image format.

Reverse-engineered against real AD1 v4 logical images. No third-party deps.

Layout (all multi-byte integers little-endian unless noted):

  Segmented header @0x00:
    0x00  char[16]  "ADSEGMENTEDFILE\\0"
    0x28  u64       absolute offset of the logical-image header (normally 0x200)

  Logical-image header @ BASE (0x200):
    +0x00 char[16]  "ADLOGICALIMAGE\\0\\0"
    +0x18 u32       chunk size (decompressed), normally 0x10000 (65536)
    +0x24 u32       rel offset to the ROOT's first child object
    +0x2c u32       length of the source-path string
    +0x5c char[*]   source path string (the root node's display name)
    +0x80 ...        ROOT object's metadata attribute chain starts here

  Object @ off (children of a folder form a singly-linked sibling list):
    +0x00 u64  rel offset to next sibling (0 = end of list)
    +0x08 u64  rel offset to first child  (0 = no children -> file or empty dir)
    +0x10 u64  rel offset to metadata attribute chain
    +0x18 u64  rel offset to the chunk descriptor
    +0x20 u64  decompressed (logical) size in bytes
    +0x2c u32  name length
    +0x30 char[name_len]  name (UTF-8)

  Chunk descriptor @ desc:
    +0x00 u64  number of chunks N
    +0x08 u64 * N  rel offsets to each zlib stream (each inflates to <= chunk size)

  Attribute record @ off (singly-linked list, rel offsets to BASE):
    +0x00 u64  rel offset to next record (0 = end)
    +0x08 u32  category
    +0x0c u32  key
    +0x10 u32  value length
    +0x14 char[len]  value (UTF-8 text)

All `rel` offsets above are relative to BASE (0x200): absolute = BASE + rel.
"""
from __future__ import annotations

import mmap
import struct
import zlib
from dataclasses import dataclass, field

BASE = 0x200
DEFAULT_CHUNK = 0x10000
# A single chunk inflates to <= chunk size; compressed worst case is a touch
# larger. This window safely bounds one zlib stream for decompressobj.
_CHUNK_WINDOW = 0x12000

# Attribute key codes observed in AD1 v4 (subset we surface by name).
KEY_NAME = 0xA028           # file / folder name
KEY_CREATED = 0xA01C
KEY_MODIFIED = 0xA01D
KEY_ACCESSED = 0xA01E


class AD1Error(Exception):
    pass


@dataclass
class Node:
    name: str
    is_dir: bool
    size: int
    offset: int                 # absolute offset of this object's header
    meta_rel: int = 0           # rel offset to attribute chain (0 = none)
    chunk_desc_rel: int = 0     # rel offset to chunk descriptor (0 = none)
    path: str = ""
    children: list["Node"] = field(default_factory=list)

    @property
    def is_file(self) -> bool:
        return not self.is_dir


class AD1:
    def __init__(self, path: str):
        self.path = path
        self._f = open(path, "rb")
        self._mm = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        self._validate()
        self.chunk_size = self._u32(BASE + 0x18) or DEFAULT_CHUNK
        self.root = self._build_tree()

    # ---- low-level readers -------------------------------------------------
    def _u32(self, off: int) -> int:
        return struct.unpack_from("<I", self._mm, off)[0]

    def _u64(self, off: int) -> int:
        return struct.unpack_from("<Q", self._mm, off)[0]

    def _bytes(self, off: int, n: int) -> bytes:
        return self._mm[off : off + n]

    def _validate(self) -> None:
        if self._mm[0:15] != b"ADSEGMENTEDFILE":
            raise AD1Error("not an AD1 file (missing ADSEGMENTEDFILE signature)")
        logical = self._u64(0x28)
        if logical != BASE or self._mm[BASE : BASE + 14] != b"ADLOGICALIMAGE":
            raise AD1Error("unexpected logical-image header location/signature")

    # ---- tree construction -------------------------------------------------
    def _build_tree(self) -> Node:
        path_len = self._u32(BASE + 0x2C)
        root_path = self._bytes(BASE + 0x5C, path_len).decode("utf-8", "replace")
        root = Node(
            name=root_path,
            is_dir=True,
            size=0,
            offset=BASE,
            meta_rel=0x80,
            path=root_path,
        )
        first_child_rel = self._u32(BASE + 0x24)
        if first_child_rel:
            visited: set[int] = set()
            root.children = self._walk_siblings(
                BASE + first_child_rel, root_path, visited
            )
        return root

    def _walk_siblings(self, off: int, parent_path: str, visited: set) -> list:
        nodes = []
        guard = 0
        while off and off + 0x30 <= len(self._mm):
            if off in visited:
                break
            visited.add(off)
            guard += 1
            if guard > 1_000_000:
                raise AD1Error("sibling list too long (corrupt?)")

            next_rel = self._u64(off + 0x00)
            child_rel = self._u64(off + 0x08)
            meta_rel = self._u64(off + 0x10)
            chunk_desc_rel = self._u64(off + 0x18)
            size = self._u64(off + 0x20)
            name_len = self._u32(off + 0x2C)
            name = self._bytes(off + 0x30, name_len).decode("utf-8", "replace")

            is_dir = child_rel != 0
            node = Node(
                name=name,
                is_dir=is_dir,
                size=size,
                offset=off,
                meta_rel=meta_rel,
                chunk_desc_rel=chunk_desc_rel,
                path=parent_path + "/" + name,
            )
            if child_rel:
                node.children = self._walk_siblings(
                    BASE + child_rel, node.path, visited
                )
            nodes.append(node)

            off = BASE + next_rel if next_rel else 0
        return nodes

    # ---- file content ------------------------------------------------------
    def read_file(self, node: Node) -> bytes:
        """Inflate and concatenate all data chunks for a file node."""
        if node.is_dir or not node.chunk_desc_rel:
            return b""
        desc = BASE + node.chunk_desc_rel
        num = self._u64(desc)
        out = bytearray()
        for i in range(num):
            chunk_rel = self._u64(desc + 8 + i * 8)
            chunk_off = BASE + chunk_rel
            window = self._mm[chunk_off : chunk_off + _CHUNK_WINDOW]
            out += zlib.decompressobj().decompress(window)
        return bytes(out)

    # ---- metadata ----------------------------------------------------------
    def metadata(self, node: Node) -> dict:
        """Return {key: value} for a node's attribute chain (text values)."""
        attrs: dict[int, str] = {}
        if not node.meta_rel:
            return attrs
        off = BASE + node.meta_rel
        seen: set[int] = set()
        while off and off + 20 <= len(self._mm) and off not in seen:
            seen.add(off)
            next_rel = self._u64(off + 0x00)
            key = self._u32(off + 0x0C)
            vlen = self._u32(off + 0x10)
            if vlen > 1 << 20:
                break
            val = self._bytes(off + 0x14, vlen).decode("utf-8", "replace")
            attrs[key] = val
            off = BASE + next_rel if next_rel else 0
        return attrs

    def close(self) -> None:
        self._mm.close()
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
