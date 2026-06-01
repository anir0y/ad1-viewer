#!/usr/bin/env python3
"""Empirical AD1 structure explorer (pass 2): map object tree linkage."""
import struct
import sys

BASE = 0x200


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def read_attr(buf, off):
    nxt = u64(buf, off)
    cat = u32(buf, off + 8)
    key = u32(buf, off + 12)
    ln = u32(buf, off + 16)
    val = buf[off + 20 : off + 20 + ln]
    return nxt, cat, key, ln, val


def follow(buf, start, limit=400):
    off, seen, last = start, set(), start
    for _ in range(limit):
        if off <= 0 or off + 20 > len(buf) or off in seen:
            break
        seen.add(off)
        nxt, cat, key, ln, val = read_attr(buf, off)
        if ln > 8192:
            print(f"  @0x{off:x} BAD len={ln}; stop")
            break
        try:
            sval = val.decode("utf-8", "replace")
        except Exception:
            sval = val.hex()
        last = off + 20 + ln
        flag = ""
        if val and all(32 <= c < 127 for c in val) and ("\\" in sval or "." in sval or sval.isalnum()):
            flag = "  <-- string"
        print(f"  @0x{off:x} next=0x{nxt:x} cat={cat} key=0x{key:x} len={ln} val={sval!r}{flag}")
        if nxt == 0:
            print(f"  *** CHAIN END at record @0x{off:x}; data ends ~0x{last:x}")
            return last
        off = BASE + nxt
    print(f"  (stopped after {limit} records; last end ~0x{last:x})")
    return last


def hexdump(buf, off, n=96):
    for i in range(0, n, 16):
        chunk = buf[off + i : off + i + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"  0x{off+i:06x}: {hexs:<48} {asc}")


def main():
    with open(sys.argv[1], "rb") as f:
        buf = f.read()
    print(f"file size: {len(buf)} (0x{len(buf):x})\n")

    print("=== ROOT object attribute chain (from 0x280) ===")
    end = follow(buf, 0x280)

    print(f"\n=== bytes right after root chain end (0x{end:x}) ===")
    hexdump(buf, end, 96)

    print("\n=== header field +0x24 = 0x922 -> candidate child @0xb22 ===")
    hexdump(buf, BASE + 0x922, 96)

    # Also: interpret a candidate object header (u64 fields) at a few spots
    print("\n=== u64 fields at candidate child 0xb22 ===")
    for i in range(0, 0x40, 8):
        o = BASE + 0x922 + i
        print(f"  +0x{i:02x}: u64={u64(buf,o)} (0x{u64(buf,o):x})")


if __name__ == "__main__":
    main()
