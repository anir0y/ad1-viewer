#!/usr/bin/env python3
"""Print the AD1 logical tree to verify the parser. Usage: python3 walk.py <file.ad1>"""
import hashlib
import sys

from ad1.parser import AD1


def fmt_size(n):
    for unit in ("B", "K", "M", "G"):
        if n < 1024:
            return f"{n}{unit}"
        n /= 1024
    return f"{n}T"


def main():
    img = AD1(sys.argv[1])
    counts = {"dirs": 0, "files": 0}
    first_file = [None]

    def show(node, depth=0):
        indent = "  " * depth
        if node.is_dir:
            counts["dirs"] += 1
            print(f"{indent}[{node.name}]/")
        else:
            counts["files"] += 1
            print(f"{indent}{node.name}  ({fmt_size(node.size)})")
            if first_file[0] is None and node.size > 0:
                first_file[0] = node
        for c in sorted(node.children, key=lambda n: (not n.is_dir, n.name.lower())):
            show(c, depth + 1)

    show(img.root)
    print(f"\n== {counts['dirs']} dirs, {counts['files']} files ==")

    f = first_file[0]
    if f:
        data = img.read_file(f)
        print(f"\nfirst file with data: {f.path}")
        print(f"  declared size={f.size}  inflated={len(data)}  md5={hashlib.md5(data).hexdigest()}")
        print(f"  head: {data[:48]!r}")


if __name__ == "__main__":
    main()
