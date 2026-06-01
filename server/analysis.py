"""Lightweight analysis helpers: hashing, executable detection, artifact locator.

Deliberately 'light' for v1 (per design): we flag and locate, we do not deeply
decode. Deeper decoders (browser history SQLite, HxStore mail) are added later.
"""
from __future__ import annotations

import hashlib
import re

# Known forensic artifacts, matched by filename (case-insensitive regex).
# (label, category, regex)
ARTIFACT_RULES = [
    ("Chrome/Edge history DB", "browser", r"^history$"),
    ("Chrome/Edge downloads/web data", "browser", r"^web data$"),
    ("IE/Edge WebCache", "browser", r"^webcachev?\d*\.dat$"),
    ("Firefox places DB", "browser", r"^places\.sqlite$"),
    ("Firefox downloads", "browser", r"^downloads\.sqlite$"),
    ("Windows Mail store (HxStore)", "mail", r"^hxstore\.hxd$"),
    ("Windows Mail Unistore DB", "mail", r"^store\.vol$"),
    ("Outlook data file", "mail", r"\.(pst|ost)$"),
    ("Prefetch", "execution", r"\.pf$"),
    ("Windows Registry hive", "registry", r"^(ntuser\.dat|usrclass\.dat|sam|system|software|security)$"),
    ("Jump list (automatic)", "execution", r"\.automaticdestinations-ms$"),
    ("LNK shortcut", "execution", r"\.lnk$"),
    ("PowerShell script", "script", r"\.ps1$"),
    ("Batch/script", "script", r"\.(bat|cmd|vbs|js|hta)$"),
    ("Executable", "executable", r"\.(exe|dll|scr|com|msi)$"),
]
_COMPILED = [(label, cat, re.compile(rx, re.IGNORECASE)) for label, cat, rx in ARTIFACT_RULES]


def hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }


def is_executable(data: bytes) -> bool:
    """True if the content looks like a Windows PE/MZ executable."""
    return data[:2] == b"MZ"


def classify_artifacts(nodes) -> list:
    """Given an iterable of file Nodes, return artifact-locator hits."""
    hits = []
    for n in nodes:
        if n.is_dir:
            continue
        for label, cat, rx in _COMPILED:
            if rx.search(n.name):
                hits.append(
                    {"label": label, "category": cat, "path": n.path,
                     "name": n.name, "size": n.size}
                )
                break
    return hits
