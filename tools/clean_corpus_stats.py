#!/usr/bin/env python3
"""Count the clean false-positive corpus: files, PE files, unique PE files by
SHA-256 (across all directories given), and unique x64 executables with a
debug directory (the population for the back-dated header rule).

Usage: clean_corpus_stats.py DIR [DIR ...]
"""
import hashlib
import os
import sys

import pefile


def walk(d):
    for r, _, fs in os.walk(d):
        for f in fs:
            yield os.path.join(r, f)


def is_pe(p):
    try:
        with open(p, "rb") as fh:
            return fh.read(2) == b"MZ"
    except OSError:
        return False


def x64_exe_with_debug(p):
    try:
        pe = pefile.PE(p, fast_load=True)
        pe.parse_data_directories(directories=[6])
        return (pe.FILE_HEADER.Machine == 0x8664 and not pe.is_dll()
                and hasattr(pe, "DIRECTORY_ENTRY_DEBUG"))
    except Exception:
        return False


def main(dirs):
    seen = {}
    for d in dirs:
        files = list(walk(d))
        pes = [p for p in files if is_pe(p)]
        hs = {}
        for p in pes:
            hs.setdefault(hashlib.sha256(open(p, "rb").read()).hexdigest(), p)
        new = [h for h in hs if h not in seen]
        for h in hs:
            seen.setdefault(h, hs[h])
        print(f"{d}: {len(files)} files, {len(pes)} PE, {len(hs)} unique PE, "
              f"{len(new)} not in an earlier set")
    dbg = sum(x64_exe_with_debug(p) for p in seen.values())
    print(f"total: {len(seen)} unique PE files; {dbg} unique x64 EXEs with a debug directory")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
