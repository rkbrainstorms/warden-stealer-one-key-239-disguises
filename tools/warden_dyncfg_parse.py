#!/usr/bin/env python3
"""Parse a decoded Warden Stealer dynamic configuration blob (format as published
by Gen Threat Labs in github.com/gendigitalinc/ioc, WardenStealer/extras).

Layout (inferred from the public example, little-endian):
  16 bytes  header / build marker
   8 bytes  flags (one byte each)
  10 x str  clipper replacement addresses (BTC, ETH, TRX, XMR, SOL, TON, LTC, XRP, ADA, BCH)
  u64       N target entries, each:
              str name; u64 n rules, each: str base_path; u64 n; n x str globs
              u8 kind; str label (usually empty, "files" for the file grabber);
              two string lists (u64 n; n x str) list_b and list_c
              (list_c holds process names, e.g. "discord")
  u64       N registry targets, each: str hive; str key; str value; str output_name
  u64       N (empty in the public example), then 2 trailing bytes (meaning unknown)
  str = u64 length + bytes
Read-only. Does not execute anything.
"""
import json, struct, sys

COINS = ["BTC", "ETH", "TRX", "XMR", "SOL", "TON", "LTC", "XRP", "ADA", "BCH"]

class R:
    def __init__(s, d): s.d, s.o = d, 0
    def u64(s):
        v = struct.unpack_from("<Q", s.d, s.o)[0]; s.o += 8; return v
    def raw(s, n):
        v = s.d[s.o:s.o + n]; s.o += n; return v
    def str(s):
        n = s.u64()
        if n > 1 << 16: raise ValueError(f"implausible string length {n} at {s.o-8}")
        return s.raw(n).decode("utf-8", "replace")
    def strs(s):
        return [s.str() for _ in range(s.u64())]

def parse(d):
    r = R(d)
    cfg = {"header_hex": r.raw(16).hex(), "flags": list(r.raw(8))}
    cfg["clipper"] = {c: r.str() for c in COINS}
    n = r.u64(); ents = []
    for _ in range(n):
        e = {"name": r.str()}
        e["rules"] = [{"path": r.str(), "globs": r.strs()} for _ in range(r.u64())]
        e["category"] = r.raw(1)[0]
        e["label"] = r.str(); e["list_b"] = r.strs(); e["list_c"] = r.strs()
        ents.append(e)
    cfg["targets"] = ents
    cfg["registry"] = [{"hive": r.str(), "key": r.str(), "value": r.str(), "out": r.str()}
                       for _ in range(r.u64())]
    cfg["tail_list"] = r.strs()
    cfg["trailing_bytes"] = len(d) - r.o
    cfg["trailing_hex_head"] = d[r.o:r.o + 64].hex()
    return cfg

if __name__ == "__main__":
    d = open(sys.argv[1], "rb").read()
    print(json.dumps(parse(d), indent=1, ensure_ascii=False))
