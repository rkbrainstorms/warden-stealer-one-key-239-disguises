#!/usr/bin/env python3
"""Decode every saved emulated C2 body of the 239 key-captured builds with the released key,
and check the nonce, the 8-byte value and the nonce offset against c2_key_profiles.json.
Offline only. Run from warden/: python3 -I tools/check_all_bodies.py"""
import csv, json, os, sys
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"
sys.path.insert(0, W + "tools")
from warden_c2_decode import unwrap_v2
N = W + "data/new_samples_04Dec/"
ps = json.load(open(N + "c2_key_profiles.json"))["per_sample"]
released = {r["key"] for r in csv.DictReader(open(N + "c2_key_profiles.csv"))}
ok = bad = bodies = 0
for e in ps:
    assert e["key"] in released, e["sample"]
    d = N + "c2_bodies/" + e["sample"] + "/"
    fs = sorted(f for f in os.listdir(d) if f.startswith("body_"))
    good = True
    for f in fs:
        bodies += 1
        try:
            r = unwrap_v2(open(d + f, "rb").read(), bytes.fromhex(e["key"]))
            good &= r["id8"] == e["id8"] and r["nonce_offset"] == e["nonce_offset"]
        except ValueError:
            good = False
    ok += good and bool(fs); bad += not (good and fs)
print(f"{len(ps)} builds, {bodies} bodies, {len({e['key'] for e in ps})} keys: {ok} builds decode and match, {bad} fail")
sys.exit(1 if bad else 0)
