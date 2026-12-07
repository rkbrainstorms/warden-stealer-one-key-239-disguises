#!/usr/bin/env python3
"""Passive enrichment of domains: Google DNS-over-HTTPS (A, NS), RDAP, crt.sh.
Never contacts the domains themselves. Saves raw JSON per domain."""
import json, os, sys, time, subprocess, urllib.parse
from concurrent.futures import ThreadPoolExecutor
out = sys.argv[2]; os.makedirs(out, exist_ok=True)
WITH_CRT = "--crtsh" in sys.argv
def get(url, tries=3):
    for i in range(tries):
        r = subprocess.run(["curl", "-s", "-m", "40", "-L", url], capture_output=True)
        if r.returncode == 0 and r.stdout[:1] in (b"{", b"["): return json.loads(r.stdout)
        time.sleep(3 * (i + 1))
    return None
def one(d):
    f = os.path.join(out, d + (".crtsh.json" if WITH_CRT else ".json"))
    if os.path.exists(f): return
    rec = {"domain": d, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if WITH_CRT:
        rec["crtsh"] = get(f"https://crt.sh/?q={urllib.parse.quote(d)}&output=json", tries=2)
    else:
        for t in ("A", "NS"):
            rec["dns_" + t] = get(f"https://dns.google/resolve?name={d}&type={t}")
        rec["rdap"] = get(f"https://rdap.org/domain/{d}")
    json.dump(rec, open(f, "w"))
doms = [l.strip() for l in open(sys.argv[1]) if l.strip()]
with ThreadPoolExecutor(2 if WITH_CRT else 6) as ex:
    list(ex.map(one, doms))
