#!/usr/bin/env python3
"""Add-on: OTX passive DNS for the 141 hostnames (keyless, read-only). Never contacts the hostnames.
Usage: python3 lookups_141_pdns.py REQDIR. Writes results/raw_hosts_pdns/HOST.json and logs to query_log_hosts.csv."""
import csv, json, os, sys, time, urllib.parse, urllib.request
req = sys.argv[1]; res = os.path.join(req, "results"); out = os.path.join(res, "raw_hosts_pdns"); os.makedirs(out, exist_ok=True)
LOG = os.path.join(res, "query_log_hosts.csv")
hl = [l.strip() for l in open(os.path.join(req, "hostnames_141.txt")) if l.strip()]
if os.environ.get("REVERSE"): hl.reverse()
for d in hl:
    p = os.path.join(out, d + ".json")
    if os.path.exists(p): continue
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(d)}/passive_dns"
    for i in range(3):
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "independent-research-passive-lookup/1"}), timeout=90) as r:
                body = r.read(); code = r.status
        except Exception as e: body, code = b"", getattr(e, "code", str(e)[:60])
        with open(LOG, "a", newline="") as f: csv.writer(f).writerow([ts, url, code, len(body)])
        if code == 200: break
        time.sleep(5 * (i + 1))
    json.dump({"host": d, "ts": ts, "otx_passive_dns": json.loads(body) if code == 200 else None}, open(p, "w"))
    time.sleep(1)
print("done")
