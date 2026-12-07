#!/usr/bin/env python3
"""Passive lookups still open for the Warden research (open tasks 5 and 6).
Never contacts any C2 domain. Only public services: crt.sh (certificate logs),
BCH block explorers, AlienVault OTX and urlscan.io search (both read-only, no key).
Usage (run from the warden/ folder):
  python3 tools/passive_lookups_remaining.py
Output goes to data/infra/raw/ (crt.sh, OTX, urlscan) and data/wallets_raw/ (BCH),
plus data/infra/lookup_run_log.csv with the UTC time and HTTP result of every request."""
import csv, json, os, sys, time, urllib.parse, urllib.request
UA = {"User-Agent": "independent-research-passive-lookup/1"}
LOG = "data/infra/lookup_run_log.csv"
def get(url, tries=3, pause=4):
    for i in range(tries):
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                body = r.read(); code = r.status
        except Exception as e:
            body, code = b"", getattr(e, "code", str(e)[:60])
        with open(LOG, "a", newline="") as f:
            csv.writer(f).writerow([ts, url, code, len(body)])
        if code == 200 and body[:1] in (b"{", b"["):
            return json.loads(body)
        time.sleep(pause * (i + 1))
    return None
def save(path, url, data):
    json.dump({"url": url, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "data": data}, open(path, "w"))
os.makedirs("data/infra/raw", exist_ok=True); os.makedirs("data/wallets_raw", exist_ok=True)
doms = [l.strip() for l in open("data/infra/crtsh_subset.txt") if l.strip()]
allc2 = [l.strip() for l in open("data/infra/all_c2_domains.txt") if l.strip()]
# 1. crt.sh for every live or registered domain without a good result yet
for d in doms:
    p = f"data/infra/raw/{d}.crtsh.json"
    if os.path.exists(p):
        try:
            if json.load(open(p)).get("crtsh") is not None: continue
        except Exception: pass
    url = f"https://crt.sh/?q={urllib.parse.quote(d)}&output=json"
    res = get(url)
    json.dump({"domain": d, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "crtsh": res}, open(p, "w"))
    print("crtsh", d, "fail" if res is None else len(res)); time.sleep(3)
# 2. BCH clipper wallet, three explorers
A = "qpc9nvgmgtu3sht2ym52e7llk8v6rf48ls6kr473ep"
for name, url in [
    ("bch_blockchair_dash", f"https://api.blockchair.com/bitcoin-cash/dashboards/address/{A}?transaction_details=true"),
    ("bch_haskoin_balance", f"https://api.haskoin.com/bch/address/bitcoincash:{A}/balance"),
    ("bch_haskoin_txs", f"https://api.haskoin.com/bch/address/bitcoincash:{A}/transactions/full?limit=100"),
    ("bch_fullstack_balance", f"https://api.fullstack.cash/v5/electrumx/balance/bitcoincash:{A}"),
    ("bch_fullstack_txs", f"https://api.fullstack.cash/v5/electrumx/transactions/bitcoincash:{A}"),
]:
    res = get(url); save(f"data/wallets_raw/{name}.json", url, res); print(name, "ok" if res is not None else "fail"); time.sleep(3)
# 3. OTX and urlscan for all 258 (read-only public search)
for d in allc2:
    for tag, url in [
        ("otx", f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/general"),
        ("urlscan", f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(d)}&size=100"),
    ]:
        p = f"data/infra/raw/{d}.{tag}.json"
        if os.path.exists(p): continue
        res = get(url, tries=2); save(p, url, res); time.sleep(2 if tag == "otx" else 6)
    print("otx/urlscan", d)
print("done")
