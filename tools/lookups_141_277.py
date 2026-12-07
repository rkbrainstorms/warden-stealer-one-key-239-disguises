#!/usr/bin/env python3
"""Passive lookups for the 141 late-2026 C2 hostnames and the 277 samples that named them.
Never contacts the hostnames. Keyless public services only:
  hosts:   dns.google DoH (A, AAAA, NS), rdap.org, crt.sh, AlienVault OTX, urlscan.io search
  samples: YARAify lookup_hash, tria.ge public report search and overview page, urlscan.io hash search, OTX file
No MalwareBazaar, no API keys.
Usage: python3 lookups_141_277.py hosts|samples REQDIR
Raw responses go to REQDIR/results/raw_{hosts,samples}/, every request is logged with its UTC time
in REQDIR/results/query_log_{hosts,samples}.csv. Re-running skips finished items."""
import csv, json, os, re, sys, time, urllib.parse, urllib.request, html
UA = {"User-Agent": "independent-research-passive-lookup/1"}
mode, req = sys.argv[1], sys.argv[2]
res_dir = os.path.join(req, "results"); raw = os.path.join(res_dir, "raw_" + mode)
os.makedirs(raw, exist_ok=True)
LOG = os.path.join(res_dir, f"query_log_{mode}.csv")
def now(): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
def fetch(url, data=None, tries=3, pause=4, want_json=True):
    for i in range(tries):
        ts = now()
        try:
            r = urllib.request.Request(url, data=data, headers=UA)
            with urllib.request.urlopen(r, timeout=90) as resp:
                body = resp.read(); code = resp.status
        except Exception as e:
            body, code = b"", getattr(e, "code", str(e)[:60])
        with open(LOG, "a", newline="") as f:
            csv.writer(f).writerow([ts, url, code, len(body)])
        if code == 200:
            if not want_json: return ts, body.decode("utf-8", "replace")
            if body[:1] in (b"{", b"["):
                try: return ts, json.loads(body)
                except Exception: pass
        if code == 404 and want_json: return ts, {"_http": 404}
        time.sleep(pause * (i + 1))
    return ts, None

def hosts():
    hl = [l.strip() for l in open(os.path.join(req, "hostnames_141.txt")) if l.strip()]
    if os.environ.get("REVERSE"): hl.reverse()  # second worker from the other end
    for d in hl:
        p = os.path.join(raw, d + ".json")
        if os.path.exists(p) and all(k in json.load(open(p)) for k in ("crtsh", "rdap", "dns_NS")) and json.load(open(p)).get("crtsh") is not None: continue
        rec = json.load(open(p)) if os.path.exists(p) else {"host": d}
        q = urllib.parse.quote(d)
        jobs = [("dns_A", f"https://dns.google/resolve?name={q}&type=A", 3),
                ("dns_AAAA", f"https://dns.google/resolve?name={q}&type=AAAA", 3),
                ("dns_NS", f"https://dns.google/resolve?name={q}&type=NS", 3),
                ("rdap", f"https://rdap.org/domain/{q}", 3),
                ("otx", f"https://otx.alienvault.com/api/v1/indicators/domain/{q}/general", 3),
                ("urlscan", f"https://urlscan.io/api/v1/search/?q=domain:{q}&size=100", 3),
                ("crtsh", f"https://crt.sh/?q={q}&output=json", 5)]
        for k, url, tries in jobs:
            if rec.get(k) is not None: continue
            ts, data = fetch(url, tries=tries, pause=8 if k == "crtsh" else 4)
            rec[k] = data; rec[k + "_ts"] = ts
            time.sleep({"urlscan": 6, "crtsh": 3}.get(k, 1))
        json.dump(rec, open(p, "w"))
        print(now(), d, flush=True)

def triage_list(h):
    url = "https://tria.ge/reports?q=" + urllib.parse.quote("sha256:" + h)
    ts, s = fetch(url, want_json=False, tries=3)
    out = []
    if s is None: return ts, None
    for m in re.finditer(r'<a class="row[^"]*" href="/([0-9]{6}-[a-z0-9]{10})".*?</a>', s, re.S):
        blk = m.group(0)
        g = lambda pat: (re.search(pat, blk, re.S) or [None, None])[1]
        tb = re.search(r'<div class="tags nano">(.*?)</div>', blk, re.S)
        tags = re.findall(r'<span[^>]*>([^<]+)</span>', tb.group(1)) if tb else []
        out.append({"id": m.group(1), "created": g(r'h-datetime="([^"]+)"'),
                    "filename": html.unescape(g(r'column-target" title="([^"]*)"') or ""),
                    "tags": [html.unescape(t.strip()) for t in tags if t.strip()],
                    "score": g(r'<div class="score">([^<]*)<')})
    seen = set(); out = [o for o in out if not (o["id"] in seen or seen.add(o["id"]))]
    return ts, out

def triage_overview(sid):
    ts, s = fetch(f"https://tria.ge/{sid}", want_json=False, tries=2)
    if s is None: return ts, None
    o = {"tags": sorted(set(html.unescape(t) for t in re.findall(r'href="/(?:reports\?q=tags:|s/family:)[^"]*"[^>]*>([^<]+)<', s))),
         "signatures": sorted(set(re.findall(r'"name":"([^"]{3,120})","score"', s))),
         "families": sorted(set(re.findall(r'family:([A-Za-z0-9_.\-]+)', s))),
         }
    m = re.search(r'extracted_labels:\s*(\[.*?\]|null)', s)
    o["extracted_labels"] = m.group(1) if m else None
    t = re.sub(r"<[^>]+>", " ", s); t = re.sub(r"\s+", " ", t)
    m = re.search(r"Malware Config(.{0,1500}?)Targets", t)
    o["malware_config_text"] = m.group(1).strip() if m else None
    m = re.search(r"Targets (.{0,1200}?)(?:Score|Signatures|&copy;)", t)
    o["targets_text"] = m.group(1).strip() if m else None
    return ts, o

def samples():
    rows = list(csv.DictReader(open(os.path.join(req, "samples_277.csv"))))
    for r in rows:
        h = r["sha256"].strip().lower()
        p = os.path.join(raw, h + ".json")
        rec = json.load(open(p)) if os.path.exists(p) else {"sha256": h}
        if rec.get("yaraify") is None:
            rec["yaraify_ts"], rec["yaraify"] = fetch("https://yaraify-api.abuse.ch/api/v1/",
                data=json.dumps({"query": "lookup_hash", "search_term": h}).encode())
        if rec.get("otx") is None:
            rec["otx_ts"], rec["otx"] = fetch(f"https://otx.alienvault.com/api/v1/indicators/file/{h}/general")
        if rec.get("urlscan") is None:
            rec["urlscan_ts"], rec["urlscan"] = fetch(f"https://urlscan.io/api/v1/search/?q=hash:{h}&size=100")
            time.sleep(6)
        if rec.get("triage") is None:
            rec["triage_ts"], rec["triage"] = triage_list(h)
            time.sleep(2)
        if rec.get("triage") and rec.get("triage_overview") is None:
            ov = {}
            for item in rec["triage"][:3]:
                ts, o = triage_overview(item["id"]); ov[item["id"]] = {"ts": ts, "data": o}; time.sleep(2)
            rec["triage_overview"] = ov
        json.dump(rec, open(p, "w"))
        print(now(), h[:16], flush=True)

{"hosts": hosts, "samples": samples}[mode]()
print(now(), "done", flush=True)
