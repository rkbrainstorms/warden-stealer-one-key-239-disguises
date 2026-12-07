#!/usr/bin/env python3
"""Summarise the passive lookups for the Warden C2 domains (open tasks 5 and 6).
Reads only saved JSON in data/infra/raw/ (crt.sh, OTX, urlscan search). Makes no requests.
Usage (run from the warden/ folder):
  python3 tools/build_passive_summary.py
Writes data/infra/c2_domains_certs_otx_urlscan.csv and prints summary counts."""
import collections, csv, json, os, re
RAW = "data/infra/raw"
OUT = "data/infra/c2_domains_certs_otx_urlscan.csv"
allc2 = [l.strip() for l in open("data/infra/all_c2_domains.txt") if l.strip()]
subset = set(l.strip() for l in open("data/infra/crtsh_subset.txt") if l.strip())

def load(p):
    try:
        return json.load(open(p))
    except Exception:
        return None

def issuer_org(name):
    m = re.search(r"O=([^,]+)", name or "")
    o = (m.group(1) if m else name or "").strip('"')
    for k, v in (("Let's Encrypt", "Let's Encrypt"), ("ZeroSSL", "ZeroSSL"), ("Google Trust", "Google Trust Services"),
                 ("Sectigo", "Sectigo"), ("SSL Corp", "SSL Corporation"), ("Cloudflare", "Cloudflare"),
                 ("DigiCert", "DigiCert"), ("GoDaddy", "GoDaddy"), ("Amazon", "Amazon")):
        if k.lower() in o.lower():
            return v
    return o

rows = []
for d in allc2:
    r = {"domain": d, "crtsh_checked": d in subset}
    c = load(f"{RAW}/{d}.crtsh.json")
    certs = c.get("crtsh") if isinstance(c, dict) else None
    if certs is None:
        r.update(crtsh_status="not_checked" if d not in subset else "failed")
    else:
        # one row per certificate id (precert and leaf share nothing; dedupe by id)
        seen = {}
        for x in certs:
            seen[x.get("id")] = x
        certs = list(seen.values())
        nb = sorted(x.get("not_before", "")[:10] for x in certs if x.get("not_before"))
        iss = collections.Counter(issuer_org(x.get("issuer_name")) for x in certs)
        names = set()
        for x in certs:
            for n in (x.get("name_value") or "").split("\n"):
                n = n.strip().lower()
                if n and n != d and n != "*." + d:
                    names.add(n)
        r.update(crtsh_status="ok", cert_count=len(certs), first_cert=nb[0] if nb else "",
                 last_cert=nb[-1] if nb else "", issuers=";".join(f"{k}:{v}" for k, v in iss.most_common()),
                 other_names=";".join(sorted(names)[:15]), other_names_count=len(names))
    o = load(f"{RAW}/{d}.otx.json")
    od = o.get("data") if isinstance(o, dict) else None
    if od:
        pi = od.get("pulse_info", {}) or {}
        pulses = pi.get("pulses", []) or []
        r.update(otx_status="ok", otx_pulses=pi.get("count", 0),
                 otx_pulse_names=" | ".join(sorted(set(p.get("name", "")[:80] for p in pulses)))[:600],
                 otx_first_pulse=min((p.get("created", "")[:10] for p in pulses), default=""))
    else:
        r.update(otx_status="failed" if o is not None else "not_checked")
    u = load(f"{RAW}/{d}.urlscan.json")
    ud = u.get("data") if isinstance(u, dict) else None
    if ud is not None:
        res = ud.get("results", []) or []
        times = sorted(x.get("task", {}).get("time", "")[:10] for x in res)
        ips = collections.Counter(x.get("page", {}).get("ip") for x in res if x.get("page", {}).get("ip"))
        asn = collections.Counter(x.get("page", {}).get("asnname") for x in res if x.get("page", {}).get("asnname"))
        titles = collections.Counter(x.get("page", {}).get("title") for x in res if x.get("page", {}).get("title"))
        status = collections.Counter(str(x.get("page", {}).get("status")) for x in res if x.get("page", {}).get("status"))
        tags = collections.Counter(t for x in res for t in x.get("task", {}).get("tags", []) or [])
        r.update(urlscan_status="ok", urlscan_total=ud.get("total", len(res)), urlscan_first=times[0] if times else "",
                 urlscan_last=times[-1] if times else "", urlscan_ips=";".join(ips),
                 urlscan_asn=";".join(f"{k}:{v}" for k, v in asn.most_common()),
                 urlscan_http_status=";".join(f"{k}:{v}" for k, v in status.most_common()),
                 urlscan_titles=" | ".join(t[:60] for t, _ in titles.most_common(3)),
                 urlscan_tags=";".join(f"{k}:{v}" for k, v in tags.most_common(5)))
    else:
        r.update(urlscan_status="failed" if u is not None else "not_checked")
    rows.append(r)

cols = ["domain", "crtsh_checked", "crtsh_status", "cert_count", "first_cert", "last_cert", "issuers", "other_names_count",
        "other_names", "otx_status", "otx_pulses", "otx_first_pulse", "otx_pulse_names", "urlscan_status", "urlscan_total",
        "urlscan_first", "urlscan_last", "urlscan_ips", "urlscan_asn", "urlscan_http_status", "urlscan_titles", "urlscan_tags"]
with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=cols)
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in cols})

# summary
C = collections.Counter
ok = [r for r in rows if r.get("crtsh_status") == "ok" and r["crtsh_checked"]]
print("crt.sh checked", sum(r["crtsh_checked"] for r in rows), "ok", len(ok),
      "failed", sum(r.get("crtsh_status") == "failed" for r in rows),
      "with certs", sum(r.get("cert_count", 0) > 0 for r in ok), "total certs", sum(r.get("cert_count", 0) for r in ok))
iss = C()
for r in ok:
    for p in (r.get("issuers") or "").split(";"):
        if p:
            k, v = p.rsplit(":", 1); iss[k] += int(v)
print("issuers", iss.most_common(8))
print("first-cert month", sorted(C(r["first_cert"][:7] for r in ok if r.get("first_cert")).items()))
print("first cert before 2026-01", sorted((r["first_cert"], r["domain"], r["cert_count"]) for r in ok if r.get("first_cert") and r["first_cert"] < "2026-01"))
print("otx ok", sum(r.get("otx_status") == "ok" for r in rows), "with pulses", sum((r.get("otx_pulses") or 0) > 0 for r in rows))
print("urlscan ok", sum(r.get("urlscan_status") == "ok" for r in rows), "with scans", sum((r.get("urlscan_total") or 0) > 0 for r in rows),
      "total scans", sum(r.get("urlscan_total") or 0 for r in rows))
tg = C(); asn = C(); fm = C()
for r in rows:
    for p in (r.get("urlscan_tags") or "").split(";"):
        if p: tg[p.rsplit(":", 1)[0]] += 1
    for p in (r.get("urlscan_asn") or "").split(";"):
        if p: asn[p.rsplit(":", 1)[0]] += 1
    if r.get("urlscan_first"): fm[r["urlscan_first"][:7]] += 1
print("urlscan tags (domains)", tg.most_common(10)); print("urlscan ASN (domains)", asn.most_common(10))
print("urlscan first-scan month", sorted(fm.items()))
