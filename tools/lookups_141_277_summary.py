#!/usr/bin/env python3
"""Summarise raw results of lookups_141_277.py into CSV/JSON.
Usage: python3 lookups_141_277_summary.py REQDIR
Writes results/hosts_141_summary.csv, results/samples_277_summary.csv, results/profiles_summary.csv.
Hostnames are defanged in every output column ending in _defanged; the raw JSON keeps them as returned."""
import csv, json, os, sys, collections
req = sys.argv[1]; res = os.path.join(req, "results")
def defang(h): return h.replace(".", "[.]") if h else h
def ans(d, typ):
    if not d or "Answer" not in d: return []
    return sorted({a["data"].rstrip(".") for a in d["Answer"] if a.get("type") == typ})
def rdap_fields(r):
    out = {"registrar": "", "created": "", "expires": "", "updated": "", "status": "", "rdap_result": ""}
    if r is None: out["rdap_result"] = "no answer"; return out
    if r.get("_http") == 404: out["rdap_result"] = "not found (404)"; return out
    out["rdap_result"] = "ok"
    for e in r.get("events", []):
        a = e.get("eventAction"); d = (e.get("eventDate") or "")[:10]
        if a == "registration": out["created"] = d
        elif a == "expiration": out["expires"] = d
        elif a == "last changed": out["updated"] = d
    out["status"] = ";".join(r.get("status", []))
    for ent in r.get("entities", []):
        if "registrar" in ent.get("roles", []):
            v = ent.get("vcardArray", [None, []])[1]
            fn = [x[3] for x in v if x and x[0] == "fn"]
            out["registrar"] = fn[0] if fn else ent.get("handle", "")
    return out
rows = list(csv.DictReader(open(os.path.join(req, "samples_277.csv"))))
host_samples = collections.defaultdict(set); host_prof = collections.defaultdict(set)
for r in rows:
    for h in r["c2_hostnames"].split():
        host_samples[h].add(r["sha256"]); host_prof[h].add(r["profile"])
# hosts
H = []
for d in [l.strip() for l in open(os.path.join(req, "hostnames_141.txt")) if l.strip()]:
    p = os.path.join(res, "raw_hosts", d + ".json")
    if not os.path.exists(p): continue
    x = json.load(open(p))
    st = (x.get("dns_A") or {}).get("Status")
    crt = x.get("crtsh")
    if not isinstance(crt, list): crt = None
    nb = sorted(c.get("not_before", "")[:10] for c in crt) if crt else []
    ids = {c.get("id") for c in crt} if crt else set()
    issuers = sorted({(c.get("issuer_name") or "").split("O=")[-1].split(",")[0] for c in crt}) if crt else []
    rd = rdap_fields(x.get("rdap"))
    otx = x.get("otx") or {}
    pulses = (otx.get("pulse_info") or {}).get("pulses", [])
    us = x.get("urlscan") or {}
    H.append({"host_defanged": defang(d),
        "dns_status": {0: "NOERROR", 3: "NXDOMAIN", 2: "SERVFAIL"}.get(st, st), "dns_ts": x.get("dns_A_ts"),
        "A": " ".join(ans(x.get("dns_A"), 1)), "AAAA": " ".join(ans(x.get("dns_AAAA"), 28)),
        "NS": " ".join(ans(x.get("dns_NS"), 2)),
        **rd, "rdap_ts": x.get("rdap_ts"),
        "crtsh_certs": "" if crt is None else len(ids), "crtsh_first_not_before": nb[0] if nb else "",
        "crtsh_last_not_before": nb[-1] if nb else "", "crtsh_issuers": ";".join(i for i in issuers if i),
        "crtsh_ts": x.get("crtsh_ts"),
        "otx_pulses": "" if not otx else (otx.get("pulse_info") or {}).get("count", 0),
        "otx_pulse_names": "; ".join(p.get("name", "") for p in pulses[:5]), "otx_ts": x.get("otx_ts"),
        "urlscan_results": "" if not us else us.get("total", 0), "urlscan_ts": x.get("urlscan_ts"),
        "samples": len(host_samples[d]), "profiles": " ".join(sorted(host_prof[d]))})
with open(os.path.join(res, "hosts_141_summary.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(H[0].keys())); w.writeheader(); w.writerows(H)
# samples
S = []
for r in rows:
    h = r["sha256"].strip().lower(); p = os.path.join(res, "raw_samples", h + ".json")
    if not os.path.exists(p): continue
    x = json.load(open(p))
    y = x.get("yaraify") or {}; yd = y.get("data") if isinstance(y.get("data"), dict) else {}
    md = yd.get("metadata", {}) if yd else {}
    tasks = yd.get("tasks", []) if yd else []
    rules = sorted({s.get("rule_name") for t in tasks for s in t.get("static_results", []) if s.get("rule_name")})
    clam = sorted({c for t in tasks for c in (t.get("clamav_results") or [])})
    yfn = sorted({t.get("file_name") for t in tasks if t.get("file_name")})
    tg = x.get("triage") or []
    ov = x.get("triage_overview") or {}
    fams = sorted({f for v in ov.values() for f in ((v.get("data") or {}).get("families") or [])})
    ttags = sorted({t for v in ov.values() for t in ((v.get("data") or {}).get("tags") or [])} | {t for i in tg for t in i["tags"]})
    sigs = sorted({t for v in ov.values() for t in ((v.get("data") or {}).get("signatures") or [])})
    otx = x.get("otx") or {}; pulses = (otx.get("pulse_info") or {}).get("pulses", [])
    us = x.get("urlscan") or {}
    urls = sorted({(u.get("page") or {}).get("url", "") or (u.get("task") or {}).get("url", "") for u in us.get("results", [])})
    S.append({"sha256": h, "profile": r["profile"],
        "c2_hosts_defanged": " ".join(defang(c) for c in r["c2_hostnames"].split()),
        "yaraify_first_seen": md.get("first_seen", ""), "yaraify_sightings": md.get("sightings", ""),
        "yaraify_file_names": " | ".join(yfn), "file_size": md.get("file_size", ""), "imphash": md.get("imphash", ""),
        "yaraify_vigia_rules": " ".join(x for x in rules if "WARDEN" in x.upper()),
        "yaraify_rule_count": len(rules), "clamav": " | ".join(clam), "yaraify_ts": x.get("yaraify_ts"),
        "triage_reports": len(tg), "triage_first_created": min((i["created"] or "" for i in tg), default=""),
        "triage_file_names": " | ".join(sorted({i["filename"] for i in tg})),
        "triage_max_score": max((int(i["score"]) for i in tg if (i["score"] or "").isdigit()), default=""),
        "triage_tags": " ".join(ttags), "triage_families": " ".join(fams),
        "triage_signatures": " | ".join(sigs), "triage_ts": x.get("triage_ts"),
        "otx_pulses": (otx.get("pulse_info") or {}).get("count", "") if otx else "",
        "otx_pulse_names": "; ".join(p.get("name", "") for p in pulses[:5]), "otx_ts": x.get("otx_ts"),
        "urlscan_results": us.get("total", "") if us else "",
        "urlscan_delivery_urls_defanged": " | ".join(u.replace("http", "hxxp", 1).replace(".", "[.]") for u in urls if u),
        "urlscan_ts": x.get("urlscan_ts")})
with open(os.path.join(res, "samples_277_summary.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(S[0].keys())); w.writeheader(); w.writerows(S)
# per-profile roll-up (CTI view)
hidx = {h["host_defanged"]: h for h in H}
P = collections.defaultdict(lambda: {"samples": 0, "hosts": set(), "first": [], "names": set(), "reg": collections.Counter(),
                                       "created": [], "ns": collections.Counter(), "live": 0})
for s in S:
    q = P[s["profile"]]; q["samples"] += 1
    if s["yaraify_first_seen"]: q["first"].append(s["yaraify_first_seen"][:10])
    for n in (s["yaraify_file_names"] + " | " + s["triage_file_names"]).split(" | "):
        if n.strip() and len(n) < 60 and not all(c in "0123456789abcdef" for c in n.strip()): q["names"].add(n.strip())
    for c in s["c2_hosts_defanged"].split(): q["hosts"].add(c)
out = []
for prof, q in sorted(P.items(), key=lambda kv: -kv[1]["samples"]):
    for c in q["hosts"]:
        h = hidx.get(c)
        if not h: continue
        if h["registrar"]: q["reg"][h["registrar"]] += 1
        if h["created"]: q["created"].append(h["created"])
        for n in h["NS"].split(): q["ns"][".".join(n.split(".")[-2:])] += 1
        if h["A"]: q["live"] += 1
    out.append({"profile": prof, "samples": q["samples"], "hosts": len(q["hosts"]), "hosts_resolving_now": q["live"],
        "sample_first_seen_min": min(q["first"], default=""), "sample_first_seen_max": max(q["first"], default=""),
        "domain_created_min": min(q["created"], default=""), "domain_created_max": max(q["created"], default=""),
        "registrars": "; ".join(f"{k} ({v})" for k, v in q["reg"].most_common(3)),
        "ns_providers": "; ".join(f"{k} ({v})" for k, v in q["ns"].most_common(3)),
        "file_names_sample": " | ".join(sorted(q["names"])[:8]), "hosts_defanged": " ".join(sorted(q["hosts"]))})
with open(os.path.join(res, "profiles_summary.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(out[0].keys())); w.writeheader(); w.writerows(out)
print(len(H), "hosts,", len(S), "samples,", len(out), "profiles")
