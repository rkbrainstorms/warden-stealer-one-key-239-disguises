#!/usr/bin/env python3
"""Build the community IOC release: release/warden_late2026_iocs.csv (defanged) and
release/warden_late2026_stix21.json (STIX 2.1 bundle, TLP:CLEAR, raw values as STIX requires)."""
import json, csv, os, uuid, datetime as D
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); W = f"{R}/data/new_samples_04Dec/"; O = f"{R}/release/"
NS = uuid.UUID("5d0f6c8e-8a77-4a4e-9c3b-6f2f0c1e9a11")
sid = lambda t, k: f"{t}--{uuid.UUID(bytes=uuid.uuid5(NS, t + '|' + k).bytes, version=4)}"  # deterministic, v4-shaped
NOW = "2026-12-05T04:00:00.000Z"; TLP = "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487"
er = json.load(open(W + "emulation_results.json")); kp = json.load(open(W + "c2_key_profiles.json"))
camp = {c["profile"]: c for c in json.load(open(W + "campaigns.json"))}
pid = {(r["key"], r["id8"]): "P%02d" % (i + 1) for i, r in enumerate(kp["profiles"])}
sp = {p["sample"]: pid[(p["key"], p["id8"])] for p in kp["per_sample"]}
hosts = {h["host"]: h for h in er["c2_hosts"]}
ident = dict(type="identity", spec_version="2.1", id=sid("identity", "author"), created=NOW, modified=NOW,
             name="One Key, 239 Disguises (independent research)", identity_class="individual")
mal = dict(type="malware", spec_version="2.1", id=sid("malware", "warden"), created=NOW, modified=NOW, name="Warden Stealer",
           aliases=["WardenStealer", "CallbackBeaver"], is_family=True, malware_types=["spyware"], created_by_ref=ident["id"], object_marking_refs=[TLP])
objs = [ident, mal]; rows = []
def ind(name, pattern, desc, first):
    i = dict(type="indicator", spec_version="2.1", id=sid("indicator", pattern), created=NOW, modified=NOW, name=name, description=desc,
             pattern=pattern, pattern_type="stix", valid_from=f"{first}T00:00:00Z" if first else NOW, indicator_types=["malicious-activity"],
             created_by_ref=ident["id"], object_marking_refs=[TLP], confidence=60)
    objs.append(i); objs.append(dict(type="relationship", spec_version="2.1", id=sid("relationship", i["id"]), created=NOW, modified=NOW,
             relationship_type="indicates", source_ref=i["id"], target_ref=mal["id"], object_marking_refs=[TLP]))
    return i["id"]
hid = {}
for h, m in sorted(hosts.items()):
    profs = sorted({sp[r["sample"]] for r in er["results"] if h in (r.get("c2_hosts") or []) and r["sample"] in sp})
    hid[h] = ind(f"Warden C2 hostname {h}", f"[domain-name:value = '{h}']",
                 f"C2 hostname recovered by emulation (no network) from {m['samples']} public samples first seen {m['first_seen']} to {m['last_seen']}. "
                 f"Key profiles: {', '.join(profs) or 'none decoded'}. A name in sample code, not a server confirmed live.", m["first_seen"])
    rows.append(dict(type="hostname", value=h.replace(".", "[.]"), samples=m["samples"], first_seen=m["first_seen"], last_seen=m["last_seen"], profiles=" ".join(profs), key="", id8="", hostnames=""))
fid = {}
for r in er["results"]:
    if not r.get("c2_hosts"): continue
    s = r["sample"]
    fid[s] = ind(f"Warden late-2026 {'loader' if r['kind'] == 'loader' else 'stealer memory dump'} {s[:12]}", f"[file:hashes.'SHA-256' = '{s}']",
                 f"C2 hostnames: {', '.join(r['c2_hosts'])}. Key profile: {sp.get(s, 'not decoded')}.", None)
    rows.append(dict(type="sha256", value=s, samples=1, first_seen="", last_seen="", profiles=sp.get(s, ""), key="", id8="",
                     hostnames=" ".join(h.replace(".", "[.]") for h in r["c2_hosts"])))
for (k, i8), P in pid.items():
    c = camp[P]; ss = [s for s, p in sp.items() if p == P]
    objs.append(dict(type="grouping", spec_version="2.1", id=sid("grouping", P), created=NOW, modified=NOW, name=f"Warden key profile {P}",
        context="suspicious-activity", created_by_ref=ident["id"], object_marking_refs=[TLP],
        description=(f"{len(ss)} samples first seen {c['first_seen']} to {c['last_seen']} sharing one C2 encryption key and 8-byte value. "
                     f"Key {k}; value {i8}. Grouping by key is confirmed; reading a profile as one customer is inferred."),
        object_refs=[mal["id"]] + sorted({fid[s] for s in ss if s in fid}) + sorted({hid[h["host"]] for h in c["hostnames"] if h["host"] in hid})))
    rows.append(dict(type="key_profile", value=P, samples=len(ss), first_seen=c["first_seen"], last_seen=c["last_seen"], profiles=P, key=k, id8=i8,
                     hostnames=" ".join(h["host"].replace(".", "[.]") for h in c["hostnames"])))
os.makedirs(O, exist_ok=True)
json.dump(dict(type="bundle", id=sid("bundle", NOW), objects=objs), open(O + "warden_late2026_stix21.json", "w"), indent=1)
with open(O + "warden_late2026_iocs.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
print(len(objs), "STIX objects;", len(rows), "CSV rows")
