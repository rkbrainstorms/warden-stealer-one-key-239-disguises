#!/usr/bin/env python3
"""Print the headline counts of the 5 December 2026 passive lookups from the saved CSVs.
Offline only: reads lookups_request/results/. Run from warden/: python3 -I tools/lookups_brief.py"""
import csv, collections as C, os, re
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join(W, "data/new_samples_04Dec/lookups_request/results/")
pos = lambda v: v not in ("", "0")

print("requests by service (HTTP status: count), retries included")
for f, what in (("query_log_hosts.csv", "141 hostnames"), ("query_log_samples.csv", "277 samples")):
    print(" ", what)
    n = C.defaultdict(C.Counter)
    for ts, url, st, size in csv.reader(open(R + f)):
        n[re.sub(r"^https?://([^/]+).*", r"\1", url)][st] += 1
    for svc, c in sorted(n.items()):
        print(f"    {svc:<24} " + ", ".join(f"{k}: {v}" for k, v in sorted(c.items())))

h = list(csv.DictReader(open(R + "hosts_141_summary.csv")))
print(f"\n{len(h)} hostnames")
print("  DNS now       ", ", ".join(f"{k} {v}" for k, v in C.Counter(x["dns_status"] for x in h).most_common()))
cr = C.Counter(x["created"][:7] for x in h if x["created"])
print("  RDAP created  ", sum(cr.values()), "of", len(h), "|", ", ".join(f"{k}: {v}" for k, v in sorted(cr.items())))
print("  registry hold ", sum("hold" in x["status"] for x in h))
print("  crt.sh certs  ", sum(pos(x["crtsh_certs"]) for x in h), "hostnames")
print("  OTX pulses    ", sum(pos(x["otx_pulses"]) for x in h), "hostnames")
print("  urlscan scans ", sum(pos(x["urlscan_results"]) for x in h), "hostnames")

s = list(csv.DictReader(open(R + "samples_277_summary.csv")))
fam = lambda w: sum(w in x["triage_families"].lower() for x in s)
print(f"\n{len(s)} samples")
print("  YARAify       ", sum(bool(x["yaraify_first_seen"]) for x in s), "with a first-seen date")
print("  tria.ge       ", sum(pos(x["triage_reports"]) for x in s), "with a public report;",
      fam("hijackloader"), "HijackLoader,", fam("xmrig"), "XMRig,", fam("warden"), "labelled warden_stealer")
print("  urlscan hash  ", sum(pos(x["urlscan_results"]) for x in s), "hits")
