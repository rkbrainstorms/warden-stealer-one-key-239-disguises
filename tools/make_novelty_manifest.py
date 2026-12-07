#!/usr/bin/env python3
"""Regenerate data/new_samples_04Dec/novelty_manifest.md, including the table of the 23 hostnames
that appear in OTX pulses, straight from the raw OTX responses in lookups_request/results/raw_hosts/.
Run from warden/: python3 tools/make_novelty_manifest.py"""
import csv, json, os, re
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"
N = W + "data/new_samples_04Dec/"; R = N + "lookups_request/results/"
HEAD = open(W + "tools/novelty_manifest_head.md").read()
first = {}
for r in csv.DictReader(open(R + "samples_277_summary.csv")):
    d = r["yaraify_first_seen"][:10]
    if d:
        for h in r["c2_hosts_defanged"].split():
            first[h] = min(first.get(h, "9"), d)
rows = []
for x in csv.DictReader(open(R + "hosts_141_summary.csv")):
    raw = json.load(open(R + "raw_hosts/" + x["host_defanged"].replace("[.]", ".") + ".json"))
    pi = (raw.get("otx") or {}).get("pulse_info") or {}
    ps = pi.get("pulses") or []
    if not ps:
        continue
    ps.sort(key=lambda p: p["created"])
    authors = sorted({p["author"]["username"] for p in ps})
    labels = sorted({re.sub(r"\s*\|.*", "", p["name"]).strip() for p in ps})
    rows.append(dict(host=x["host_defanged"], count=pi.get("count", len(ps)), returned=len(ps), author=", ".join(authors),
                     label=", ".join(labels), first=ps[0]["created"][:16].replace("T", " "), first_title_date=(re.split(r"\s*\|\s*", ps[0]["name"]) + ["", ""])[1], first_part=(re.search(r"Part (\d+/\d+)", ps[0]["name"]).group(1) if "Part" in ps[0]["name"] else "none"),
                     last=ps[-1]["created"][:16].replace("T", " "), sample=first.get(x["host_defanged"], ""),
                     lookup=raw.get("otx_ts", "").replace("T", " ").rstrip("Z")))
rows.sort(key=lambda r: r["first"])
earliest = rows[0]
before = sum(1 for r in rows if r["sample"] and r["first"][:10] < r["sample"])
lines = [HEAD.rstrip() + "\n",
         f"## The {len(rows)} hostnames in OTX pulses\n",
         "All of them are only in pulses by one OTX user, LTNA-Australia, titled \"Botnet_C2 / date / Part n/m\" (OTX uses a vertical bar as the separator). These are automated daily pulses, "
         "split into numbered parts when long; they carry the tag `botnet_c2` and no malware family. \"From 1 November\" in the paper means: the oldest of these pulses that "
         f"lists any of the hostnames was created on {earliest['first'][:10]} at {earliest['first'][11:]} UTC ({earliest['host']}). It is not the start of the feed itself, "
         "which was not checked.\n",
         f"Compared with the earliest YARAify sighting of a sample that names the hostname, the first pulse came earlier for {before} of the {len(rows)} hostnames and the same day or later for the rest.\n",
         "Columns: pulse count as reported by OTX (`pulse_info.count`; all pulses were returned in one response, so there is no paging); author and label of the pulses; "
         "creation time (UTC) of the oldest and newest pulse; the date and part number printed in the oldest pulse's title (OTX pulse titles read \"Botnet_C2 / date / Part n/m\"; the part number is the feed's own splitting of a long daily list, not a query page; the title date is usually one day after the UTC creation time, which fits a feed run on Australian time); earliest YARAify sighting of a sample naming the hostname; time of the OTX query.\n",
         "| Hostname | Pulse count | Author | Label | Oldest pulse created (UTC) | Oldest pulse: date in title | Oldest pulse: part | Newest pulse created (UTC) | First sample sighting | OTX queried (UTC) |",
         "|---|---|---|---|---|---|---|---|---|---|"]
for r in rows:
    assert r["count"] == r["returned"]
    lines.append(f"| {r['host']} | {r['count']} | {r['author']} | {r['label']} | {r['first']} | {r['first_title_date']} | {r['first_part']} | {r['last']} | {r['sample']} | {r['lookup']} |")
lines.append("\nThe same table is in novelty_manifest_otx.csv (one row per hostname, same columns).")
# self-check: every table row has exactly 10 cells and each date/time cell has the right shape
pat = [None, r"\d+", None, r"Botnet_C2", r"2026-\d\d-\d\d \d\d:\d\d", r"[A-Z][a-z]{2} \d{1,2}, 2026", r"\d+/\d+|none",
       r"2026-\d\d-\d\d \d\d:\d\d", r"(2026-\d\d-\d\d)?", r"2026-12-05 \d\d:\d\d:\d\d"]
for ln in lines:
    if ln.startswith("| ") and "[.]" in ln:
        cells = [c.strip() for c in ln.strip("|").split("|")]
        assert len(cells) == 10, ln
        for c, pt in zip(cells, pat):
            assert pt is None or re.fullmatch(pt, c), (c, pt, ln)
open(N + "novelty_manifest.md", "w").write("\n".join(lines) + "\n")
keys = ["host", "count", "author", "label", "first", "first_title_date", "first_part", "last", "sample", "lookup"]
names = ["hostname", "pulse_count", "author", "label", "oldest_pulse_created_utc", "oldest_pulse_title_date", "oldest_pulse_part",
         "newest_pulse_created_utc", "first_sample_sighting", "otx_queried_utc"]
with open(N + "novelty_manifest_otx.csv", "w", newline="") as fh:
    w = csv.writer(fh); w.writerow(names); [w.writerow([r[k] for k in keys]) for r in rows]
print(len(rows), "rows; earliest", earliest["first"], "; pulse before first sample:", before)
