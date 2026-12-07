#!/usr/bin/env python3
"""Figures 10 and 11: sample flow (1,155 -> 807 -> 277 -> 239 -> 81 profiles) and the campaign timeline
of the largest key profiles. Reads data/new_samples_04Dec/campaigns.json and emulation_results.json."""
import json, os, datetime as D, collections
import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); W = f"{R}/data/new_samples_04Dec/"
plt.rcParams.update({"font.family": "Inter", "font.size": 9.5, "savefig.dpi": 220, "savefig.bbox": "tight"})
NAVY, OCHRE, CRIMSON, MIST, GREY = "#257de0", "#00b894", "#f47230", "#e9edf3", "#7a7f88"
# ---- flow
fig, ax = plt.subplots(figsize=(9, 3.1)); ax.axis("off"); ax.set_xlim(0, 10); ax.set_ylim(0, 3.2)
boxes = [(0.1, "1,155", "public files\n(YARAify rules,\n4 Dec 2026)", GREY),
         (2.1, "807", "emulated\n616 loaders\n191 memory dumps", NAVY),
         (4.1, "277", "gave C2 hostnames\n(141 names)", NAVY),
         (6.1, "239", "message decoded\nkey recovered", OCHRE),
         (8.1, "81", "key profiles\n(campaign clusters)", CRIMSON)]
for x, n, t, col in boxes:
    ax.add_patch(FancyBboxPatch((x, 0.9), 1.7, 1.9, boxstyle="round,pad=0.03", fc=col, ec="none"))
    ax.text(x + 0.85, 2.3, n, ha="center", va="center", color="white", fontsize=17, weight="bold")
    ax.text(x + 0.85, 1.45, t, ha="center", va="center", color="white", fontsize=8.2)
for x in (1.85, 3.85, 5.85, 7.85):
    ax.annotate("", (x + 0.24, 1.85), (x - 0.02, 1.85), arrowprops=dict(arrowstyle="-|>", color=GREY, lw=1.4))
notes = [(1.95, "328 not tied to Warden\n20 decoded statically"), (3.95, "530 without C2:\nUPX, no injection,\ndump crashes"),
         (5.95, "38 not decoded: 37 builds\n(14 Oct to 7 Nov) use an\nolder scheme, 1 probe failed"), (7.95, "")]
for x, t in notes: ax.text(x - 0.95 + 1.0, 0.45, t, ha="center", va="center", fontsize=7.2, color=GREY)
fig.savefig(f"{R}/figures/fig10_sample_flow.png"); plt.close(fig)
# ---- campaign timeline
C = sorted(json.load(open(W + "campaigns.json")), key=lambda o: -o["samples"])[:14]
er = {r["sample"]: r for r in json.load(open(W + "emulation_results.json"))["results"]}
kp = json.load(open(W + "c2_key_profiles.json"))
d = lambda s: D.date.fromisoformat(s)
fig, ax = plt.subplots(figsize=(9, 6.2))
for i, o in enumerate(reversed(C)):
    y = i
    ax.plot([d(o["first_seen"]), d(o["last_seen"])], [y, y], color=MIST, lw=7, solid_capstyle="round", zorder=1)
    hosts = [h["host"] for h in o["hostnames"]]
    for h in o["hostnames"]:
        ax.plot([d(h["first"]), d(h["last"])], [y, y], color="#13213b", lw=1.2, alpha=.55, zorder=2)
    # samples
    pk = [p for p in kp["per_sample"]]
    ax.text(d("2026-11-06"), y + 0.13, o["profile"], va="bottom", ha="right", fontsize=10, color="#13213b", weight="bold")
    ax.text(d("2026-11-06"), y + 0.1, f'{o["samples"]} samples, {len(hosts)} host{"s" if len(hosts) > 1 else ""}', va="top", ha="right", fontsize=8.4, color=GREY)
    ax.text(d("2026-12-05") + D.timedelta(hours=10), y, hosts[0].replace(".", "[.]") + (f" +{len(hosts) - 1}" if len(hosts) > 1 else ""), va="center", fontsize=8.6, color="#13213b")
yl = {o["profile"]: i for i, o in enumerate(reversed(C))}
from collections import defaultdict
pid = {(r["key"], r["id8"]): "P%02d" % (i + 1) for i, r in enumerate(kp["profiles"])}
import csv
for p in kp["per_sample"]:
    P = pid[(p["key"], p["id8"])]
    if P not in yl: continue
    for o in C:
        if o["profile"] == P: break
for o in C:
    pass
# dots per sample from campaigns sample list is not stored; read first_seen from host ranges via emulation_c2_hosts
fs = {}
for f in [W + "new_samples_summary.csv"]:
    for x in csv.DictReader(open(f)): fs[x["sha256"]] = x["first_seen"]
for p in kp["per_sample"]:
    P = pid[(p["key"], p["id8"])]
    if P in yl and fs.get(p["sample"]):
        ax.scatter(d(fs[p["sample"]][:10]), yl[P], s=16, color="#c0392b" if er[p["sample"]].get("env_gates") else "#2370cd", zorder=3, edgecolor="white", lw=.4)
ax.set_yticks([]); ax.set_xlim(d("2026-11-07"), d("2026-12-05"))
ax.axvline(d("2026-12-04"), color=GREY, lw=.8, ls=":")
ax.xaxis.set_major_formatter(matplotlib.dates.DateFormatter("%d %b"))
for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
ax.set_title("The 14 largest key profiles over time", loc="left", fontsize=12.5, color="#13213b", weight="bold", pad=14)
ax.tick_params(labelsize=9.5)
fig.text(0.01, -0.01, "Dot: one sample at its first public sighting (red: loader has an environment-variable run gate). Dark line: one hostname in use. Pale band: profile active. Right: first hostname and how many more.", fontsize=8.2, color=GREY)
fig.savefig(f"{R}/figures/fig11_campaign_timeline.png"); plt.close(fig)
print("ok")
