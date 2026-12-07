#!/usr/bin/env python3
"""Figure 9: C2 hosts recovered by emulation, by the date their first sample appeared publicly.
Reads data/new_samples_04Dec/emulation_c2_hosts.csv; writes figures/fig9_c2_rotation.png."""
import csv, os, datetime as D, collections
import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
plt.rcParams.update({"font.family": "Inter", "font.size": 10, "savefig.dpi": 200, "savefig.bbox": "tight"})
NAVY, OCHRE, CRIMSON = "#257de0", "#00b894", "#f47230"
rows = list(csv.DictReader(open(f"{R}/data/new_samples_04Dec/emulation_c2_hosts.csv")))
d = lambda s: D.date.fromisoformat(s)
first = collections.Counter(d(r["first_seen"]) for r in rows)
days = [d("2026-10-27") + D.timedelta(i) for i in range(40)]
fig, ax = plt.subplots(figsize=(8, 3.6))
ax.bar(days, [first[x] for x in days], color=NAVY, width=0.8, label="new C2 hosts that day")
ax.set_ylabel("hostnames first seen that day")
ax.set_title(f"{len(rows)} C2 hostnames recovered by emulation, by the day each first appeared", loc="left", fontsize=10.5, color="#13213b", weight="bold")
ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False); ax.grid(axis="y", color="#e3e7ee", lw=0.6); ax.set_axisbelow(True)
ax.xaxis.set_major_formatter(matplotlib.dates.DateFormatter("%d %b"))
ax.set_ylim(0, max(first.values()) + 8)
fig.text(0.01, -0.02, "Date = first public sighting of the earliest sample using the host.", fontsize=7.5, color="#555")
fig.savefig(f"{R}/figures/fig9_c2_rotation.png")
