#!/usr/bin/env python3
"""Builds the paper figures from the saved public-data snapshots in ../data."""
import json, csv, collections, datetime as dt, os, sys
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager as fm
from matplotlib.patches import FancyBboxPatch
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D, F = os.path.join(W, "data"), os.path.join(W, "figures")
os.makedirs(F, exist_ok=True)
for p in ["/usr/share/texmf/fonts/opentype/public/lm/lmroman10-regular.otf",
          "/usr/share/texmf/fonts/opentype/public/lm/lmroman10-bold.otf"]:
    if os.path.exists(p): fm.fontManager.addfont(p)
plt.rcParams.update({"font.family": "Inter", "font.size": 10,
                     "axes.spines.top": False, "axes.spines.right": False,
                     "savefig.dpi": 200, "savefig.bbox": "tight"})
NAVY, OCHRE, CRIMSON, GREY = "#257de0", "#00b894", "#f47230", "#8a8a8a"

# Fig 1: dynamic config layout (vertical, one row per section)
fig, ax = plt.subplots(figsize=(6.6, 3.6)); ax.axis("off")
rows = [("Header", "16 bytes, build marker (meaning inferred)", GREY),
        ("Flags", "8 x u8 feature switches (81 01 01 01 00 01 01 01 in the example)", GREY),
        ("Clipper", "10 x str in fixed order: BTC, ETH, TRX, XMR, SOL, TON, LTC, XRP, ADA, BCH", CRIMSON),
        ("Targets", "u64 count (309), each: name, rules (path + globs), kind u8, label str, 2 str lists", NAVY),
        ("Registry", "u64 count (3), each: hive, key, value, output name", OCHRE),
        ("Tail", "empty str list + 2 bytes (meaning unknown)", GREY)]
for i, (h, t, col) in enumerate(rows):
    y = len(rows) - 1 - i
    ax.add_patch(FancyBboxPatch((0, y + 0.08), 1.9, 0.8, boxstyle="round,pad=0.01,rounding_size=0.04",
                 fc=col, ec="black", lw=0.6))
    ax.text(0.95, y + 0.48, h, ha="center", va="center", color="white", fontsize=9.5, weight="bold")
    ax.text(2.05, y + 0.48, t, ha="left", va="center", fontsize=9)
ax.text(0, len(rows) + 0.15, "str = u64 little-endian length + bytes (no terminator)", fontsize=9, style="italic")
ax.set_xlim(0, 9.4); ax.set_ylim(0, len(rows) + 0.5)
fig.savefig(os.path.join(F, "fig1_config_layout.png")); plt.close(fig)

# Fig 2: target taxonomy
cfg = json.load(open(os.path.join(D, "gen_example_config_parsed.json")))
kinds = collections.Counter(e["category"] for e in cfg["targets"])
fig, ax = plt.subplots(figsize=(6, 2.4))
ks = sorted(kinds); ax.barh([f"kind {k}" for k in ks], [kinds[k] for k in ks], color=NAVY)
for i, k in enumerate(ks): ax.text(kinds[k] + 2, i, str(kinds[k]), va="center", fontsize=9)
ax.invert_yaxis(); ax.set_xlabel("Target entries in the public example config (n = 309)")
fig.savefig(os.path.join(F, "fig2_target_kinds.png")); plt.close(fig)

# Fig 3: TRON USDT flows over time
A = "TKLJrCwcnBqrH6B1sQ8YUaEfoY8UwKCLD6"
tr = json.load(open(os.path.join(D, "wallets_raw", "trx_trc20.json")))["data"]
ev = sorted((t["block_timestamp"] / 1000, int(t["value"]) / 1e6 * (1 if t["to"] == A else -1)) for t in tr)
cin = cout = 0; xs, yi, yo = [], [], []
for ts, v in ev:
    if v > 0: cin += v
    else: cout += -v
    xs.append(dt.datetime.fromtimestamp(ts, dt.UTC)); yi.append(cin); yo.append(cout)
fig, ax = plt.subplots(figsize=(6.4, 2.8))
ax.step(xs, yi, where="post", color=NAVY, label="USDT received (cumulative)")
ax.step(xs, yo, where="post", color=CRIMSON, label="USDT sent (cumulative)")
ax.set_ylabel("USDT"); ax.legend(frameon=False, fontsize=8.5); fig.autofmt_xdate()
fig.savefig(os.path.join(F, "fig3_tron_usdt.png")); plt.close(fig)

# Fig 4: C2 domain registration months (RDAP where available)
rows = list(csv.DictReader(open(os.path.join(D, "infra", "c2_domains_passive.csv"))))
months = collections.Counter(r["registered"][:7] for r in rows if r["registered"])
ms = sorted(months)
fig, ax = plt.subplots(figsize=(6.4, 2.6))
ax.bar(ms, [months[m] for m in ms], color=OCHRE)
ax.set_ylabel("Domains"); ax.set_xlabel(f"Registration month (RDAP answered for {sum(months.values())} of {len(rows)})")
plt.setp(ax.get_xticklabels(), rotation=45, ha="right")
fig.savefig(os.path.join(F, "fig4_registration_months.png")); plt.close(fig)
print("figures written to", F)
