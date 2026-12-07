#!/usr/bin/env python3
"""Build timeline for the nine Warden samples (figure 8). Data: warden_extract.py output and jli_results.json."""
import os, datetime as D
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, matplotlib.dates as md
from matplotlib import font_manager as fm
for p in ["/usr/share/texmf/fonts/opentype/public/lm/lmroman10-regular.otf",
          "/usr/share/texmf/fonts/opentype/public/lm/lmroman10-bold.otf"]:
    if os.path.exists(p): fm.fontManager.addfont(p)
plt.rcParams.update({"font.family": "Inter", "font.size": 10, "savefig.dpi": 200, "savefig.bbox": "tight"})
NAVY, OCHRE, CRIMSON, MIST = "#257de0", "#00b894", "#f47230", "#e9edf3"
t = lambda s: D.datetime.fromisoformat(s.replace("Z", "")) if s else None
# sample, loader COFF header time, loader debug-directory time, stage 2 PE time, UUIDv7 time, group
rows = [
 ("fdd903d0", "2026-08-23T11:35:57", "2026-08-26T11:45:15", "2026-08-26T11:45:05", "2026-08-26T11:44:42", 1),
 ("1c852cc5", "2026-08-30T00:37:00", "2026-09-03T00:45:22", "2026-09-03T00:45:14", "2026-09-03T00:45:02", 1),
 ("74a28581", "2026-09-02T09:22:13", "2026-09-06T09:26:38", "2026-09-06T09:26:29", "2026-08-31T09:01:53", 1),
 ("55cd3d36", "2026-09-09T16:12:00", "2026-09-12T16:26:37", "2026-09-12T16:26:29", "2026-09-03T00:45:02", 2),
 ("a24930f4", "2026-08-27T15:57:51", "2026-09-18T16:06:51", "2026-09-18T16:06:42", "2026-09-16T23:47:48", 2),
 ("dd1c3b2b", "2026-09-02T18:56:32", None,                  None,                  "2026-09-27T19:04:16", 2),
 ("fea95380", None,                  None,                  "2026-10-04T22:47:11", "2026-10-04T22:46:43", 3),
 ("f61de4d3", "2026-10-19T14:30:09", "2026-10-19T14:30:09", "2026-10-19T14:30:01", None, 3),
 ("0e059676", "2026-11-28T18:07:13", "2026-11-28T18:07:13", "2026-11-28T18:07:05", None, 3),
]
fig, ax = plt.subplots(figsize=(9.2, 4.4))
for g, (a, b) in {1: ("2026-08-22", "2026-09-07"), 2: ("2026-09-07", "2026-09-30"), 3: ("2026-09-30", "2026-12-02")}.items():
    ax.axvspan(t(a), t(b), color=MIST if g % 2 else "#f6f1e6", zorder=0)
    ax.text(t(a) + D.timedelta(days=1), len(rows) - 0.35, f"group {g}", color=NAVY, fontsize=9, style="italic")
for i, (s, lp, ld, sp, uu, g) in enumerate(rows):
    y = len(rows) - 1 - i
    pts = [x for x in (t(lp), t(ld), t(sp), t(uu)) if x]
    ax.plot([min(pts), max(pts)], [y, y], color="#9aa5b5", lw=1, zorder=1)
    if lp: ax.scatter(t(lp), y, marker="s", s=46, facecolor="white", edgecolor=NAVY, lw=1.4, zorder=3, label="loader COFF header time" if i == 0 else None)
    if ld: ax.scatter(t(ld), y, marker="s", s=46, color=NAVY, zorder=3, label="loader debug-directory time" if i == 0 else None)
    if lp and ld and t(ld) - t(lp) > D.timedelta(days=1):
        ax.annotate(f"-{(t(ld) - t(lp)).days} d", (t(lp), y), xytext=(0, 7), textcoords="offset points", ha="center", fontsize=7.5, color=NAVY)
    if sp: ax.scatter(t(sp), y, marker="o", s=46, color=OCHRE, zorder=4, label="stage 2 PE time" if i == 0 else None)
    if uu: ax.scatter(t(uu), y, marker="D", s=40, color=CRIMSON, zorder=5, label="UUIDv7 build marker" if i == 0 else None)
ax.set_yticks(range(len(rows))); ax.set_yticklabels([r[0] for r in rows][::-1], family="DejaVu Sans Mono", fontsize=8.5)
ax.xaxis.set_major_locator(md.WeekdayLocator(byweekday=0, interval=2)); ax.xaxis.set_major_formatter(md.DateFormatter("%d %b"))
ax.set_xlim(t("2026-08-21"), t("2026-12-03")); ax.set_ylim(-0.7, len(rows) - 0.1)
for sp_ in ("top", "right"): ax.spines[sp_].set_visible(False)
ax.legend(loc="upper right", bbox_to_anchor=(1.0, 0.9), frameon=False, fontsize=8.5)
ax.set_xlabel("2026 (UTC). Hollow squares: loader header times back-dated by whole days. 1c852cc5 and 55cd3d36 share one marker")
out = os.path.join(os.path.dirname(__file__), "..", "figures", "fig8_build_timeline.png")
fig.savefig(out); print(out)
