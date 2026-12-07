#!/usr/bin/env python3
"""Build the paper's story figures (fig12 to fig16) from the saved data.

fig12_chain.png               the late-2026 Warden chain, what each stage shows and where the evidence comes from
fig13_protocol.png            the late-2026 C2 encryption and how the offline decoder verifies a layout
fig14_profile_map.png         key profiles and the hostnames they use; shared gates highlighted
fig15_infra_lifecycle.png     registration, first sighting and last sighting per hostname, with DNS state on 5 Dec
fig16_detection_coverage.png  which YARA rule matches which sample or rebuilt stealer; clean corpus result

Run from the warden/ folder: python3 tools/make_story_figs.py
"""
import csv, json, datetime as D, collections, os, textwrap
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

W = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"
N = W + "data/new_samples_04Dec/"
F = W + "figures/"
plt.rcParams.update({"font.family": "Inter", "font.size": 9, "axes.edgecolor": "#9aa3b2",
                     "axes.labelcolor": "#33394a", "xtick.color": "#4a5163", "ytick.color": "#4a5163",
                     "axes.spines.top": False, "axes.spines.right": False})
INK, INK2, MUTED, GRID = "#13213b", "#4a5163", "#8a93a6", "#e3e7ee"
BLUE, ORANGE, AQUA, YELLOW = "#257de0", "#f47230", "#00b894", "#f2a600"   # validated categorical slots 1-4
CRIT, GOOD, SERIOUS = "#dc3c3d", "#0aac23", "#f18a59"                      # status palette
PALE = {"blue": "#e8f1fc", "orange": "#fdeee6", "aqua": "#e3f6f1", "grey": "#f1f3f6", "red": "#fbe9e9"}
DPI = 220


def box(ax, x, y, w, h, fc, ec, lw=1.0, r=0.012):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}", fc=fc, ec=ec, lw=lw))


def arrow(ax, x1, y1, x2, y2, c=INK2, lw=1.2):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="-|>", color=c, lw=lw, shrinkA=0, shrinkB=0))


# ---------------------------------------------------------------- fig12 chain
def fig_chain():
    fig = plt.figure(figsize=(11, 5.6)); ax = fig.add_axes([0, 0, 1, 1]); ax.axis("off"); ax.set_xlim(0, 1); ax.set_ylim(0, 1)
    stages = [
        ("1  Lure", "ClickFix pages, cracked software,\ngame cheats; 'kliulij.exe' on 47\nof 73 samples of the largest profile",
         "Submitter file names;\nCyberint (15 Nov)", "Public data"),
        ("2  Loader", "Unique per file: 220 import hashes,\n189 icons, 218 fake vendors in 239\nfiles. 26 exit unless an env.\nvariable named by a word is set",
         "Emulation of 807 files", "Observed"),
        ("3  Stealer", "Injected into explorer.exe; builds a\ncheck-in message (victim, CPU,\nlocale...) and compresses it\nwith LZNT1", "Emulation; VenzoV", "Observed"),
        ("4  Encrypted C2", "SHA-256 keystream, synthetic nonce,\n32-byte key per build profile.\n141 hostnames, 81 keys; hostnames\nrotate every 1 to 3 days", "Two decoders,\n239 of 239", "Observed"),
        ("5  Server config", "Target list sent after check-in:\n9 AI apps, 21 cloud and dev\ncredential stores, clipper wallets.\nNot in any sample", "Gen's example config;\nkey-probe traces", "Observed"),
        ("6  Follow-on", "HijackLoader installer chain (35\nsamples, mostly P01); XMRig on\nthe .mom campaigns (13). Fetched\nat run time, not in the loader", "tria.ge public reports", "Inferred"),
    ]
    n = len(stages); x0, gap = 0.02, 0.012; w = (0.96 - gap * (n - 1)) / n
    ax.text(0.02, 0.95, "The late-2026 Warden chain, and what each stage gave this paper", fontsize=13.5, weight="bold", color=INK)
    ax.text(0.02, 0.895, "Each stage shows what was found and where the evidence comes from. Nothing was run natively and no C2 was contacted.",
            fontsize=9.5, color=INK2)
    for i, (t, body, src, lab) in enumerate(stages):
        x = x0 + i * (w + gap)
        hot = i in (1, 3)
        box(ax, x, 0.30, w, 0.53, PALE["blue"] if hot else PALE["grey"], BLUE if hot else "#c5ccd8", lw=1.4 if hot else 0.8)
        ax.add_patch(Rectangle((x, 0.76), w, 0.07, fc=INK if hot else "#33394a", ec="none"))
        ax.text(x + 0.012, 0.795, t, color="white", fontsize=10.5, weight="bold", va="center")
        ax.text(x + 0.012, 0.735, textwrap.fill(body.replace("\n", " "), 25), fontsize=8.0, color=INK, va="top", linespacing=1.4)
        ax.text(x + 0.012, 0.395, "Evidence", fontsize=7.4, color=MUTED, weight="bold")
        ax.text(x + 0.012, 0.375, textwrap.fill(src.replace("\n", " "), 25), fontsize=7.8, color=INK2, va="top", linespacing=1.3)
        lc = {"Observed": AQUA, "Inferred": ORANGE, "Public data": MUTED}[lab]
        box(ax, x + 0.012, 0.235, 0.085, 0.045, "white", lc, lw=1.2, r=0.01)
        ax.text(x + 0.012 + 0.0425, 0.2575, lab.upper(), fontsize=6.9, color=INK, weight="bold", ha="center", va="center")
        if i < n - 1:
            arrow(ax, x + w + 0.001, 0.56, x + w + gap - 0.001, 0.56, c=INK, lw=1.3)
    ax.text(0.02, 0.15, "Why it matters", fontsize=9.5, weight="bold", color=INK)
    ax.text(0.02, 0.118, textwrap.fill("Stage 2 makes every file look different, and stage 4 changes hostnames within days. The one thing that stays fixed across a build "
            "profile is the C2 key (blue boxes): it links 239 unrelated-looking files into 81 groups and is the indicator that outlives the hostnames.", 165),
            fontsize=8.6, color=INK2, va="top", linespacing=1.35)
    ax.text(0.02, 0.025, "Observed: seen in this paper's emulation or decoding.  Public data: taken from public reports or submitter metadata.  "
            "Inferred: this paper's reading of the evidence.", fontsize=7.6, color=MUTED)
    fig.savefig(F + "fig12_chain.png", dpi=DPI); plt.close(fig)


# ---------------------------------------------------------------- fig13 protocol
def fig_protocol():
    fig = plt.figure(figsize=(11, 5.6)); ax = fig.add_axes([0, 0, 1, 1]); ax.axis("off"); ax.set_xlim(0, 1); ax.set_ylim(0, 1)
    ax.text(0.02, 0.95, "How a late-2026 Warden stealer encrypts a C2 message", fontsize=13.5, weight="bold", color=INK)
    ax.text(0.02, 0.905, "K = 32-byte key of the build profile (recovered by emulation, never stored in plain form).  M = the uncompressed tag, length and value message.",
            fontsize=9, color=INK2)

    def node(x, y, w, h, title, sub, fc, ec):
        box(ax, x, y, w, h, fc, ec, lw=1.2)
        ax.text(x + w / 2, y + h * 0.64, title, ha="center", va="center", fontsize=9.6, weight="bold", color=INK)
        ax.text(x + w / 2, y + h * 0.28, sub, ha="center", va="center", fontsize=8.0, color=INK2, family="JetBrains Mono")
    node(0.03, 0.66, 0.17, 0.14, "Message M", "00 a9 | id | cpu | ...", PALE["grey"], "#9aa3b2")
    node(0.27, 0.74, 0.25, 0.12, "Nonce (16 bytes)", "SHA-256(K | 4E | M)[:16]", PALE["orange"], ORANGE)
    node(0.27, 0.56, 0.25, 0.12, "Compress", "LZNT1(M)", PALE["grey"], "#9aa3b2")
    node(0.59, 0.74, 0.37, 0.12, "Keystream block i", "SHA-256(K | 4B | nonce | i as u32le)", PALE["orange"], ORANGE)
    node(0.59, 0.56, 0.37, 0.12, "Plaintext P", "id8 (8 bytes) | LZNT1(M) | junk tail", PALE["grey"], "#9aa3b2")
    arrow(ax, 0.20, 0.75, 0.27, 0.80); arrow(ax, 0.20, 0.71, 0.27, 0.62)
    arrow(ax, 0.52, 0.80, 0.59, 0.80); arrow(ax, 0.52, 0.62, 0.59, 0.62)
    ax.text(0.775, 0.705, "XOR", ha="center", va="center", fontsize=9, weight="bold", color=INK,
            bbox=dict(boxstyle="circle,pad=0.25", fc="white", ec=INK, lw=1))
    # body layout bar
    y = 0.36; segs = [("junk prefix\n0-28 B, fixed per build", 0.12, "#d9dee7"), ("nonce\n16 B", 0.10, ORANGE),
                       ("gap\nfixed", 0.06, "#d9dee7"), ("ciphertext = P XOR keystream", 0.56, BLUE)]
    x = 0.12; ax.text(0.03, y + 0.045, "POST body", fontsize=9.6, weight="bold", color=INK, va="center")
    for lab, w, c in segs:
        ax.add_patch(Rectangle((x, y), w - 0.004, 0.09, fc=c, ec="white", lw=2))
        ax.text(x + w / 2, y + 0.045, lab, ha="center", va="center", fontsize=8, color="white" if c in (BLUE, ORANGE) else INK, linespacing=1.2)
        x += w
    arrow(ax, 0.775, 0.55, 0.62, 0.455)
    ax.text(0.12, 0.30, "322 to 345 bytes in the 807-file run. The same build sends the same body to every one of its hostnames (observed), "
            "because the nonce depends only on K and M.", fontsize=8.4, color=INK2)
    # decoder
    box(ax, 0.03, 0.02, 0.94, 0.23, "white", AQUA, lw=1.3)
    ax.text(0.045, 0.215, "Offline decoder (tools/warden_c2_decode.py --v2 K, and an independent Node.js decoder)", fontsize=9.6, weight="bold", color=INK)
    steps = ["1  Try each nonce offset (0-63)\n    and gap (0-23)", "2  Rebuild the keystream\n    and XOR", "3  Skip id8, decompress\n    LZNT1", "4  Accept only if\n    SHA-256(K | 4E | M) = nonce"]
    for i, s in enumerate(steps):
        ax.text(0.05 + i * 0.235, 0.175, s, fontsize=8.4, color=INK, va="top", linespacing=1.3)
        if i < 3:
            arrow(ax, 0.05 + i * 0.235 + 0.19, 0.15, 0.05 + (i + 1) * 0.235 - 0.01, 0.15, c=AQUA)
    ax.text(0.05, 0.075, "Result: both decoders recovered the exact pre-compression message for 239 of 239 emulated builds.\nTested on emulator output, not on captured traffic. The nonce check rules out a wrong key or offset; it is not a message authentication code.",
            fontsize=8.0, color=INK2, va="center", linespacing=1.4)
    fig.savefig(F + "fig13_protocol.png", dpi=DPI); plt.close(fig)


# ---------------------------------------------------------------- fig14 profile map
def fig_profile_map():
    import squarify
    kp = json.load(open(N + "c2_key_profiles.json"))["profiles"]
    for i, p in enumerate(kp):
        p["P"] = "P%02d" % (i + 1)
    use = collections.defaultdict(list)
    for p in kp:
        for h in p["host_list"].split():
            use[h].append(p["P"])
    gates = {h: v for h, v in use.items() if len(v) >= 8}
    gate_prof = {P for v in gates.values() for P in v}
    fig = plt.figure(figsize=(11, 6.6))
    fig.text(0.02, 0.955, "239 unrelated-looking files, 81 build keys", fontsize=13.5, weight="bold", color=INK)
    fig.text(0.02, 0.918, "Left: every decoded build, grouped by its C2 key (area = samples). Right: two hostnames that many keys share.",
             fontsize=9, color=INK2)
    fig.text(0.02, 0.888, "Grouping by key is confirmed from the decoded messages. Reading a key as one customer, or a shared hostname as a seller-run gate, is inferred.",
             fontsize=8.4, color=MUTED)
    ax = fig.add_axes([0.02, 0.10, 0.60, 0.76]); ax.axis("off")
    sizes = [p["samples"] for p in kp]
    rects = squarify.squarify(squarify.normalize_sizes(sizes, 100, 100), 0, 0, 100, 100)
    active = lambda p: p["last_seen"] >= "2026-11-27"
    desc = {"P01": ".website series", "P02": "<city>-city.club", "P03": "short .cc names", "P04": "sea-life .website",
            "P05": "trykow[.]cc", "P06": ".mom series"}
    for p, r in zip(kp, rects):
        c = BLUE if active(p) else "#9db8dc"
        ax.add_patch(Rectangle((r["x"], r["y"]), r["dx"], r["dy"], fc=c, ec="white", lw=1.6))
        if p["P"] in gate_prof:
            ax.add_patch(Rectangle((r["x"] + 0.5, r["y"] + 0.5), r["dx"] - 1, r["dy"] - 1, fc="none", ec=CRIT, lw=1.3))
        big = r["dx"] * r["dy"] > 400
        t = f"{p['P']}  {p['samples']} samples" + (f"\n{p['hosts']} hostnames" if big else "")
        if p["P"] in desc and big:
            t += "\n" + desc[p["P"]]
        if not big and r["dx"] < len(t) * 1.05 + 2:
            t = p["P"]
        if r["dx"] > len(t.split("\n")[0]) * (1.25 if big else 1.0) + 2 and r["dy"] > 5:
            ax.text(r["x"] + 1.2, r["y"] + r["dy"] - 1.4, t, fontsize=9 if big else 7, color="white", va="top", weight="bold" if big else "normal",
                    linespacing=1.3)
    ax.set_xlim(0, 100); ax.set_ylim(0, 100)
    fig.text(0.02, 0.065, "\u25A0", color=BLUE, fontsize=11, va="center"); fig.text(0.04, 0.065, "new samples in the last week (20 keys)", fontsize=8.4, color=INK2, va="center")
    fig.text(0.29, 0.065, "\u25A0", color="#9db8dc", fontsize=11, va="center"); fig.text(0.31, 0.065, "no recent samples", fontsize=8.4, color=INK2, va="center")
    fig.text(0.44, 0.065, "\u25A1", color=CRIT, fontsize=11, va="center"); fig.text(0.46, 0.065, "uses a shared hostname", fontsize=8.4, color=INK2, va="center")
    # right: shared gates as fans
    ax2 = fig.add_axes([0.65, 0.10, 0.34, 0.76]); ax2.axis("off"); ax2.set_xlim(0, 1); ax2.set_ylim(0, 1)
    import math
    for (h, v), cy in zip(sorted(gates.items(), key=lambda t: -len(t[1])), (0.50, 0.12)):
        cx = 0.5; n = len(v)
        for k, P in enumerate(sorted(v)):
            a = math.pi * (0.08 + 0.84 * k / max(n - 1, 1))
            x, y = cx + 0.40 * math.cos(a), cy + 0.22 * math.sin(a)
            ax2.plot([cx, x], [cy, y], color=CRIT, lw=0.8, alpha=0.7)
            ns = next(q["samples"] for q in kp if q["P"] == P)
            d = 0.022 + 0.006 * ns
            ax2.add_patch(Rectangle((x - d / 2, y - d / 2 * 1.1), d, d * 1.1, fc=BLUE if next(q for q in kp if q["P"] == P)["last_seen"] >= "2026-11-27" else "#9db8dc",
                                    ec="white", lw=0.8, zorder=3))
        ax2.plot([cx], [cy], "o", color=CRIT, markersize=9, zorder=4)
        ax2.text(cx, cy - 0.045, h, ha="center", fontsize=9, weight="bold", color=CRIT, family="JetBrains Mono")
        ax2.text(cx, cy - 0.08, f"{n} keys" + (", its only hostname" if n == 15 else ""), ha="center", fontsize=8.2, color=INK2)
    ax2.text(0.0, 0.98, "Shared hostnames", fontsize=10, weight="bold", color=INK, va="top")
    ax2.text(0.0, 0.935, textwrap.fill("Mostly one- or two-sample keys, 14 to 28 Nov. The same pattern as systemformating[.]rest in the August builds.", 48),
             fontsize=8.2, color=INK2, va="top", linespacing=1.3)
    fig.savefig(F + "fig14_profile_map.png", dpi=DPI); plt.close(fig)


# ---------------------------------------------------------------- fig15 lifecycle
def fig_lifecycle():
    R = N + "lookups_request/results/"
    h = {x["host_defanged"]: x for x in csv.DictReader(open(R + "hosts_141_summary.csv"))}
    first = {}
    for r in csv.DictReader(open(R + "samples_277_summary.csv")):
        d = r["yaraify_first_seen"][:10]
        if d:
            for hh in r["c2_hosts_defanged"].split():
                first[hh] = min(first.get(hh, "9"), d)
    last = {x["defanged"]: x["last_seen"] for x in csv.DictReader(open(N + "emulation_c2_hosts.csv"))}
    rows = []
    for k, x in h.items():
        if not x["created"] or x["created"] < "2026-09-01" or k not in first:
            continue
        st = "resolves" if x["A"] else ("registry hold" if "hold" in x["status"].lower() else
                                         {"NXDOMAIN": "NXDOMAIN", "SERVFAIL": "SERVFAIL", "NOERROR": "no address"}[x["dns_status"]])
        rows.append((x["created"][:10], first[k], max(last.get(k, first[k]), first[k]), st, k))
    rows.sort()
    d = lambda s: D.date.fromisoformat(s)
    col = {"resolves": "#c0392b", "registry hold": "#4a5163", "NXDOMAIN": "#9aa3b2", "SERVFAIL": "#d5dae3", "no address": "#7d869a"}
    fig = plt.figure(figsize=(11, 7.0))
    fig.text(0.02, 0.955, "Registered, used within days, gone within weeks", fontsize=12.5, weight="bold", color=INK)
    fig.text(0.02, 0.905, textwrap.fill(f"{len(rows)} of the 141 hostnames have a 2026 RDAP creation date (one more dates from 2012 and is left out). Each row: registration (tick), "
             "first YARAify sighting of a sample naming it, last sighting, and a dot coloured by its DNS state on 5 Dec 2026 (key at right).", 150), fontsize=9, color=INK2, linespacing=1.35)
    ax = fig.add_axes([0.06, 0.08, 0.62, 0.77])
    for i, (c, f, l, st, k) in enumerate(rows):
        ax.plot([d(c), d(f)], [i, i], color="#d9dee7", lw=1.0, zorder=1)
        ax.plot([d(f), d(l)], [i, i], color="#2370cd", lw=1.6, solid_capstyle="round", zorder=2)
        ax.plot([d(c)], [i], marker="|", color=INK2, markersize=4, zorder=2)
        ax.plot([D.date(2026, 12, 5)], [i], marker="o", color=col[st], markersize=3.4, zorder=3)
    ax.axvline(D.date(2026, 12, 5), color=INK, lw=0.6, ls=":")
    ax.text(D.date(2026, 12, 5), len(rows) + 1.5, "5 Dec\nlookup", fontsize=7.6, ha="center", color=INK)
    ax.set_yticks([]); ax.set_ylim(-1, len(rows) + 5); ax.grid(axis="x", color=GRID, lw=0.6); ax.spines["left"].set_visible(False)
    import matplotlib.dates as md
    ax.xaxis.set_major_formatter(md.DateFormatter("%d %b")); ax.set_xlim(D.date(2026, 9, 25), D.date(2026, 12, 9))
    ax.text(D.date(2026, 9, 27), len(rows) * 0.97, "grey: registration to first sample\nblue: first to last sample sighting", fontsize=8, color=INK2, va="top")
    # right panel: summary bars
    ax2 = fig.add_axes([0.74, 0.48, 0.24, 0.34]); ax2.axis("off")
    ax2.text(0, 1.02, "DNS on 5 Dec, all 141", fontsize=10, weight="bold", color=INK)
    parts = [("still resolves", 14, "#c0392b"), ("name servers, no address", 9, "#7d869a"), ("NXDOMAIN, registry hold", 39, "#4a5163"), ("NXDOMAIN, other", 17, "#9aa3b2"), ("SERVFAIL", 62, "#d5dae3")]
    y = 0.85
    for lab, n, c in parts:
        ax2.add_patch(Rectangle((0, y), n / 62 * 0.62, 0.11, fc=c, ec="none", transform=ax2.transAxes))
        ax2.text(n / 62 * 0.62 + 0.03, y + 0.055, f"{n}  {lab}", fontsize=8.4, va="center", color=INK, transform=ax2.transAxes)
        y -= 0.17
    ax3 = fig.add_axes([0.74, 0.10, 0.24, 0.30])
    gaps = [(d(f) - d(c)).days for c, f, l, st, k in rows]
    ax3.hist([g for g in gaps if g <= 30], bins=range(0, 31, 2), color="#2370cd", rwidth=0.82)
    ax3.set_title("Days from registration to first sample", fontsize=9.2, color=INK, loc="left")
    ax3.set_xlabel("days"); ax3.grid(axis="y", color=GRID, lw=0.6)
    import statistics
    ax3.text(0.98, 0.92, f"median {statistics.median(gaps):g} days\n(n = {len(gaps)}; {sum(g > 30 for g in gaps)} over 30 not shown)", transform=ax3.transAxes, ha="right", va="top", fontsize=8.4, color=INK)
    fig.savefig(F + "fig15_infra_lifecycle.png", dpi=DPI)
    plt.rcParams["svg.fonttype"] = "none"; fig.savefig(F + "fig15_infra_lifecycle.svg"); plt.close(fig)


# ---------------------------------------------------------------- fig16 detection coverage
def fig_detection():
    rules = ["Loader_Encoded_Payload", "Loader_Printable_Blob", "Loader_Backdated_Header_Timestamp", "JLI_Sideload_Loader",
             "JLI_Era_String_Codec", "Stage2_DLL"]
    samples = ["fdd903d0", "74a28581", "1c852cc5", "55cd3d36", "a24930f4", "dd1c3b2b", "fea95380", "f61de4d3", "0e059676"]
    kinds = ["A", "A", "A", "B", "B", "B", "dump", "jli", "jli"]
    stealers = ["fdd903d0", "74a28581", "1c852cc5", "55cd3d36", "a24930f4", "dd1c3b2b", "f61de4d3", "0e059676"]
    hit = set()
    for s in ["fdd903d0", "74a28581", "1c852cc5", "55cd3d36", "a24930f4"]:
        for r in ("Loader_Encoded_Payload", "Loader_Printable_Blob", "Loader_Backdated_Header_Timestamp"):
            hit.add((r, "L" + s))
        hit.add(("Stage2_DLL", "S" + s))
    hit.add(("Loader_Printable_Blob", "Ldd1c3b2b"))
    for s in ("f61de4d3", "0e059676"):
        hit |= {("JLI_Sideload_Loader", "L" + s), ("JLI_Era_String_Codec", "L" + s), ("JLI_Era_String_Codec", "S" + s)}
    cols = ["L" + s for s in samples] + ["S" + s for s in stealers]
    fig = plt.figure(figsize=(11, 5.0)); ax = fig.add_axes([0.25, 0.20, 0.62, 0.58]); ax.set_xlim(0, len(cols)); ax.set_ylim(0, len(rules))
    fig.text(0.02, 0.94, "Detection coverage of the six binary YARA rules", fontsize=13.5, weight="bold", color=INK)
    fig.text(0.02, 0.895, "Filled: rule matches. 8 of 9 original samples and 7 of 8 rebuilt stealers are caught by at least one rule; the gaps are shown, not hidden.",
             fontsize=9, color=INK2)
    for j, c in enumerate(cols):
        for i, r in enumerate(rules[::-1]):
            on = (r, c) in hit
            ax.add_patch(Rectangle((j + 0.08, i + 0.12), 0.84, 0.76, fc=BLUE if on else "#f1f3f6", ec="white"))
        miss = not any((r, c) for r in rules if (r, c) in hit)
        if miss:
            ax.add_patch(Rectangle((j + 0.04, 0.06), 0.92, len(rules) - 0.12, fc="none", ec=CRIT, lw=1.4, ls="--"))
    ax.set_yticks([i + 0.5 for i in range(len(rules))]); ax.set_yticklabels(rules[::-1], fontsize=8.4, family="JetBrains Mono")
    ax.set_xticks([j + 0.5 for j in range(len(cols))])
    ax.set_xticklabels([c[1:] for c in cols], rotation=60, fontsize=7.6, family="JetBrains Mono", ha="right")
    for sp in ax.spines.values(): sp.set_visible(False)
    ax.tick_params(length=0)
    ax.text(len(samples) / 2, len(rules) + 0.25, "original samples (loader format or dump)", ha="center", fontsize=8.6, color=INK, weight="bold")
    ax.text(len(samples) + len(stealers) / 2, len(rules) + 0.25, "rebuilt stealers", ha="center", fontsize=8.6, color=INK, weight="bold")
    for j, k in enumerate(kinds):
        ax.text(j + 0.5, -0.15, "", fontsize=7)
    ax.axvline(len(samples), color=INK2, lw=0.8)
    fig.text(0.02, 0.035, "Missed (dashed): fea95380, a memory dump with a different obfuscation profile; the dd1c3b2b stealer, a header-less body that is not a valid PE. "
             "The dd1c3b2b loader is caught.", fontsize=8.0, color=CRIT)
    box_ax = fig.add_axes([0.885, 0.20, 0.105, 0.46]); box_ax.axis("off")
    box(box_ax, 0, 0, 1, 1, PALE["aqua"], AQUA, lw=1.2, r=0.04)
    box_ax.text(0.5, 0.80, "Clean set", ha="center", fontsize=9, weight="bold", color=INK)
    box_ax.text(0.5, 0.55, "0", ha="center", fontsize=24, weight="bold", color=INK)
    box_ax.text(0.5, 0.30, "matches in 662\nunique PE files", ha="center", fontsize=8, color=INK2)
    box_ax.text(0.5, 0.07, "initial check,\nnot a production rate", ha="center", fontsize=6.8, color=MUTED)
    fig.savefig(F + "fig16_detection_coverage.png", dpi=DPI); plt.close(fig)


# ---------------------------------------------------------------- cover art (data-derived: the 81 key profiles)
def fig_cover():
    import squarify
    kp = json.load(open(N + "c2_key_profiles.json"))["profiles"]
    rects = squarify.squarify(squarify.normalize_sizes([p["samples"] for p in kp], 100, 62), 0, 0, 100, 62)
    fig = plt.figure(figsize=(8.27, 5.13)); fig.patch.set_facecolor(INK)
    ax = fig.add_axes([0, 0, 1, 1]); ax.axis("off"); ax.set_xlim(0, 100); ax.set_ylim(0, 62); ax.set_facecolor(INK)
    shades = ["#1d3157", "#24406f", "#2b4f88", "#3561a3"]
    for i, (p, r) in enumerate(zip(kp, rects)):
        c = "#2f6fd0" if i == 0 else shades[(i * 7) % 4]
        if p["host_list"].split() and any(h in ("setorderta[.]rest", "laperoter[.]rest") for h in p["host_list"].split()):
            c = "#c0393a"
        ax.add_patch(Rectangle((r["x"], r["y"]), r["dx"], r["dy"], fc=c, ec=INK, lw=2.2))
    fig.savefig(F + "cover_art.png", dpi=DPI, facecolor=INK); plt.close(fig)


if __name__ == "__main__":
    fig_lifecycle(); fig_cover()   # fig12, 13, 14 and 16 are now drawn as SVG by make_story_svgs.py
    print("figures written")
