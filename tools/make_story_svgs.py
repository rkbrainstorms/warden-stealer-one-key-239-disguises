#!/usr/bin/env python3
"""Vector (SVG) story figures for the paper, drawn by hand to one editorial style:
square corners, hairline rules, greys for context, one blue for data marks and one red
accent for the finding. Text stays live (Inter / JetBrains Mono), so the PDF stays sharp.

fig1_config_layout.svg        the decoded configuration layout
fig17_unpack_flow.svg         how the loader carries and starts the stealer
fig10_sample_flow.svg         the sample funnel
fig12_chain.svg               the late-2026 Warden chain
fig13_protocol.svg            the late-2026 C2 encryption and the decoder's check
fig14_profile_map.svg         the 81 key profiles and the two shared hostnames
fig16_detection_coverage.svg  YARA rule coverage

Run from warden/: python3 tools/make_story_svgs.py
"""
import collections, json, math, os, textwrap
from xml.sax.saxutils import escape

W = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"
N = W + "data/new_samples_04Dec/"
F = W + "figures/"

INK, INK2, MUTED, RULE, PALE, PALE2 = "#13213b", "#4a5163", "#7d869a", "#c9d0db", "#eef1f5", "#f6f7fa"
BLUE, BLUE_T = "#2370cd", "#cfe0f6"      # data marks (validated slot-1 blue, step 500) and its tint
RED, RED_T = "#c0392b", "#f6d9d5"        # the one accent: the finding
SANS, MONO = "Inter, 'DejaVu Sans', sans-serif", "'JetBrains Mono', 'DejaVu Sans Mono', monospace"


class SVG:
    def __init__(s, w, h):
        s.w, s.h, s.el = w, h, []

    def t(s, x, y, txt, size=10.5, fill=INK, weight=400, anchor="start", family=SANS, ls=None, italic=False, spacing=None):
        lines = txt if isinstance(txt, list) else [txt]
        if spacing:  # house style: no tracked capitals; section labels are mono lowercase
            lines = [ln.lower() for ln in lines]; family, spacing, weight, size = MONO, None, 500, size + 0.6
        ls = ls or size * 1.38
        attrs = f'font-family="{family}" font-size="{size}" fill="{fill}" font-weight="{weight}" text-anchor="{anchor}"'
        if italic: attrs += ' font-style="italic"'
        if spacing: attrs += f' letter-spacing="{spacing}"'
        for i, ln in enumerate(lines):
            s.el.append(f'<text x="{x:.1f}" y="{y + i * ls:.1f}" {attrs}>{escape(ln)}</text>')
        return y + len(lines) * ls

    def rich(s, x, y, parts, size=10.5, family=SANS):
        """one line made of (text, fill, weight) runs"""
        spans = "".join(f'<tspan fill="{f}" font-weight="{w}">{escape(t)}</tspan>' for t, f, w in parts)
        s.el.append(f'<text x="{x:.1f}" y="{y:.1f}" font-family="{family}" font-size="{size}">{spans}</text>')

    def r(s, x, y, w, h, fill="none", stroke="none", sw=1, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        s.el.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def l(s, x1, y1, x2, y2, stroke=RULE, sw=1, arrow=False, dash=None):
        m = ' marker-end="url(#ah)"' if arrow else ""
        d = f' stroke-dasharray="{dash}"' if dash else ""
        s.el.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{stroke}" stroke-width="{sw}"{m}{d}/>')

    def c(s, x, y, rad, fill):
        s.el.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{rad:.1f}" fill="{fill}"/>')

    def header(s, title, sub, x=0, y=22):
        s.t(x, y, "// " + title, 12.5, INK, 600, family=MONO)
        return s.t(x, y + 22, ["   " + ln for ln in (sub if isinstance(sub, list) else [sub])], 9.6, MUTED, family=MONO)

    def source(s, txt):
        s.t(0, s.h - 8, txt.replace("Source: ", "src: "), 8.4, MUTED, family=MONO)

    def save(s, name):
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {s.w} {s.h}" width="{s.w}" height="{s.h}">'
                f'<defs><marker id="ah" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">'
                f'<path d="M0,0 L8,4 L0,8 z" fill="{INK2}"/></marker></defs><rect width="100%" height="100%" fill="#fff"/>')
        open(F + name, "w").write(head + "".join(s.el) + "</svg>")


def wrap(txt, n):
    return textwrap.wrap(txt, n)


# ------------------------------------------------------------------ fig12 chain
def chain():
    S = SVG(1000, 420)
    S.header("From lure to follow-on payload: the late-2026 Warden chain",
             "What each stage showed, and where the evidence comes from. Nothing was run natively and no C2 server was contacted.")
    st = [("01", "Lure", "ClickFix pages, cracked software and game cheats. 47 of the 73 samples of the largest build profile were submitted as kliulij.exe.",
           "Submitter file names; Cyberint, 15 Nov", "Public data"),
          ("02", "Loader", "Heavily diversified: 220 import hashes, 189 icons and 218 version blocks across 239 files. 26 loaders exit unless a word-named environment variable is set.",
           "Emulation of 807 files", "Observed"),
          ("03", "Stealer", "Injected into explorer.exe. Builds a check-in message (victim ID, CPU, adapter, locale) and compresses it with LZNT1.",
           "Emulation; VenzoV, 1 Dec", "Observed"),
          ("04", "Encrypted C2", "SHA-256 keystream with a synthetic nonce and a 32-byte key per build profile. The key stays fixed while hostnames change every 1 to 3 days.",
           "Two independent decoders, 239 of 239", "Observed"),
          ("05", "Server configuration", "Targets arrive only after check-in: 9 AI apps, 21 cloud and developer credential stores, clipper wallets. No sample contains them.",
           "Gen's example configuration; key-probe traces", "Observed"),
          ("06", "Follow-on payload", "HijackLoader installer chain (35 samples, mostly P01) and an XMRig miner on the .mom profiles (13), recorded after the stealer runs.",
           "Seen in public sandbox reports (tria.ge)", "Link to C2 inferred")]
    x0, cw, gap, top = 0, 156, 12.8, 84
    S.l(0, top, 1000, top, INK2, 1.2, arrow=True)
    for i, (n, h, body, ev, lab) in enumerate(st):
        x = x0 + i * (cw + gap)
        key = n == "04"
        col = RED if key else INK
        S.c(x + 5, top, 5, col)
        S.t(x, top + 26, n, 10, MUTED if not key else RED, 700, spacing=1)
        S.t(x, top + 46, h, 14, col, 700)
        y = S.t(x, top + 70, wrap(body, 26), 9.2, INK, ls=13.6, family=MONO)
        if i:
            S.l(x - gap / 2, top + 16, x - gap / 2, 325, "#e3e7ee", 1)
        S.t(x, 272, "EVIDENCE", 8, MUTED, 700, spacing=1)
        S.t(x, 288, wrap(ev, 30), 9.6, INK2, ls=13)
        S.t(x, 322, lab, 9.6, RED if "nferred" in lab else INK, 600)
    S.t(0, 358, ["Stage 02 makes files look different and stage 04 changes hostnames within days. The one value that stays fixed across a build profile is",
                  "its C2 key: it links 239 unrelated-looking files into 81 groups, and it outlives the hostnames."], 10, INK, ls=15, family=MONO)
    S.source("Observed: seen in this paper's emulation or decoding. Public data: public reports or submitter metadata. Stage 06 was not observed here; its link to the Warden C2 is inferred.")
    S.save("fig12_chain.svg")


# ------------------------------------------------------------------ fig13 protocol
def protocol():
    S = SVG(1000, 530)
    S.header("How a late-2026 stealer encrypts its check-in, and how the decoder checks itself",
             "K is the 32-byte key of the build profile (recovered by emulation; never stored in plain form). M is the uncompressed tag, length and value message.")

    def node(x, y, w, title, formula, accent=False):
        S.r(x, y, w, 58, "#fff", RED if accent else INK2, 1.3 if accent else 1)
        S.t(x + 12, y + 22, title, 11, RED if accent else INK, 700)
        S.t(x + 12, y + 43, formula, 10.4, INK, family=MONO)
    node(0, 84, 200, "Message M", "00 a9 | id | cpu | ...")
    node(270, 60, 300, "Nonce, 16 bytes", "SHA-256(K, 4E, M)[0:16]", True)
    node(270, 150, 300, "Compressed message", "LZNT1(M)")
    node(640, 60, 360, "Keystream, block i", "SHA-256(K, 4B, nonce, i as u32le)", True)
    node(640, 150, 360, "Plaintext P", "id8 | LZNT1(M) | junk tail")
    S.l(200, 105, 268, 90, INK2, 1, True); S.l(200, 125, 268, 178, INK2, 1, True)
    S.l(570, 89, 638, 89, INK2, 1, True); S.l(570, 179, 638, 179, INK2, 1, True)
    S.t(820, 139, "XOR", 10, INK, 700, "middle"); S.l(820, 118, 820, 126, INK2, 1); S.l(820, 144, 820, 150, INK2, 1)
    S.l(820, 208, 820, 262, INK2, 1, True)
    # byte layout
    y = 290
    S.t(0, y - 12, "POST BODY", 8.4, MUTED, 700, spacing=1)
    segs = [("junk prefix", "0 to 28 bytes, fixed per build", 150, PALE, INK), ("nonce", "16 bytes", 110, BLUE, "#fff"),
            ("gap", "fixed per build", 90, PALE, INK), ("ciphertext = P XOR keystream", "8-byte id8, compressed message, junk tail", 650, BLUE_T, INK)]
    x = 0
    for lab, sub, w, f, tc in segs:
        S.r(x, y, w - 2, 46, f)
        S.t(x + 10, y + 19, lab, 10.6, tc, 700)
        S.t(x + 10, y + 36, sub, 9.4, tc if tc == "#fff" else INK2)
        S.l(x, y + 50, x, y + 58, INK2, 0.8)
        x += w
    S.l(x - 2, y + 50, x - 2, y + 58, INK2, 0.8)
    for xx, lab in [(0, "0"), (150, "p"), (260, "p + 16"), (350, "p + 16 + g"), (998, "322 to 345 bytes")]:
        S.t(xx, y + 72, lab, 9.2, MUTED, anchor="end" if xx > 900 else "start", family=MONO)
    S.t(0, y + 96, "Within one build the same message gives the same body, because the nonce depends only on K and M. Observed: each emulated stealer sent byte-identical bodies to all of its hostnames.",
        9.8, INK2)
    # decoder
    y = 420
    S.l(0, y, 1000, y, INK, 1.2)
    S.t(0, y + 22, "OFFLINE DECODER", 8.4, MUTED, 700, spacing=1)
    S.t(130, y + 22, "tools/warden_c2_decode.py --v2 K, and an independent Node.js decoder with no shared code", 9.8, INK2, family=MONO)
    steps = ["Try each nonce offset (0 to 63) and gap (0 to 23)", "Rebuild the keystream and XOR", "Skip id8 and decompress LZNT1",
             "Accept only if SHA-256(K, 4E, M) equals the nonce"]
    for i, stp in enumerate(steps):
        x = i * 252
        S.t(x, y + 50, f"{i + 1}", 18, RED if i == 3 else INK, 700)
        S.t(x + 22, y + 46, wrap(stp, 30), 10.2, INK, ls=14)
        if i < 3:
            S.l(x + 222, y + 44, x + 244, y + 44, INK2, 1, True)
    S.source("Both decoders recovered the exact pre-compression message for 239 of 239 builds. Tested on emulator output, not captured traffic. The nonce check rejects a wrong key or offset; it is not a MAC.")
    S.save("fig13_protocol.svg")


# ------------------------------------------------------------------ fig14 profile map
def profile_map():
    import squarify
    kp = json.load(open(N + "c2_key_profiles.json"))["profiles"]
    for i, p in enumerate(kp):
        p["P"] = "P%02d" % (i + 1)
    use = collections.defaultdict(list)
    for p in kp:
        for h in p["host_list"].split():
            use[h].append(p["P"])
    gates = {h: v for h, v in use.items() if len(v) >= 8}
    gp = {P for v in gates.values() for P in v}
    S = SVG(1000, 640)
    S.header("239 unrelated-looking files, 81 build keys",
             ["Each rectangle is one C2 key; its area is the number of samples that use it. Blue: new samples in the week before collection (20 keys).",
              "Red: keys whose samples use one of two hostnames shared by many keys."])
    tx, ty, tw, th = 0, 82, 620, 500
    rects = squarify.squarify(squarify.normalize_sizes([p["samples"] for p in kp], tw, th), tx, ty, tw, th)
    desc = {"P01": [".website series", "10 Nov to 3 Dec, new name every 1-3 days"], "P02": ["<city>-city.club"], "P03": ["short .cc names"]}
    for p, r in zip(kp, rects):
        f = RED_T if p["P"] in gp else (BLUE_T if p["last_seen"] >= "2026-11-27" else PALE)
        S.r(r["x"] + 1, r["y"] + 1, r["dx"] - 2, r["dy"] - 2, f)
        tc = INK
        if r["dx"] >= 150 and r["dy"] >= 70:
            S.t(r["x"] + 10, r["y"] + 22, f"{p['P']}", 14, tc, 700)
            S.t(r["x"] + 10, r["y"] + 40, f"{p['samples']} samples, {p['hosts']} hostnames", 10.4, tc)
            if p["P"] in desc:
                S.t(r["x"] + 10, r["y"] + 56, desc[p["P"]], 9.8, tc, ls=14)
        elif r["dx"] >= 70 and r["dy"] >= 50:
            S.t(r["x"] + 8, r["y"] + 20, p["P"], 12, tc, 700)
            S.t(r["x"] + 8, r["y"] + 36, f"{p['samples']} samples", 9.6, tc)
        elif r["dx"] > 30 and r["dy"] > 16:
            S.t(r["x"] + 5, r["y"] + 13, p["P"], 8.4, INK2)
    # shared gates
    gx = 660
    S.t(gx, 100, "Two shared hostnames", 12, INK, 700)
    S.t(gx, 118, wrap("Mostly one- or two-sample keys, first seen 14 to 28 November. The same pattern as systemformating[.]rest in the August builds.", 48), 9.8, INK2, ls=13.5)
    for (h, v), cy in zip(sorted(gates.items(), key=lambda t: -len(t[1])), (330, 545)):
        cx = gx + 165
        n = len(v)
        for k, P in enumerate(sorted(v)):
            a = math.pi * (0.06 + 0.88 * k / max(n - 1, 1))
            x, y = cx + 150 * math.cos(a), cy - 120 * math.sin(a)
            S.l(cx, cy, x, y, "#d9b3ae", 0.9)
            q = next(q for q in kp if q["P"] == P)
            d = 7 + 2.5 * q["samples"]
            S.r(x - d / 2, y - d / 2, d, d, BLUE_T if q["last_seen"] >= "2026-11-27" else PALE)
        S.c(cx, cy, 5.5, RED)
        S.t(cx, cy + 22, h, 11, RED, 700, "middle", MONO)
        S.t(cx, cy + 38, f"{n} keys" + (", and the only hostname of each" if n == 15 else ""), 9.8, INK2, anchor="middle")
    S.source("Source: 239 decoded builds (data/new_samples_04Dec/c2_key_profiles.csv). Grouping by key is confirmed; reading a key as one customer, or a shared hostname as a seller-run gate, is inferred.")
    S.save("fig14_profile_map.svg")


# ------------------------------------------------------------------ fig16 detection
def detection():
    rules = ["Loader_Encoded_Payload", "Loader_Printable_Blob", "Loader_Backdated_Header_Timestamp", "JLI_Sideload_Loader", "JLI_Era_String_Codec", "Stage2_DLL"]
    samples = [("fdd903d0", "A"), ("74a28581", "A"), ("1c852cc5", "A"), ("55cd3d36", "B"), ("a24930f4", "B"), ("dd1c3b2b", "B"), ("fea95380", "dump"), ("f61de4d3", "jli"), ("0e059676", "jli")]
    stealers = ["fdd903d0", "74a28581", "1c852cc5", "55cd3d36", "a24930f4", "dd1c3b2b", "f61de4d3", "0e059676"]
    hit = set()
    for s in ["fdd903d0", "74a28581", "1c852cc5", "55cd3d36", "a24930f4"]:
        hit |= {(r, "L" + s) for r in rules[:3]} | {("Stage2_DLL", "S" + s)}
    hit.add(("Loader_Printable_Blob", "Ldd1c3b2b"))
    for s in ("f61de4d3", "0e059676"):
        hit |= {("JLI_Sideload_Loader", "L" + s), ("JLI_Era_String_Codec", "L" + s), ("JLI_Era_String_Codec", "S" + s)}
    cols = [("L" + s, k) for s, k in samples] + [("S" + s, "") for s in stealers]
    S = SVG(1000, 410)
    S.header("Which rule catches what",
             "Six binary YARA rules against the nine original samples and the eight stealers rebuilt from them. Blue: the rule matches. Red: caught by no rule.")
    lx, gx, gy, cs = 0, 240, 104, 30
    S.t(gx, gy - 14, "ORIGINAL SAMPLES (LOADER FORMAT)", 8.4, MUTED, 700, spacing=1)
    S.t(gx + 9 * cs + 16, gy - 14, "REBUILT STEALERS", 8.4, MUTED, 700, spacing=1)
    for i, rname in enumerate(rules):
        S.t(gx - 10, gy + i * cs + 19, rname, 9.6, INK, anchor="end", family=MONO)
    for j, (c, k) in enumerate(cols):
        x = gx + j * cs + (16 if j >= 9 else 0)
        miss = not any((r, c) in hit for r in rules)
        for i, rname in enumerate(rules):
            on = (rname, c) in hit
            S.r(x + 2, gy + i * cs + 2, cs - 4, cs - 4, BLUE if on else (RED_T if miss else PALE2))
        S.el.append(f'<text transform="translate({x + cs / 2 + 4:.1f},{gy + 6 * cs + 10}) rotate(-60)" font-family="{MONO}" font-size="9.2" '
                    f'fill="{RED if miss else INK2}" text-anchor="end">{c[1:]}{(" " + k) if k else ""}</text>')
    S.l(gx + 9 * cs + 8, gy - 4, gx + 9 * cs + 8, gy + 6 * cs + 4, RULE, 1)
    bx = gx + 17 * cs + 16 + 34
    S.t(bx, gy + 4, "CLEAN SET", 8.4, MUTED, 700, spacing=1)
    S.t(bx, gy + 52, "0", 44, INK, 700)
    S.t(bx, gy + 76, ["matches in 662 unique", "Windows PE files"], 10.4, INK, ls=14)
    S.t(bx, gy + 118, ["An initial check, not a", "production false-positive", "rate."], 9.4, MUTED, ls=13)
    S.t(0, 372, "Missed: fea95380, a memory dump with a different obfuscation profile; the dd1c3b2b stealer, a header-less body that is not a valid PE. The dd1c3b2b loader is caught.",
        9.8, RED)
    S.source("Source: yara 4.5.0 runs on 5 December 2026 (rules/yara/warden_binary.yar). The loader formats A and B, dump and jli are explained in the Reversing section.")
    S.save("fig16_detection_coverage.svg")


# ------------------------------------------------------------------ fig1 config layout
def config_layout():
    S = SVG(1000, 290)
    S.header("Warden dynamic configuration, as laid out in Gen's public example",
             "little-endian integers; str = u64 length + bytes, no terminator")
    segs = [("header", "16 bytes", ["build", "marker", "(inferred)"], 92, False),
            ("flags", "8 x u8", ["81 01 01 01", "00 01 01 01", "(switches,", "inferred)"], 92, False),
            ("clipper", "10 x str", ["wallets, fixed order:", "BTC ETH TRX XMR SOL", "TON LTC XRP ADA BCH"], 176, True),
            ("targets", "u64 n + entries", ["309 entries: name, rules", "(path + globs), kind u8,", "label str, 2 str lists"], 250, True),
            ("registry", "u64 n + entries", ["3 entries: hive, key,", "value, output name"], 196, False),
            ("tail", "str list + 2 B", ["empty in the", "example (unknown)"], 134, False)]
    x, y, h = 0, 92, 40
    for name, enc, body, w, key in segs:
        col = RED if key else INK
        S.t(x + 2, y - 8, enc, 9.2, MUTED, family=MONO)
        S.r(x, y, w - 6, h, "#fff", col, 1.6 if key else 1)
        S.t(x + 10, y + 25, name, 11.5, col, 600, family=MONO)
        S.l(x + 10, y + h, x + 10, y + h + 22, col if key else RULE, 1)
        S.t(x + 16, y + h + 22, body, 9.6, INK, family=MONO, ls=14)
        x += w
    S.l(0, y + h / 2, -1, y + h / 2)
    S.t(0, 238, "red = decides what is stolen. Neither field is in any sample: both arrive from the C2 after check-in.", 10, RED, family=MONO)
    S.source("Source: Gen's example configuration (SHA-256 f03cd4ab...), parsed with tools/warden_dyncfg_parse.py on 5 December 2026.")
    S.save("fig1_config_layout.svg")


# ------------------------------------------------------------------ fig10 sample funnel
def funnel():
    S = SVG(1000, 400)
    S.header("From public files to build profiles",
             "How many files reached each stage, and why the others dropped out. Bar length is proportional to the count.")
    st = [(1155, "public files", "YARAify rule matches, 4 Dec 2026", "", ""),
          (807, "emulated", "616 loaders, 191 memory dumps", "348 not emulated", "328 not tied to Warden; 20 analysed statically instead"),
          (277, "gave C2 hostnames", "141 distinct hostnames", "530 without C2", "UPX packed, no injection, or dump crashed"),
          (239, "check-in decoded, key recovered", "every body decodes with its key", "38 not decoded", "37 builds (14 Oct to 7 Nov): older scheme; 1 probe failed"),
          (81, "key profiles", "a count of keys, not files: one 32-byte key per build profile", "", "")]
    x0, bw, y0, rh = 0, 430, 104, 54
    S.t(722, y0 - 14, "NOT CARRIED TO THE NEXT STEP", 8.4, MUTED, 700, spacing=1)
    for i, (n, lab, sub, dn, dsub) in enumerate(st):
        y = y0 + i * rh
        w = bw * n / 1155
        last = i == len(st) - 1
        S.r(x0, y, w, 26, RED if last else (BLUE if i else INK2))
        S.t(x0 + max(w, 0) + 10, y + 19, f"{n:,}", 17, RED if last else INK, 700)
        nx = x0 + max(w, 0) + 10 + (len(f"{n:,}") * 10.5) + 8
        S.t(nx, y + 13, lab, 11, INK, 600); S.t(nx, y + 27, sub, 9.6, INK2)
        if dn:
            S.t(722, y + 11, dn, 10.4, INK2, 700); S.t(722, y + 26, dsub, 9.4, MUTED)
            S.l(712, y - 2, 712, y + 30, RULE, 1)
    S.source("Source: data/new_samples_04Dec/emulation_results.json and c2_key_profiles.csv, 5 December 2026. Emulation only, no network; no sample was run natively.")
    S.save("fig10_sample_flow.svg")


# ------------------------------------------------------------------ fig17 reversing flow
def unpack_flow():
    S = SVG(1000, 560)
    S.header("How a Warden loader carries and starts the stealer (format A and B loaders)",
             "Read statically from nine public samples in Ghidra and rebuilt with the released extractor. The samples were not run.")

    def node(x, y, w, h, n, title, body, ev, accent=False):
        col = RED if accent else INK
        S.c(x + 5, y + 6, 5, col)
        S.t(x, y + 32, f"{n} {title}", 11.6, col, 650)
        S.t(x, y + 52, body, 9.2, INK, ls=13.5, family=MONO)
        S.t(x, y + h - 8, ev, 8.8, RED if "nferred" in ev else INK2, 600)

    S.t(0, 82, "STAGE 1: LOADER", 8.4, MUTED, 700, spacing=1)
    w, g, y1, h1 = 184, 20, 92, 150
    st1 = [("01", "Text blob in .rdata", ["340,000 to 550,000", "characters, next to a", "64-character alphabet", "that changes per build"], "Confirmed"),
           ("02", "Shifted Base64", ["each character maps to", "(position - key) mod 64;", "6 bits per character;", "one-byte key per call"], "Confirmed: listings L1, L2"),
           ("03", "LZSS", ["A: low-bit flags, 12-bit", "offset, 4-bit length", "B: high-bit flags, 11-bit", "offset, 5-bit length"], "Confirmed"),
           ("04", "Three blobs", ["768-byte PE header with", "MZ and PE zeroed; DLL", "body from 0x300; 333 to", "512-byte mapping stub"], "Confirmed"),
           ("05", "Into explorer.exe", ["Shell_TrayWnd, OpenProcess,", "VirtualAllocEx,", "WriteProcessMemory,", "CreateRemoteThread"], "Strings confirmed; use inferred")]
    for i, (n, t, b, ev) in enumerate(st1):
        x = i * (w + g)
        node(x, y1, w, h1, n, t, b, ev)
        if i: S.l(x - g - w + 14, y1 + 6, x - 4, y1 + 6, INK2, 1, True)
    S.t(0, 272, "-> stub maps the DLL, links it into the PEB and calls its entry point", 9.2, INK2, family=MONO)
    S.t(0, 296, "STAGE 2: RUST STEALER DLL", 8.4, MUTED, 700, spacing=1)
    y2, h2, w2, g2 = 306, 150, 235, 20
    st2 = [("06", "String pool", ["about 450 strings, same", "codec, each with its own", "key; mixed with junk", "English text"], "Confirmed", False),
           ("07", "C2 table", ["24-byte records: key,", "pointer, length; each", "hostname XORed with its", "own byte; 1 to 4 hosts"], "Confirmed: listing L3", True),
           ("08", "Build marker", ["UUID v7 made 12 to 28 s", "before the DLL compile;", "kept when the profile", "is rebuilt"], "Time confirmed; meaning inferred", True),
           ("09", "C2 check-in", ["Aug to Oct: type byte,", "XOR byte, LZNT1", "from about 7 Nov: SHA-256", "keystream, key per profile"], "Confirmed (see C2 sections)", False)]
    for i, (n, t, b, ev, acc) in enumerate(st2):
        node(i * (w2 + g2) + (1000 - (4 * w2 + 3 * g2)) * i / 3, y2, w2, h2, n, t, b, ev, acc)
    for i in range(1, 4):
        x = i * (w2 + g2) + (1000 - (4 * w2 + 3 * g2)) * i / 3
        S.l(x - g2 - (1000 - (4 * w2 + 3 * g2)) / 3 - w2 + 14, y2 + 6, x - 4, y2 + 6, INK2, 1, True)
    S.t(0, 492, ["Red: the two values that survive repacking. The released extractor repeats steps 01 to 04 and 06 to 08 offline and prints the",
                  "C2 hostnames and build marker without running the file; the jli.dll builds use a different stage 1 (see Stage 1 in the jli.dll builds)."], 9.6, INK, ls=14, family=MONO)
    S.source("Source: Ghidra 12.2 on fdd903d0, 1c852cc5, 55cd3d36 and the other format A and B loaders; tools/warden_extract.py. Listings L1 to L4 are in this section.")
    S.save("fig17_unpack_flow.svg")


def method_flow():
    S = SVG(1000, 500)
    S.header("Method: from public files to findings",
             "offline or passive throughout; nothing was sent to a C2 hostname, panel or gate")
    xs = [170, 336, 502, 668, 834]

    def lane(y, label, nodes, link=True):
        S.t(0, y + 4, label, 9.6, MUTED, 500, family=MONO, ls=13)
        if link: S.l(xs[0], y, xs[len(nodes) - 1], y, INK2, 1)
        for i, (n, title, body, key) in enumerate(nodes):
            x = xs[i] if link else 170 + i * 276
            col = RED if key else INK
            S.c(x, y, 5, col)
            S.t(x - 6, y + 26, f"{n} {title}", 11.2, col, 650)
            S.t(x - 6, y + 44, body, 9.3, INK2, family=MONO, ls=13.5)

    # sandbox boundary around the two steps that handle samples
    S.r(xs[1] - 22, 66, 150, 282, "none", RED, 1.2, dash="4 3")
    S.t(xs[1] - 16, 80, "sample handling", 9.2, RED, 600, family=MONO)
    lane(118, ["aug to oct", "9 samples"], [
        ("01", "Public inputs", ["Gen decoded config", "9 samples by SHA-256", "258 C2 domains"], False),
        ("02", "Static reversing", ["Ghidra, extractor,", "jli.dll unpacker;", "nothing run"], True),
        ("03", "Wrapper decoder", ["type byte, XOR, LZNT1;", "self-test passes"], False)])
    lane(248, ["late 2026", "1,155 files"], [
        ("04", "Collect", ["YARAify, keyless;", "public VIGIA rules"], False),
        ("05", "Emulate", ["807 in Speakeasy, in a", "namespace, no network;", "277 name C2 hosts"], True),
        ("06", "Key probe", ["SHA-256 inputs and", "message per stealer"], False),
        ("07", "Decode, check", ["239 builds; Python", "and Node.js agree;", "287 bodies verified"], False),
        ("08", "Build profiles", ["81 keys: a grouping,", "not attribution"], False)])
    S.l(0, 366, 1000, 366, RULE, 0.8, dash="2 3")
    lane(396, ["context and", "outputs", "(both sets)"], [
        ("09", "Passive lookups", ["DNS, RDAP, crt.sh, OTX, urlscan for", "141 hosts; YARAify, tria.ge, OTX", "for 277 samples; all logged"], False),
        ("10", "Wallet tracing", ["10 clipper addresses on public", "explorers; raw responses kept"], False),
        ("11", "Rules and release", ["YARA: 0 hits on 662 clean PE;", "Sigma to Splunk; STIX 2.1 valid", "in strict mode"], False)], link=False)
    S.source("Source: Method and provenance section; tools/ and REPRODUCE.md in the companion archive.")
    S.save("fig18_method_flow.svg")

if __name__ == "__main__":
    method_flow(); unpack_flow(); config_layout(); funnel(); chain(); protocol(); profile_map(); detection()
    print("svg figures written")
