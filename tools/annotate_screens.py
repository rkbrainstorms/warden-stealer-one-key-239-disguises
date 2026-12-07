#!/usr/bin/env python3
"""Draw red boxes on the key parts of each screenshot. Reads figures/screens/raw/ (unedited captures),
writes figures/screens/. Boxes on terminal captures are placed from tesseract word boxes matched by
regular expression; boxes on Ghidra and web captures use fixed pixel rectangles. Nothing else is changed.
Run from warden/: python3 tools/annotate_screens.py   (needs tesseract and Pillow)"""
import csv, io, os, re, subprocess, sys, tempfile
from PIL import Image, ImageDraw, ImageOps
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW, OUT = W + "/figures/screens/raw/", W + "/figures/screens/"
RED = (230, 40, 30)

def ocr_lines(im):
    g = ImageOps.grayscale(im)
    if sum(g.resize((40, 40)).getdata()) / 1600 < 128: g = ImageOps.invert(g)
    g = g.resize((im.width * 2, im.height * 2), Image.LANCZOS)
    with tempfile.NamedTemporaryFile(suffix=".png") as f:
        g.save(f.name)
        out = subprocess.run(["tesseract", f.name, "-", "--psm", "6", "tsv"], capture_output=True, text=True).stdout
    lines = {}
    for r in csv.DictReader(io.StringIO(out), delimiter="\t", quoting=csv.QUOTE_NONE):
        if r["level"] == "5" and r["text"].strip():
            lines.setdefault((r["block_num"], r["par_num"], r["line_num"]), []).append(
                (r["text"], int(r["left"]) // 2, int(r["top"]) // 2, int(r["width"]) // 2, int(r["height"]) // 2))
    return list(lines.values())

def find(lines, pat):
    """Boxes of every line span whose text matches pat (case-insensitive)."""
    boxes = []
    for ws in lines:
        text, spans, pos = "", [], 0
        for w in ws:
            spans.append((pos, pos + len(w[0]))); text += w[0] + " "; pos = len(text)
        text = text.rstrip()
        for m in re.finditer(pat, text, re.I):
            sel = [w for w, (a, b) in zip(ws, spans) if a < m.end() and b > m.start()]
            if sel:
                boxes.append((min(w[1] for w in sel), min(w[2] for w in sel),
                              max(w[1] + w[3] for w in sel), max(w[2] + w[4] for w in sel)))
    return boxes

def union(bs): return (min(b[0] for b in bs), min(b[1] for b in bs), max(b[2] for b in bs), max(b[3] for b in bs))

# Each target: ("re", pattern) one box per match; ("re+", [patterns]) one box around all matches;
# ("rect", (x0, y0, x1, y1)) fixed rectangle in source pixels.
SPEC = {
 "ghidra_decoder_call_fdd903.png": [("rect", (133, 489, 572, 577)), ("rect", (750, 709, 1328, 727))],
 "ghidra_alphabet_builder_fdd903.png": [("rect", (133, 507, 686, 607)), ("rect", (746, 163, 1328, 183)), ("rect", (868, 244, 1431, 263))],
 "ghidra_c2_wrapper_xor_fdd903.png": [("rect", (133, 386, 520, 404)), ("rect", (133, 643, 520, 661)), ("rect", (998, 227, 1275, 246)), ("rect", (998, 435, 1305, 453))],
 "ghidra_lznt1_compress_fdd903.png": [("rect", (133, 370, 610, 437)), ("rect", (998, 515, 1265, 550))],
 "web_crtsh_systemformating_crop.png": [("rect", (650, 285, 1016, 842)), ("rect", (1688, 285, 2575, 842))],
 "web_urlscan_private_installer_crop.png": [("rect", (378, 425, 950, 482)), ("rect", (1655, 580, 1770, 1520))],
 "term_extract_all_nine.png": [("re+", [r"c2 hosts \(defanged\)", r"patduggan\S* modicontools\S*(?= 01a)", r"lily-philips\S* systemformating\S*(?= 01a)"]), ("re+", [r"build marker", r"(?<=com )01a10919\S*$"])],
 "term_jli_unpack.png": [("re", r"\"stage2_sha256\".*"), ("re", r"stage2\.bin:0"), ("re", r"(mikklon|svinger)\S* \d+ strings decoded")],
 "term_c2_decode_selftest.png": [("re", r"(?<!ALL )PASS$"), ("re", r"ALL PASS")],
 "term_emulate_loader_3f21.png": [("re", r"Network is unreachable"), ("re", r"\"env_gates\"\S*"), ("re+", [r"\"c2_hosts\".*", r"site\", .*\]\}"]), ("re", r"\"verb\":\"POST\"\S*"), ("re", r"328 bytes, 7\.34 bits/byte")],
 "term_emulation_tally.png": [("re+", [r"\{\"processed\".*"]), ("re", r"^\d+ loader: C2 recovered"), ("re", r"^\d+ stage2 DLL: C2 recovered"), ("re", r"^24 setorderta.*")],
 "term_c2_decode_late2026.png": [("re", r"^key \S+"), ("re", r"nonce at 4, ciphertext at 22.*"), ("re", r"^00a9 ")],
 "term_c2_key_profiles.png": [("re", r"\{\"decoded\".*"), ("re+", [r"^73 24 .*", r"^e 22astarothnexus\S*"])],
 "term_yara_samples_and_clean.png": [("re", r"^total: .*"), ("re", r"^0$")],
 "term_decoders_compared.png": [("re", r"^identical"), ("re", r"239 same"), ("re", r"^239 builds.*")],
 "term_passive_lookups.png": [("re", r"DNS now .*"), ("re", r"RDAP created .*"), ("re+", [r"crt\.sh certs .*", r"OTX pulses .*"]), ("re", r"tria\.ge \d+ with .*")],
 "term_wallet_tron.png": [("re+", [r"^in \d.*", r"^out \d.*"]), ("re", r"^top payer .*"), ("re", r"^top payee .*"), ("re", r"^Bridgers")],
 "term_stix_validate.png": [("re", r"--strict"), ("re", r"STIX JSON: Valid")],
 "term_sigma_convert.png": [("re", r"^# warden_\S+")],
}

def main(names):
    for name in names or SPEC:
        im = Image.open(RAW + name).convert("RGB")
        lines = None; boxes = []
        for kind, arg in SPEC[name]:
            if kind == "rect": boxes.append(arg); continue
            lines = lines or ocr_lines(im)
            if kind == "re": got = find(lines, arg)
            else: got = [union([b for p in arg for b in find(lines, p)])] if any(find(lines, p) for p in arg) else []
            if not got: sys.exit(f"{name}: no match for {arg}")
            boxes += got
        d = ImageDraw.Draw(im); t = max(3, im.width // 450)
        for x0, y0, x1, y1 in boxes:
            d.rectangle((max(0, x0 - 5), max(0, y0 - 4), min(im.width - 1, x1 + 5), min(im.height - 1, y1 + 4)), outline=RED, width=t)
        im.save(OUT + name); print(name, len(boxes), "boxes")
main(sys.argv[1:])
