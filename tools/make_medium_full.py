#!/usr/bin/env python3
"""Convert the paper source into a Medium-ready Markdown article (whole paper, nothing cut).
Tables become images (rendered from the paper HTML), SVG figures become PNG, headings drop one level,
and the HTML research brief becomes plain Markdown. Run from warden/ after paper/build/build.sh."""
import os, re, shutil, subprocess
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"
OUT = W + "medium/full/"; IMG = OUT + "images/"
s = open(W + "paper/Warden_Stealer_Paper_source.md").read()
s = re.sub(r"^---\n.*?\n---\n", "", s, flags=re.S)

# research brief (raw HTML) -> Markdown
m = re.search(r'<section class="brief">(.*?)</section>', s, re.S)
brief_html = m.group(1)
brief_html = re.sub(r'<div><b>([^<]+)</b>([^<]+)</div>', r'<li><b>\1</b>: \2</li>', brief_html)
brief_html = brief_html.replace('<div class="glance">', '<ul>').replace('</div>\n\n<div class="brief-grid">', '</ul>\n<div>').replace('</div>\n<div class="brief-grid">', '</ul>\n<div>')
brief_html = re.sub(r'<span class="ev ev-.">([^<]+)</span>', r'<b>\1:</b>', brief_html)
brief_html = re.sub(r'<h1 class="brief-title">.*?</h1>', '', brief_html, flags=re.S)
brief_html = re.sub(r'<div class="kicker">.*?</div>', '', brief_html, flags=re.S)
brief_html = re.sub(r'<figure class="chain">.*?</figure>', '\n\n@@CHAIN@@\n\n', brief_html, flags=re.S)
brief_md = subprocess.run(["pandoc", "-f", "html", "-t", "gfm-raw_html", "--wrap=none"], input=brief_html, capture_output=True, text=True).stdout
brief_md = brief_md.replace("### What is new", "**What is new**").replace("### How sure", "**How sure**")
title = re.search(r'<h1 class="brief-title">(.*?)</h1>', m.group(1), re.S).group(1).strip()
s = s[:m.start()] + "@@BRIEF@@" + s[m.end():]

# headings: # -> ##, ## -> ###
s = re.sub(r"^## ", "### ", s, flags=re.M)
s = re.sub(r"^# ", "## ", s, flags=re.M)

# tables -> images, numbered in document order (matches paper.html order)
lines, out, t, i = s.split("\n"), [], 0, 0
while i < len(lines):
    if lines[i].startswith("|") and i + 1 < len(lines) and lines[i + 1].startswith("|---"):
        t += 1
        while i < len(lines) and lines[i].startswith("|"):
            i += 1
        out.append(f"![Table {t}](images/table_{t:02d}.png)")
        out.append(f"*Table {t}*")
        continue
    out.append(lines[i]); i += 1
s = "\n".join(out)

# figures: copy, SVG -> PNG (rendered separately), caption below the image
def fig(mo):
    cap, src = mo.group(1), mo.group(2)
    name = os.path.basename(src)
    if name.endswith(".svg"):
        name = name[:-4] + ".png"
    else:
        shutil.copy(W + src.replace("../", ""), IMG + name)
    cap = cap.replace("\\[", "[").replace("\\]", "]")
    return f"![{cap}](images/{name})\n*{cap}*"
s = re.sub(r"!\[(.*?)\]\((\.\./figures/[^)]+)\)", fig, s)
s = s.replace("@@BRIEF@@", "## Research brief\n\n" + brief_md.replace("@@CHAIN@@", "![The late-2026 Warden chain](images/fig12_chain.png)\n*The late-2026 Warden chain at a glance. Stages 01 to 05 are observed or from public reports; stage 06 is seen in public sandbox reports and its link to the Warden C2 is inferred.*"))
s = s.replace("\\[.\\]", "[.]").replace("\\_", "_").replace("\\*", "*")
head = ("# One Key, 239 Disguises\n\n"
        "### How Warden Stealer's C2 encryption links its constantly changing builds\n\n"
        "![](images/cover_art.png)\n\n"
        "*Rhishav, independent threat research. December 2026. TLP:CLEAR. This is the full paper. The tools, rules, data and IOC release are listed in Appendix B.*\n\n---\n\n")
s = head + re.sub(r"\n{3,}", "\n\n", s).strip() + "\n"
open(OUT + "Warden_Stealer_full_Medium.md", "w").write(s)
print(t, "tables;", len(re.findall(r"!\[", s)), "images;", len(s.split()), "words")
