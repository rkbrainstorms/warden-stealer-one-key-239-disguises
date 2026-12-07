#!/usr/bin/env python3
"""Turn medium/full/Warden_Stealer_full_Medium.md into HTML that survives a paste into the Medium editor.
Medium keeps: one title, one subtitle, two heading levels, bold, italic, links, flat lists, quotes,
separators and images with captions. It has no tables, nested lists, h5/h6 or inline-code spans.
Writes medium/full/Warden_Stealer_Medium_paste.html (images embedded) and medium/full/images_in_order/
(the same images numbered in reading order, for dragging in by hand if a paste drops one).
Run from warden/: python3 -I tools/make_medium_paste.py"""
import base64, os, re, shutil, subprocess
from bs4 import BeautifulSoup
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/medium/full/"
html = subprocess.run(["pandoc", W + "Warden_Stealer_full_Medium.md", "-t", "html5", "--wrap=none"],
                      capture_output=True, text=True, check=True).stdout
S = BeautifulSoup(html, "html.parser")

# headings: title h1, subtitle h2, sections h3 (Medium large), subsections h4 (Medium small)
first = True
for h in S.find_all(["h1", "h2", "h3", "h4", "h5", "h6"]):
    if h.name == "h1" and first: first = False; continue
    if h.name == "h3" and h.find_previous(["h1", "h2", "h3"]) and h.find_previous(["h1", "h2", "h3"]).name == "h1":
        h.name = "h2"; continue                      # the subtitle line under the title
    h.name = {"h1": "h3", "h2": "h3"}.get(h.name, "h4")
    for a in h.find_all(True): a.unwrap()
    h.attrs = {}

# inline code -> plain text (Medium drops or mangles pasted code spans)
for c in S.find_all("code"):
    if c.parent.name != "pre": c.unwrap()

# nested lists -> flat items after their parent
for ul in S.find_all(["ul", "ol"]):
    for li in list(ul.find_all("li", recursive=False)):
        for sub in li.find_all(["ul", "ol"], recursive=False):
            after = li
            for sli in sub.find_all("li", recursive=False):
                new = S.new_tag("li"); new.append(sli.get_text(" ", strip=True)); after.insert_after(new); after = new
            sub.decompose()

# images: <figure><img><figcaption>, numbered copies in reading order
out_dir = W + "images_in_order/"
shutil.rmtree(out_dir, ignore_errors=True); os.makedirs(out_dir)
n = 0
markers = []
for img in S.find_all("img"):
    holder = img.find_parent("figure") or img.find_parent("p")
    src = img["src"]; n += 1
    num = f"{n:02d}_" + os.path.basename(src)
    shutil.copy(W + src, out_dir + num)
    cap = ""
    em = holder.find("em") if holder.name == "p" else None
    if em is not None: cap = em.get_text(" ", strip=True)
    nxt = holder.find_next_sibling()
    if n > 1 and not cap and nxt is not None and nxt.name == "p" and nxt.find("em") and len(nxt.contents) == 1:
        cap = nxt.get_text(" ", strip=True); nxt.decompose()
    if n > 1 and not cap and img.get("alt") and not img["alt"].startswith("Table "): cap = img["alt"]
    mk = S.new_tag("p"); b = S.new_tag("strong"); b.string = f">>> IMAGE {n:02d}: drag in images_in_order/{num}, then delete this line"; mk.append(b)
    markers.append((mk, None))
    fig = S.new_tag("figure")
    fig.append(S.new_tag("img", src="data:image/png;base64," + base64.b64encode(open(W + src, "rb").read()).decode(), alt=cap or num))
    if n > 1:
        fc = S.new_tag("figcaption"); fc.string = (f"[{n:02d}] " + cap) if cap else f"[{n:02d}]"
        fig.append(fc)
    holder.replace_with(fig)
    markers[-1] = (mk, fig)
for t in S.find_all(["span", "div", "section"]): t.unwrap()
for t in S.find_all(True): 
    for a in ("class", "id", "style"): t.attrs.pop(a, None)

def write(name, body):
    open(W + name, "w").write("<!DOCTYPE html><html><head><meta charset='utf-8'><title>One Key, 239 Disguises</title>"
        "<style>body{max-width:700px;margin:40px auto;font-family:Georgia,serif;font-size:20px;line-height:1.58;color:#242424}"
        "img{max-width:100%}figcaption{font-size:15px;color:#6b6b6b;text-align:center}</style></head><body>" + body + "</body></html>")
write("Warden_Stealer_Medium_paste.html", str(S))
# text-only version for Medium: each image replaced by a marker line, caption kept as an italic line
for mk, fig in markers:
    cap = fig.find("figcaption")
    fig.insert_before(mk)
    if cap is not None:
        ip = S.new_tag("p"); i = S.new_tag("em"); i.string = cap.get_text(); ip.append(i); fig.insert_after(ip)
    fig.decompose()
write("Warden_Stealer_Medium_text_with_image_markers.html", str(S))
page = ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>One Key, 239 Disguises</title>"
        "<style>body{max-width:700px;margin:40px auto;font-family:Georgia,serif;font-size:20px;line-height:1.58;color:#242424}"
        "img{max-width:100%}figcaption{font-size:15px;color:#6b6b6b;text-align:center}</style></head><body>"
        + str(S) + "</body></html>")
print(n, "images;", len(S.find_all(["h3"])), "sections;", len(S.find_all("h4")), "subsections")
