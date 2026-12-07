#!/bin/bash
set -e
B=$(cd "$(dirname "$0")" && pwd); P=$(dirname "$B"); W=$(dirname "$P")
SRC=$P/Warden_Stealer_Paper_source.md; NAME=One_Key_239_Disguises
cd "$B"
rm -rf figures && cp -r "$W/figures" figures
sed 's#\.\./figures/#figures/#g' "$SRC" > paper.md
pandoc paper.md -s --css paper.css -o paper.html --metadata lang=en --template=template.html
python3 post.py paper.html
pandoc paper.md --resource-path="$B" -o "$P/$NAME.docx"
node -e '
const {chromium}=require("playwright");(async()=>{const b=await chromium.launch();const p=await b.newPage();
await p.goto("file://'"$B"'/cover.html");await p.waitForTimeout(500);
await p.pdf({path:"'"$B"'/cover.pdf",format:"A4",printBackground:true,margin:{top:"0",bottom:"0",left:"0",right:"0"}});
await p.goto("file://'"$B"'/paper.html");await p.waitForTimeout(800);
await p.pdf({path:"'"$B"'/body.pdf",format:"A4",printBackground:true,displayHeaderFooter:true,
headerTemplate:"<div></div>",
footerTemplate:"<div style=\"font-family:Inter,sans-serif;font-size:7.5pt;color:#7d869a;width:100%;margin:0 20mm;display:flex;justify-content:space-between;border-top:0.5px solid #d9dee7;padding-top:4px\"><span>One Key, 239 Disguises &middot; Warden Stealer &middot; TLP:CLEAR</span><span class=pageNumber></span></div>",
margin:{top:"18mm",bottom:"20mm",left:"20mm",right:"20mm"}});await b.close()})()'
pdfunite cover.pdf body.pdf "$P/$NAME.pdf"
python3 - "$P/$NAME.pdf" <<'PYEOF'
import sys
from pypdf import PdfReader, PdfWriter
f = sys.argv[1]; r = PdfReader(f); w = PdfWriter(clone_from=r)
w.metadata = None
w.add_metadata({"/Title": "One Key, 239 Disguises: How Warden Stealer's C2 encryption links its constantly changing builds",
                "/Author": "Rhishav, independent threat research", "/Subject": "Warden Stealer, TLP:CLEAR",
                "/Keywords": "Warden Stealer, infostealer, malware-as-a-service, C2, YARA, Sigma, STIX",
                "/Producer": "", "/Creator": ""})
w.write(f)
PYEOF
echo built
