import re,sys
p=sys.argv[1]; s=open(p,encoding='utf-8').read()
def sub(m):
    t=m.group(1); low=t.lower()
    if 'confirm' not in low and 'infer' not in low: return m.group(0)
    b=[]
    if 'confirm' in low: b.append('<span class="ev ev-c">Confirmed</span>')
    if 'infer' in low: b.append('<span class="ev ev-i">Inferred</span>')
    short=t.strip().rstrip('.').lower() in ('confirmed','inferred')
    return ' '.join(b)+('' if short else ' <span class="evnote">'+t+'</span>')
s=re.sub(r'<em>\(([^<]{2,400}?)\)</em>',sub,s)
open(p,'w',encoding='utf-8').write(s)
