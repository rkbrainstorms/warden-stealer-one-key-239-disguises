"""warden_c2_keyprobe.py SAMPLE_STAGE2 OUTDIR: emulate a late-2026 stealer (run inside unshare -rn) and record
the plaintext given to RtlCompressBuffer (LZNT1 implemented in Python), every BCrypt SHA-256 input
(hashes.json: key, tag byte, nonce, counter) and the WinHTTP bodies. Used to recover the per-build key."""
import os, sys, json, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import warden_emu as W, warden_c2_decode as D, speakeasy
path, outd = sys.argv[1], sys.argv[2]; os.makedirs(outd, exist_ok=True)
cap = []
orig_ss = speakeasy.Speakeasy
def patched(*a, **k):
    se = orig_ss(*a, **k)
    def comp(emu, n, f, a):
        fmt, src, sl, dst, dl, chunk, fsz, ws = a
        data = emu.mem_read(src, sl); out = D.lznt1_compress(data)
        i = len(cap); open(f"{outd}/lznt1_in_{i:02d}.bin", "wb").write(data); open(f"{outd}/lznt1_out_{i:02d}.bin", "wb").write(out)
        emu.mem_write(dst, out[:dl]); 
        if fsz: emu.mem_write(fsz, struct.pack("<I", len(out)))
        cap.append(dict(fmt=fmt, in_len=sl, out_len=len(out))); return 0
    def ws(emu, n, f, a):
        for p in a[1:3]:
            if p: emu.mem_write(p, struct.pack("<I", 0x1000))
        return 0
    se.add_api_hook(comp, "ntdll", "RtlCompressBuffer", argc=8)
    se.add_api_hook(ws, "ntdll", "RtlGetCompressionWorkSpaceSize", argc=3)
    return se
W.speakeasy.Speakeasy = patched
_orig_json = orig_ss.get_json_report
def gj(self):
    t = _orig_json(self); open(f"{outd}/report.json","w").write(t); return t
orig_ss.get_json_report = gj
import hashlib as _h, types
HL=[]
class LH:
    def __init__(self): self.h=_h.sha256(); self.parts=[]; HL.append(self.parts)
    def update(self,b): self.parts.append(bytes(b)); self.h.update(b)
    def digest(self):
        d=self.h.digest(); self.parts.append(b"=>"+d); return d
    def hexdigest(self): return self.h.hexdigest()
W.hashlib = types.SimpleNamespace(sha256=lambda *a: (LH() if not a else _h.sha256(*a)))
r = W.run_stage2(path, outd, 300)
json.dump([[p.hex() for p in x] for x in HL], open(f"{outd}/hashes.json","w"), indent=0)
r["lznt1"] = cap
json.dump(r, open(f"{outd}/probe.json", "w"), indent=1)
print(json.dumps(dict(lznt1=cap, net=r["network"]), indent=1))
