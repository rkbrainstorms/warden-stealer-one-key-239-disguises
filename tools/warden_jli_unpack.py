#!/usr/bin/env python3
"""Static unpacker for the Warden Stealer jli.dll sideload loaders (f61de4d3, 0e059676).

Never runs the sample. Reads the chunk table in .data, joins the text chunks,
decodes them with the build's codec and rebuilds the stage 2 DLL (MZ and PE
signatures are blanked in the stored header and restored here).

Two codecs were seen:
  "old" (f61de4d3, Oct 2026 build): base32 over a 36-char shuffled alphabet
      (first 32 used, every 55th char is a '-' separator), xorshift64 keystream,
      bit-level LZ with 5-bit lengths; top bit of byte 0 set = stored.
  "new" (0e059676, Nov 2026 build): 6-bit over a 64-char shuffled alphabet,
      splitmix-style keystream, bit-level LZ with 4-bit lengths; top bit set = compressed.
Seeds are constant-folded by the compiler into the loader; the values below were
recovered statically (see the Reversing section of the paper).

Usage: warden_jli_unpack.py SAMPLE [-o OUT.bin]   (also: --strings STAGE2 for 0e059676-style string decoding)
"""
import sys, struct, hashlib, argparse
import pefile

M = (1 << 64) - 1
def rotl(x, r): return ((x << r) | (x >> (64 - r))) & M

class Bits:
    def __init__(s, b): s.b = b; s.p = 0
    def get(s, n):
        v = 0
        for _ in range(n):
            v <<= 1
            if (s.p >> 3) < len(s.b): v |= (s.b[s.p >> 3] >> (7 - (s.p & 7))) & 1
            s.p += 1
        return v

def bitlz(buf, lenbits, compressed_when_top_set, skip_bit, hdr_xor):
    b = Bits(buf); top = buf[0] & 0x80; b.p = 1
    v = b.get(2); size = b.get(((v << 3) ^ hdr_xor) + 8)
    comp = bool(top) == compressed_when_top_set
    if skip_bit: b.get(1)
    out = bytearray()
    if not comp:
        return bytes(b.get(8) for _ in range(size))
    ob = 4 if size == 1 else min(max((size - 1).bit_length(), 4), 13)
    ext = (1 << lenbits) - 1
    while len(out) < size:
        if b.get(1): out.append(b.get(8)); continue
        off = b.get(ob); ln = b.get(lenbits) + 3; raw = ln - 3
        if raw == ext:
            while True:
                c = b.get(8); ln += c
                if c < 0xff: break
        if len(out) <= off: raise ValueError("bad back reference at %d" % len(out))
        for _ in range(min(ln, size - len(out))): out.append(out[-off - 1])
    return bytes(out)

# ------------------------------------------------------------ new codec (0e059676)
NEW_TLS58 = 0x80f49636a7887f1e
def new_alphabet(param, tls58=NEW_TLS58):
    a = list(b"_-9876543210zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA")
    gamma = (tls58 + 0x1d42e382d7c1fcf7) & M
    st = param ^ ((0x67f81508483ca7f9 - tls58) & M)
    sh = ((gamma & 0xff) ^ 10) & 0x3f
    for i in range(64, 1, -1):
        st = (st + gamma) & M
        z = ((st >> 30) ^ st) * 0xbf58476d1ce4e5b9 & M
        z = ((z >> 27) ^ z) * 0x94d049bb133111eb & M
        j = ((z >> sh) ^ z) % i
        a[i - 1], a[j] = a[j], a[i - 1]
    return bytes(a)
def new_mix(seed):
    u = ((seed ^ 0xcab36cd182a4928c) + 0x9e3779b97f4a7c15) & M
    u = ((u >> 30) ^ u) * 0xbf58476d1ce4e5b9 & M
    u = ((u >> 27) ^ u) * 0x94d049bb133111eb & M
    return u ^ 0xf1cd739d10743499 ^ (u >> 31)
def new_decode(text, seed):
    rev = {c: i for i, c in enumerate(new_alphabet(new_mix(seed)))}
    raw = bytearray(); acc = 0; nb = 0
    for ch in text:
        acc = (acc << 6) | rev[ch]; nb += 6
        if nb >= 8: nb -= 8; raw.append((acc >> nb) & 0xff); acc &= (1 << nb) - 1
    x = seed ^ 0xa954165164e379a4
    s = 0xc9abf4de186bcc18 if x == 0 else (rotl(x, 29) + 0x53ee342badee0593) & M
    for i in range(len(raw)):
        if i % 8 == 0:
            s = (rotl(s, 29) + 0x53ee342badee0593) & M
            k = ((s >> 20) ^ s) * 0x8b4e2552638f5e9b & M; k ^= k >> 31
        raw[i] ^= (k >> ((i & 7) * 8 ^ 0x38)) & 0xff
    return bitlz(bytes(raw), 4, True, True, 0x18)

# ------------------------------------------------------------ old codec (f61de4d3)
def old_alphabet(param=0x255a852fa0b999ec, xorc=0xe7037ed1a0b428db, sh=31):
    a = list(b"abcdefghijklmnopqrstuvwxyz0123456789"); st = param ^ xorc
    for i in range(36, 1, -1):
        st = (st + 0x9e3779b97f4a7c15) & M
        z = ((st >> 30) ^ st) * 0xbf58476d1ce4e5b9 & M
        z = ((z >> 27) ^ z) * 0x94d049bb133111eb & M
        j = ((z >> sh) ^ z) % i
        a[i - 1], a[j] = a[j], a[i - 1]
    return bytes(a[:32])
def xs(s):
    s ^= (s << 13) & M; s ^= s >> 7; s ^= (s << 17) & M; return s
def old_decode(text, state=None, seed=None):
    if state is None:
        s = seed ^ 0x7dc3e0e3d42ed4d1
        state = xs(s or 0xf284e2cd1de162c9)
    rev = {c: i for i, c in enumerate(old_alphabet())}
    raw = bytearray(); acc = 0; nb = 0
    for ch in text:
        if ch == 0x2d: continue          # '-' separator every 55th char
        acc = (acc << 5) | rev[ch]; nb += 5
        if nb >= 8: nb -= 8; raw.append((acc >> nb) & 0xff); acc &= (1 << nb) - 1
    s = state
    for i in range(len(raw)):
        if i % 8 == 0:
            s = xs(s); k = ((s * (-0xd7b1d32e21e9d37 & M)) & M) ^ 0x3b8ecd7009002455
        raw[i] ^= (k >> ((i & 7) * 8)) & 0xff
    return bitlz(bytes(raw), 5, False, False, 0x10)

# ------------------------------------------------------------ build profiles
PROFILES = {
    # sha256 prefix: (codec, chunk table RVA, header chunks, header key, body key, key kind)
    "0e0596763d99": ("new", 0xb6e80, 2, 0xcacce6d4bf69fa01, 0x0e545383a0eaea30, "seed"),
    "f61de4d38d34": ("old", 0x6c0b8, 4, 0xaba2ed5ea4ba53b4, 0xe58ba5874d94a6c2, "state"),
}

def chunks(img, table):
    out = []; a = table
    while True:
        p, l = struct.unpack_from("<QQ", img, a)
        if not (0x180000000 < p < 0x180100000 and 0 < l < 0x100000): break
        out.append(img[p - 0x180000000:p - 0x180000000 + l]); a += 16
    return out

def unpack(path):
    data = open(path, "rb").read(); h = hashlib.sha256(data).hexdigest()
    prof = PROFILES.get(h[:12])
    if not prof: raise SystemExit("no profile for %s (only f61de4d3 and 0e059676 are known)" % h[:12])
    codec, table, nh, hk, bk, kind = prof
    img = pefile.PE(data=data).get_memory_mapped_image()
    ch = chunks(img, table)
    hdr_t, body_t = b"".join(ch[:nh]), b"".join(ch[nh:])
    if codec == "new":
        hdr, body = new_decode(hdr_t, hk), new_decode(body_t, bk)
    else:
        hdr, body = old_decode(hdr_t, state=hk), old_decode(body_t, state=bk)
    hdr = bytearray(hdr); e = struct.unpack_from("<I", hdr, 0x3c)[0]
    hdr[0:2] = b"MZ"; hdr[e:e + 4] = b"PE\0\0"
    return dict(sample=h, codec=codec, chunks=len(ch), header_chunks=nh,
                text_chars=sum(map(len, ch))), bytes(hdr) + body

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("sample"); ap.add_argument("-o")
    a = ap.parse_args()
    info, pe2 = unpack(a.sample)
    p = pefile.PE(data=pe2)
    info.update(stage2_sha256=hashlib.sha256(pe2).hexdigest(), stage2_size=len(pe2),
                stage2_timestamp=p.FILE_HEADER.TimeDateStamp)
    if a.o: open(a.o, "wb").write(pe2)
    import json; print(json.dumps(info, indent=1))
