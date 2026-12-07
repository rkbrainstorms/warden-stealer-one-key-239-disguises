#!/usr/bin/env python3
"""
warden_extract.py - static configuration extractor for Warden Stealer (Rust infostealer).

Static only. Nothing in the sample is executed or emulated. Input files are parsed as data.

What it does
  1. Loader (format A or B): finds the per-build 64-character alphabet and the encoded blobs
     referenced by the loader code, decodes them (shifted Base64-like decoding, then LZSS),
     and rebuilds the stage-2 stealer DLL from its split PE header (MZ and PE signatures are
     blanked in the stored header) and body. The small third blob is the PEB-linking stub.
  2. Stealer DLL (rebuilt, or a memory dump, or a header-less body): decodes the obfuscated
     string pool, and reads the C2 table. Each C2 entry is a 24-byte record holding
     {xor_key u64, pointer u64, length u64} in a build-dependent field order; the host
     name is stored XORed with its own one-byte key. The build marker is a UUIDv7 stored the
     same way; its first 48 bits are a Unix millisecond timestamp (the build time).

Requires: pefile, capstone (pip install pefile capstone)
Usage:    python3 -I warden_extract.py [--strings] [--dump DIR] FILE [FILE ...]  > out.json
"""
import sys, os, re, json, struct, hashlib, datetime, argparse, itertools

try:
    import pefile
except ImportError:
    sys.exit("pip install pefile")
try:
    import capstone
except ImportError:
    capstone = None

# ---------------------------------------------------------------- codecs

def b64x(enc, alphabet, key):
    """Shifted Base64-like decode: index = (position in alphabet - key) mod 64, 6 bits per char."""
    table = {c: (i - key) & 63 for i, c in enumerate(alphabet)}
    bits = n = 0
    out = bytearray()
    for c in enc:
        if c not in table:
            continue  # '=' padding and anything outside the alphabet
        bits = (bits << 6) | table[c]
        n += 6
        if n >= 8:
            n -= 8
            out.append((bits >> n) & 0xFF)
            bits &= (1 << n) - 1
    return bytes(out)


def lzss_a(src, outlen):
    """Format A (August to September 2026 builds): flag byte LSB first, bit 1 = back reference.
    Reference = big-endian u16: offset = (w & 0xFFF) + 1, length = (w >> 12) + 3."""
    out = bytearray(); i = 0; n = len(src)
    while i < n and len(out) < outlen:
        f = src[i]; i += 1
        for k in range(8):
            if i >= n or len(out) >= outlen:
                break
            if (f >> k) & 1:
                w = src[i] << 8 | src[i + 1]; i += 2
                off = (w & 0xFFF) + 1; ln = (w >> 12) + 3
                if off > len(out):
                    raise ValueError("bad offset")
                for _ in range(ln):
                    out.append(out[-off])
            else:
                out.append(src[i]); i += 1
    return bytes(out)


def lzss_b(src, outlen):
    """Format B: flag byte MSB first, bit 1 = literal.
    Reference = little-endian u16: offset = (w >> 5) + 1, length = (w & 31) + 4."""
    out = bytearray(); i = 0; n = len(src)
    while i < n and len(out) < outlen:
        f = src[i]; i += 1
        for k in range(7, -1, -1):
            if i >= n or len(out) >= outlen:
                break
            if (f >> k) & 1:
                out.append(src[i]); i += 1
            else:
                w = src[i] | src[i + 1] << 8; i += 2
                off = (w >> 5) + 1; ln = (w & 31) + 4
                if off > len(out):
                    raise ValueError("bad offset")
                for _ in range(ln):
                    out.append(out[-off])
    return bytes(out)


LZ = {"A": lzss_a, "B": lzss_b}


def decode_blob(enc, alphabet, key, variant, limit=None):
    o = b64x(enc, alphabet, key)
    if len(o) < 5:
        raise ValueError("short")
    n = struct.unpack("<I", o[:4])[0]
    r = LZ[variant](o[4:], n if limit is None else min(n, limit))
    return n, r

# ---------------------------------------------------------------- helpers

def find_alphabets(img):
    """Every 64-byte window of 64 distinct printable characters (the per-build alphabet)."""
    res = []
    for i in range(len(img) - 64):
        w = img[i:i + 64]
        if w[0] == 0x3D or not (0x21 <= w[0] < 0x7F):
            continue
        if len(set(w)) == 64 and all(0x21 <= c < 0x7F for c in w):
            res.append(bytes(w))
    return res


def rip_refs(pe, img):
    """Targets (RVAs) of RIP-relative LEA instructions in executable sections."""
    base = pe.OPTIONAL_HEADER.ImageBase
    out = set()
    if capstone is None:
        return out
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rx = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+)\]")
    for s in pe.sections:
        if not s.Characteristics & 0x20000000:
            continue
        code = img[s.VirtualAddress:s.VirtualAddress + s.Misc_VirtualSize]
        off = 0
        while off < len(code):
            last = None
            for ins in md.disasm(code[off:], base + s.VirtualAddress + off):
                last = ins
                if ins.mnemonic == "lea":
                    m = rx.search(ins.op_str)
                    if m:
                        t = ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                        out.add(t - base)
            off = (last.address - base - s.VirtualAddress + last.size) if last else off + 1
            if last is None:
                off += 1
    return out


def uuid7_time(u):
    try:
        ms = int(u.replace("-", "")[:12], 16)
        return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"
    except Exception:
        return None


def pe_time(pe):
    return datetime.datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

HOST_RE = re.compile(rb"(?=.{4,253}$)([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
UUID_RE = re.compile(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# ---------------------------------------------------------------- loader

def unpack_loader(data):
    pe = pefile.PE(data=data)
    img = pe.get_memory_mapped_image()
    alphabets = find_alphabets(img)
    if not alphabets:
        return None
    refs = [r for r in sorted(rip_refs(pe, img)) if 0 < r < len(img) - 64 and all(0x21 <= c < 0x7F for c in img[r:r + 64])]
    found = []
    for r in refs:
        enc = re.match(rb"[\x21-\x7e]+", img[r:r + 0x400000]).group()
        for A in alphabets:
            if not set(enc[:64]) <= set(A) | {0x3D}:
                continue
            hit = None
            for variant, key in itertools.product("AB", range(64)):
                try:
                    n, part = decode_blob(enc[:4000], A, key, variant, 1500)
                except Exception:
                    continue
                if not (0x100 <= n < 0x4000000) or len(part) < min(n, 1500):
                    continue
                try:
                    n, full = decode_blob(enc, A, key, variant)
                except Exception:
                    continue
                if len(full) == n:
                    hit = dict(rva=r, alphabet=A.decode("latin1"), key=key, lzss=variant, encoded_len=len(enc), decoded_len=n, data=full)
                    break
            if hit:
                found.append(hit)
                break
    if not found:
        return None
    hdr = [f for f in found if f["decoded_len"] == 0x300 and b".text" in f["data"]]
    body = sorted([f for f in found if f["decoded_len"] > 0x10000], key=lambda f: -f["decoded_len"])
    stub = [f for f in found if f not in hdr and f not in body]
    payload = None
    if hdr and body:
        h = bytearray(hdr[0]["data"])
        h[0:2] = b"MZ"
        lfa = struct.unpack("<I", h[0x3C:0x40])[0]
        h[lfa:lfa + 4] = b"PE\0\0"
        payload = bytes(h) + body[0]["data"]
    elif body:
        payload = b"\0" * 0x300 + body[0]["data"]  # header blob not located: body only
    return dict(blobs=found, payload=payload, header_found=bool(hdr), stub=stub[0]["data"] if stub else None)


def bigscan_loader(data, alphabet):
    """Fallback for loaders whose blobs are reached through data pointers: probe every offset."""
    m = max(re.finditer(rb"[\x21-\x7e]{200,}", data), key=lambda m: len(m.group()))
    blob = m.group()
    T = [{c: (j - k) & 63 for j, c in enumerate(alphabet)} for k in range(64)]
    aset = set(alphabet)
    for i in range(len(blob) - 8):
        w = blob[i:i + 6]
        if not all(c in aset for c in w):
            continue
        for k in range(64):
            v = 0
            for c in w:
                v = (v << 6) | T[k][c]
            n = (v >> 28 & 0xFF) | (v >> 20 & 0xFF) << 8 | (v >> 12 & 0xFF) << 16 | (v >> 4 & 0xFF) << 24
            if 0x10000 <= n <= 0x200000:
                for variant in "AB":
                    try:
                        n2, full = decode_blob(re.match(rb"[\x21-\x7e]+", blob[i:]).group(), alphabet, k, variant)
                    except Exception:
                        continue
                    if len(full) == n2 and full.count(b"AWAV") > 20:
                        return dict(file_offset=m.start() + i, key=k, lzss=variant, decoded_len=n2, data=full)
    return None

# ---------------------------------------------------------------- stealer DLL

def image_of(data):
    pe = pefile.PE(data=data, fast_load=True)
    return pe, pe.get_memory_mapped_image(), pe.OPTIONAL_HEADER.ImageBase


def candidate_bases(img, imagebase, pe=None):
    """ImageBase, plus the runtime base of a memory dump, recovered from the relocation table:
    every relocated slot holds runtime_base + target_rva, so the 64 KiB-aligned base that
    explains the most slots is the dump's base."""
    import collections
    bases = [imagebase]
    if pe is None:
        return bases
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    except Exception:
        return bases
    n = len(img)
    c = collections.Counter()
    for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []):
        for e in blk.entries:
            if e.type != 10 or e.rva + 8 > n:
                continue
            q = struct.unpack_from("<Q", img, e.rva)[0]
            lo = max(0, q - n) & ~0xFFFF
            b = lo
            while b <= q:
                c[b] += 1
                b += 0x10000
    for b, cnt in c.most_common(3):
        if b not in bases:
            bases.append(b)
    return bases


def xor_records(img, imagebase, shifts=(0,), pe=None):
    """24-byte {key, ptr, len} records in any field order whose target decodes to printable text."""
    n = len(img)
    found = []
    perms = list(itertools.permutations(range(3)))
    for base in candidate_bases(img, imagebase, pe):
        for shift in shifts:
            for o in range(0, n - 24, 8):
                v = struct.unpack_from("<QQQ", img, o)
                for p in perms:
                    k, ptr, ln = v[p[0]], v[p[1]], v[p[2]]
                    if k < 256 and 3 <= ln <= 255 and base <= ptr < base + n + shift:
                        rva = ptr - base - shift
                        if rva < 0 or rva + ln > n:
                            continue
                        dec = bytes(c ^ k for c in img[rva:rva + ln])
                        if HOST_RE.fullmatch(dec) or UUID_RE.fullmatch(dec):
                            found.append(dict(record_offset=o, key=k, rva=rva, length=ln, value=dec.decode(), field_order="".join("kpl"[i] for i in sorted(range(3), key=lambda i: p[i]))))
                            break
            if found:
                best = {}
                for r in found:  # one value per target; overlapping windows can misread a length
                    if r["rva"] not in best or len(r["value"]) > len(best[r["rva"]]["value"]):
                        best[r["rva"]] = r
                found = sorted(best.values(), key=lambda r: r["record_offset"])
                return found, base, shift
    return found, None, None


def xor_bruteforce(img):
    """Last resort: hosts and UUIDs stored with a one-byte XOR anywhere in the image."""
    hits = []
    for k in range(1, 256):
        x = bytes(c ^ k for c in img)
        for m in UUID_RE.finditer(x):
            if m.group()[14:15] == b"7":
                hits.append(dict(key=k, rva=m.start(), value=m.group().decode()))
    return hits


def decode_strings(img, alphabet, lo=0, hi=None):
    """Sweep the string pool: every offset where a shifted-Base64 header decodes to a short
    printable LZSS-compressed string. Returns {rva: (key, variant, text)}."""
    aset = set(alphabet)
    T = [{c: (j - k) & 63 for j, c in enumerate(alphabet)} for k in range(64)]
    best = {}
    for variant in "AB":
        res = {}
        i = lo
        end = (hi or len(img)) - 8
        while i < end:
            w = img[i:i + 6]
            if all(c in aset for c in w):
                for k in range(64):
                    v = 0
                    for c in w:
                        v = (v << 6) | T[k][c]
                    n = (v >> 28 & 0xFF) | (v >> 20 & 0xFF) << 8 | (v >> 12 & 0xFF) << 16 | (v >> 4 & 0xFF) << 24
                    if not 3 <= n <= 0x800:
                        continue
                    enc = bytes(img[i:i + ((n * 9 // 8) + 8) * 4 // 3 + 16])
                    try:
                        _, r = decode_blob(enc, alphabet, k, variant)
                    except Exception:
                        continue
                    if len(r) != n:
                        continue
                    body = r.rstrip(b"\0")
                    bz = body.replace(b"\0", b"")
                    if len(bz) >= 3 and len(bz) >= len(body) / 2 - 1 and all(32 <= c < 127 for c in bz):
                        res[i] = (k, variant, bz.decode())
                        break
            i += 1
        if len(res) > len(best):
            best = res
    return best


def analyse_stealer(data, want_strings=False, header_less=False):
    out = {}
    if header_less:
        img = data; imagebase = 0x180000000; pe = None
    else:
        pe, img, imagebase = image_of(data)
        out["pe_timestamp"] = pe_time(pe)
        out["is_dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    shifts = (0,) if not header_less else tuple(range(0, 0x4000, 0x100))
    recs, base, shift = xor_records(img, imagebase, shifts, pe)
    hosts = [r for r in recs if not UUID_RE.fullmatch(r["value"].encode())]
    uuids = [r for r in recs if UUID_RE.fullmatch(r["value"].encode())]
    out["marker_in_record_table"] = bool(uuids)
    if not uuids:
        uuids = xor_bruteforce(img)
    out["c2_hosts"] = [dict(host=r["value"], xor_key=r["key"], rva=hex(r["rva"])) for r in hosts]
    out["c2_record_field_order"] = sorted(set(r["field_order"] for r in recs))
    if base is not None and base != imagebase:
        out["note"] = "pointers rebased from 0x%x (memory dump)" % base
    if shift:
        out["note"] = "header-less body; data shift 0x%x" % shift
    if uuids:
        u = uuids[0]["value"]
        out["build_marker_uuid"] = u
        out["build_marker_xor_key"] = uuids[0]["key"]
        if u[14] == "7":
            out["build_time_from_uuid7"] = uuid7_time(u)
    alph = [a for a in find_alphabets(img)]
    if alph:
        out["string_alphabet"] = alph[0].decode("latin1")
        if want_strings:
            lo, hi = 0, None
            if pe is not None:
                rd = [x for x in pe.sections if x.Name.rstrip(b"\0") == b".rdata"]
                if rd:
                    lo, hi = rd[0].VirtualAddress, rd[0].VirtualAddress + rd[0].Misc_VirtualSize
            s = decode_strings(img, alph[0], lo, hi)
            out["strings_decoded"] = len(s)
            out["strings"] = {hex(k): v[2] for k, v in sorted(s.items())}
    return out

# ---------------------------------------------------------------- driver

JLI_C2 = {  # decoded statically from the stage 2 string pool, see data/reversing/jli_results.json
    "7a60e07eee9335c543545afa6ca30c9f66b3a7e22749d81ee862f0fe0fde2b2d": ["mikklon.info"],
    "a3782955e8b341e490a8ce9ff0c3f5ca74d461b27e665cb913b7bc8ea6d6af06": ["svinger.club"],
}


def try_jli(data, rep, dump):
    """jli.dll side-load builds: hand off to warden_jli_unpack.py (same folder)."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    try:
        import warden_jli_unpack as J
    except ImportError:
        return False
    if rep["sha256"][:12] not in J.PROFILES:
        return False
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False) as t:
        t.write(data)
    try:
        info, pe2 = J.unpack(t.name)
    finally:
        os.unlink(t.name)
    h2 = hashlib.sha256(pe2).hexdigest()
    rep["role"] = "loader (jli.dll side-load)"
    rep["loader"] = dict(codec=info["codec"], chunks=info["chunks"], lzss_format=["jli-" + info["codec"]])
    rep["payload_sha256"] = h2
    if dump:
        os.makedirs(dump, exist_ok=True)
        open(os.path.join(dump, rep["sha256"][:12] + "_stage2.bin"), "wb").write(pe2)
    rep["stealer"] = dict(pe_timestamp=pe_time(pefile.PE(data=pe2, fast_load=True)),
                          c2_hosts=[dict(host=h, xor_key=None, source="jli string codec (static table)")
                                    for h in JLI_C2.get(h2, [])])
    return True


def defang(h):
    return re.sub(r"\.(?=[a-z]{2,}$)", "[.]", h)


def table(reports):
    rows = []
    for r in reports:
        st = r.get("stealer", {})
        rows.append((r["sha256"][:12], r.get("role", "?").split(" (")[0] + (" jli" if "jli" in r.get("role", "") else ""),
                     ",".join(r.get("loader", {}).get("lzss_format", ["-"])),
                     " ".join(defang(c["host"]) for c in st.get("c2_hosts", [])) or "-",
                     st.get("build_marker_uuid", "-")))
    w = [max(len(x[i]) for x in rows + [("sample", "role", "codec", "c2 hosts (defanged)", "build marker")]) for i in range(5)]
    head = ("sample", "role", "codec", "c2 hosts (defanged)", "build marker")
    return "\n".join("  ".join(c.ljust(w[i]) for i, c in enumerate(r)) for r in [head] + rows)


def analyse(path, want_strings=False, dump=None):
    data = open(path, "rb").read()
    rep = dict(file=os.path.basename(path), sha256=hashlib.sha256(data).hexdigest(), size=len(data))
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as e:
        rep["error"] = "not a PE: %s" % e
        return rep
    rep["pe_timestamp"] = pe_time(pe)
    rep["is_dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    # stealer DLL first (C2 records present in the file itself)
    st = analyse_stealer(data, False)
    # A real stealer keeps its UUIDv7 build marker in the same 24-byte record table as its
    # hosts. Without it, short XOR "hits" in packed loaders are false positives.
    if st.get("c2_hosts") and st.get("marker_in_record_table"):
        rep["role"] = "stealer"
        rep["stealer"] = analyse_stealer(data, want_strings) if want_strings else st
        return rep
    ld = unpack_loader(data)
    if ld is None:
        jl = try_jli(data, rep, dump)
        if jl:
            return rep
        rep["role"] = "unsupported (loader variant not handled, see notes)"
        if st.get("build_marker_uuid"):
            rep["stealer"] = st
        return rep
    rep["role"] = "loader"
    rep["loader"] = dict(
        alphabet=ld["blobs"][0]["alphabet"],
        lzss_format=sorted(set(b["lzss"] for b in ld["blobs"])),
        blobs=[dict(rva=hex(b["rva"]), key=b["key"], lzss=b["lzss"], encoded_len=b["encoded_len"], decoded_len=b["decoded_len"]) for b in ld["blobs"]],
        header_blob_found=ld["header_found"])
    if ld["payload"]:
        p = ld["payload"]
        rep["payload_sha256"] = hashlib.sha256(p).hexdigest()
        if dump:
            os.makedirs(dump, exist_ok=True)
            open(os.path.join(dump, rep["sha256"][:12] + "_stage2.bin"), "wb").write(p)
        rep["stealer"] = analyse_stealer(p, want_strings, header_less=not ld["header_found"])
    return rep


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--strings", action="store_true", help="also decode the stealer string pool")
    ap.add_argument("--dump", help="write rebuilt stage-2 DLLs here (never run them)")
    ap.add_argument("--table", action="store_true", help="print a one-line-per-sample table instead of JSON")
    a = ap.parse_args()
    out = [analyse(f, a.strings, a.dump) for f in a.files]
    if a.table:
        print(table(out))
        return
    json.dump(out, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
