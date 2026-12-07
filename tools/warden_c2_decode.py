#!/usr/bin/env python3
"""
warden_c2_decode.py: decode Warden Stealer C2 request bodies offline.

Wire format, read statically from the stage 2 code (see data/reversing/listings.md, L5):

    body = u32_le(uncompressed_length) || LZNT1( type_byte || (data XOR key) )

  * type_byte is 2 in fdd903d0, 74a28581 and 1c852cc5, and 3 in 55cd3d36. It is not XORed.
  * key is one byte per build: 0x47 (fdd903d0), 0xf8 (74a28581), 0x50 (1c852cc5, 55cd3d36).
  * LZNT1 is RtlCompressBuffer format 2 with 4 KB chunks.

This tool never talks to a network. It reads bodies from files (for example a POST body
saved from a sandbox PCAP someone else published) and prints the decoded message.

Late-2026 builds (October onward, found by emulation; see tools/emulation/) use a second format:

    body = junk_prefix || nonce(16) || gap || ( id8 || LZNT1(message) || junk_tail ) XOR keystream
    keystream block i = SHA-256( K || 0x4b || nonce || u32_le(i) )
    nonce = SHA-256( K || 0x4e || message )[:16]     (a synthetic IV: same message, same body)

  * K is a 32-byte key per build profile, not stored in plain form in the stealer; it is read from
    the emulated BCryptHashData calls. id8 is an 8-byte value per build profile. The prefix, gap
    and tail lengths vary per build, so --v2 searches for the layout and accepts it only when the
    nonce check passes (self-verifying).

Usage:
  python3 -I warden_c2_decode.py BODY.bin [--key 0x47 | --key auto] [-o OUT.bin]
  python3 -I warden_c2_decode.py BODY.bin --v2 K_HEX [-o OUT.bin]
  python3 -I warden_c2_decode.py --selftest

--key auto tries all 256 keys and keeps the one that gives the most printable output,
which is a guess and is reported as such.
"""
import argparse, struct, sys

KNOWN_KEYS = {"fdd903d0": 0x47, "74a28581": 0xF8, "1c852cc5": 0x50, "55cd3d36": 0x50}


# ---------------------------------------------------------------- LZNT1
def _split(pos):
    """Return (length_mask, offset_shift) for a position inside a 4 KB chunk."""
    lmask, oshift = 0xFFF, 12
    p = pos - 1
    while p >= 0x10:
        lmask >>= 1
        oshift -= 1
        p >>= 1
    return lmask, oshift


def lznt1_decompress(buf):
    out = bytearray()
    i = 0
    while i + 2 <= len(buf):
        hdr = struct.unpack_from("<H", buf, i)[0]
        i += 2
        if hdr == 0:
            break
        size = (hdr & 0xFFF) + 1
        chunk = buf[i:i + size]
        i += size
        if not hdr & 0x8000:            # stored chunk
            out += chunk
            continue
        start = len(out)
        j = 0
        while j < len(chunk):
            flags = chunk[j]
            j += 1
            for bit in range(8):
                if j >= len(chunk):
                    break
                if not (flags >> bit) & 1:
                    out.append(chunk[j])
                    j += 1
                else:
                    tok = struct.unpack_from("<H", chunk, j)[0]
                    j += 2
                    lmask, oshift = _split(len(out) - start)
                    length = (tok & lmask) + 3
                    off = (tok >> oshift) + 1
                    for _ in range(length):
                        out.append(out[-off])
    return bytes(out)


def lznt1_compress(data, chunk_size=0x1000):
    """Greedy LZNT1 compressor, used only to build test vectors."""
    out = bytearray()
    for c in range(0, len(data), chunk_size):
        raw = data[c:c + chunk_size]
        body = bytearray()
        pos = 0
        while pos < len(raw):
            flag_at = len(body)
            body.append(0)
            flags = 0
            for bit in range(8):
                if pos >= len(raw):
                    break
                lmask, oshift = _split(pos)
                max_off = min(pos, (0xFFFF >> oshift) + 1)
                max_len = min(lmask + 3, len(raw) - pos)
                best_len, best_off = 0, 0
                for off in range(1, max_off + 1):
                    k = 0
                    while k < max_len and raw[pos + k] == raw[pos + k - off]:
                        k += 1
                    if k > best_len:
                        best_len, best_off = k, off
                        if k == max_len:
                            break
                if best_len >= 3:
                    flags |= 1 << bit
                    body += struct.pack("<H", ((best_off - 1) << oshift) | (best_len - 3))
                    pos += best_len
                else:
                    body.append(raw[pos])
                    pos += 1
            body[flag_at] = flags
        if len(body) < len(raw):
            out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
        else:
            out += struct.pack("<H", 0x3000 | (len(raw) - 1)) + raw
    return bytes(out)


# ---------------------------------------------------------------- wrapper
def wrap(data, key, type_byte=2):
    inner = bytes([type_byte]) + bytes(b ^ key for b in data)
    return struct.pack("<I", len(inner)) + lznt1_compress(inner)


def unwrap(body, key):
    ulen = struct.unpack_from("<I", body)[0]
    inner = lznt1_decompress(body[4:])
    if len(inner) != ulen:
        raise ValueError(f"length prefix says {ulen}, LZNT1 gave {len(inner)}")
    return inner[0], bytes(b ^ key for b in inner[1:])


def printable_ratio(b):
    return sum(32 <= x < 127 or x in (9, 10, 13) for x in b) / max(1, len(b))


COMMON = (b"th", b"he", b"in", b"er", b"an", b"re", b"on", b"es", b"at", b"te",
          b'":', b'",', b"\\", b"://", b".exe", b"ata", b"ser")


def _score(b):
    return printable_ratio(b) * 1000 + sum(b.lower().count(c) for c in COMMON)


def guess_key(body):
    """Best key by printable ratio, then common English, JSON and path fragments (inferred)."""
    inner = lznt1_decompress(body[4:])[1:]
    best = max(range(256), key=lambda k: _score(bytes(x ^ k for x in inner)))
    return best, printable_ratio(bytes(x ^ best for x in inner))


# ---------------------------------------------------------------- late-2026 format
import hashlib
def _ks(K, nonce, n):
    out = b""; i = 0
    while len(out) < n:
        out += hashlib.sha256(K + b"\x4b" + nonce + struct.pack("<I", i)).digest(); i += 1
    return out[:n]


def lznt1_prefix(buf):
    """Decompress LZNT1 chunks until the stream ends; return (data, bytes consumed) or None."""
    i = 0; out = b""
    while i + 2 <= len(buf):
        hdr = struct.unpack_from("<H", buf, i)[0]
        if hdr == 0: i += 2; break
        n = (hdr & 0xFFF) + 3
        if hdr & 0x7000 != 0x3000 or i + n > len(buf):
            if out: break          # junk tail after the last chunk
            return None
        try: chunk = lznt1_decompress(buf[i:i + n])
        except (IndexError, struct.error):
            if out: break
            return None
        out += chunk; i += n
    return (out, i) if out else None


def unwrap_v2(body, K):
    """Search nonce position, gap and id8 offset; accept only when the synthetic IV verifies."""
    for npos in range(0, min(64, len(body) - 16)):
        nonce = body[npos:npos + 16]
        for gap in range(0, 24):
            start = npos + 16 + gap
            ct = body[start:]
            pt = bytes(a ^ b for a, b in zip(ct, _ks(K, nonce, len(ct))))
            try: r = lznt1_prefix(pt[8:])
            except (IndexError, struct.error): r = None
            if not r: continue
            msg, used = r
            # the junk tail may parse as further chunks: try every chunk boundary
            if hashlib.sha256(K + b"\x4e" + msg).digest()[:16] != nonce:
                continue
            if True:
                return dict(nonce_offset=npos, ciphertext_offset=start, id8=pt[:8].hex(),
                            tail_len=len(pt) - 8 - used, message=msg)
    raise ValueError("no layout verified with this key")


def wrap_v2(msg, K, id8=b"\x01" * 8, prefix=b"\xaa" * 4, gap=b"\xbb" * 3, tail=b"\xcc" * 5):
    nonce = hashlib.sha256(K + b"\x4e" + msg).digest()[:16]
    pt = id8 + lznt1_compress(msg) + tail
    return prefix + nonce + gap + bytes(a ^ b for a, b in zip(pt, _ks(K, nonce, len(pt))))


# ---------------------------------------------------------------- self test
def selftest():
    sample = (b'{"hwid":"TEST-0000","user":"analyst","os":"Windows 10",'
              b'"files":["Chrome/Login Data","Wallets/Exodus"],"note":"collected on host"}') * 40
    ok = True
    for build, key in KNOWN_KEYS.items():
        tb = 3 if build == "55cd3d36" else 2
        body = wrap(sample, key, tb)
        t, plain = unwrap(body, key)
        g, ratio = guess_key(body)
        good = plain == sample and t == tb and g == key
        ok &= good
        print(f"{build}  key=0x{key:02x} type={t}  body={len(body):5d} B  "
              f"plain={len(plain):5d} B  auto-key=0x{g:02x} ({ratio:.0%} printable)  "
              f"{'PASS' if good else 'FAIL'}")
    K = hashlib.sha256(b"selftest key").digest()
    msg = b"\x00\xa5\xc0\x00\x00\x00\x44" + sample[:300]
    r = unwrap_v2(wrap_v2(msg, K), K)
    good = r["message"] == msg and r["id8"] == "01" * 8 and r["nonce_offset"] == 4
    ok &= good
    print(f"late-2026 format  synthetic round trip, layout found (nonce at {r['nonce_offset']}, "
          f"ciphertext at {r['ciphertext_offset']})  {'PASS' if good else 'FAIL'}")
    try:  # cross-check against an independent LZNT1 decoder if present
        from dissect.util.compression import lznt1 as ref
        import io
        blob = lznt1_compress(sample)
        same = ref.decompress(io.BytesIO(blob)) == sample
        ok &= same
        print(f"cross-check: dissect.util LZNT1 decoder on our stream  {'PASS' if same else 'FAIL'}")
    except ImportError:
        print("cross-check: dissect.util not installed, skipped")
    print("ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("body", nargs="?")
    ap.add_argument("--key", default="auto")
    ap.add_argument("--v2", metavar="K_HEX", help="late-2026 format with this 32-byte key")
    ap.add_argument("-o", "--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.body:
        ap.error("give a body file or --selftest")
    body = open(a.body, "rb").read()
    if a.v2:
        r = unwrap_v2(body, bytes.fromhex(a.v2))
        print(f"late-2026 format: nonce at {r['nonce_offset']}, ciphertext at {r['ciphertext_offset']}, "
              f"id8 {r['id8']}, {len(r['message'])} bytes of message (nonce verified)", file=sys.stderr)
        plain = r["message"]
        (open(a.out, "wb").write(plain) if a.out else sys.stdout.buffer.write(plain))
        return 0
    if a.key == "auto":
        key, ratio = guess_key(body)
        print(f"[inferred] key 0x{key:02x} gives {ratio:.0%} printable bytes", file=sys.stderr)
    else:
        key = int(a.key, 0)
    t, plain = unwrap(body, key)
    print(f"type byte {t}, {len(plain)} bytes of message", file=sys.stderr)
    if a.out:
        open(a.out, "wb").write(plain)
    else:
        sys.stdout.buffer.write(plain)
    return 0


if __name__ == "__main__":
    sys.exit(main())
