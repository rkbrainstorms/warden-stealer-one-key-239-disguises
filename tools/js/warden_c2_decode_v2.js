#!/usr/bin/env node
// Independent second implementation of the late-2026 Warden C2 body decoder (Node.js, no shared code
// with tools/warden_c2_decode.py). Usage: node warden_c2_decode_v2.js BODY.bin KEY_HEX [OUT.bin]
// Layout search: nonce position p, ciphertext start c >= p+16. Keystream block i = SHA-256(K|0x4B|nonce|u32le i).
// Plaintext = id8 | LZNT1 stream | junk. Accept when SHA-256(K|0x4E|message)[0:16] == nonce.
'use strict';
const fs = require('fs'), crypto = require('crypto');
const sha = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts)).digest();

function lznt1(buf) {                       // returns {out, used} or null; stops at a bad header after >=1 chunk
  const out = []; let i = 0;
  while (i + 2 <= buf.length) {
    const h = buf.readUInt16LE(i);
    if (h === 0) { i += 2; break; }
    const len = (h & 0x0fff) + 1;
    if ((h & 0x7000) !== 0x3000 || i + 2 + len > buf.length) { if (out.length) break; return null; }
    const chunk = buf.subarray(i + 2, i + 2 + len), start = out.length;
    if (!(h & 0x8000)) { for (const b of chunk) out.push(b); }
    else {
      let j = 0;
      while (j < chunk.length) {
        const flags = chunk[j++];
        for (let bit = 0; bit < 8 && j < chunk.length; bit++) {
          if (((flags >> bit) & 1) === 0) { out.push(chunk[j++]); continue; }
          if (j + 2 > chunk.length) return out.length ? { out: Buffer.from(out), used: i } : null;
          const tok = chunk[j] | (chunk[j + 1] << 8); j += 2;
          let pos = out.length - start - 1, lenBits = 12;
          for (let p = pos; p >= 0x10; p >>= 1) lenBits--;
          const length = (tok & ((1 << lenBits) - 1)) + 3, off = (tok >> lenBits) + 1;
          if (off > out.length - start) return null;
          for (let k = 0; k < length; k++) out.push(out[out.length - off]);
        }
      }
    }
    i += 2 + len;
  }
  return out.length ? { out: Buffer.from(out), used: i } : null;
}

function decode(body, K) {
  for (let p = 0; p + 16 <= body.length && p < 64; p++) {
    const nonce = body.subarray(p, p + 16);
    const blocks = []; for (let i = 0; i * 32 < body.length; i++) { const c = Buffer.alloc(4); c.writeUInt32LE(i); blocks.push(sha(K, Buffer.from([0x4b]), nonce, c)); }
    const ks = Buffer.concat(blocks);
    for (let c = p + 16; c < p + 40 && c < body.length; c++) {
      const pt = Buffer.from(body.subarray(c).map((b, i) => b ^ ks[i]));
      // the junk tail may parse as extra chunks: verify the nonce after each chunk boundary
      let r; try { r = lznt1(pt.subarray(8)); } catch (e) { r = null; }
      if (!r) continue;
      for (let n = 1; n <= 64; n++) {
        let rr; try { rr = lznt1Limit(pt.subarray(8), n); } catch (e) { break; }
        if (!rr) break;
        if (sha(K, Buffer.from([0x4e]), rr.out).subarray(0, 16).equals(nonce))
          return { nonce_offset: p, ciphertext_offset: c, id8: pt.subarray(0, 8).toString('hex'), message: rr.out };
        if (rr.end) break;
      }
    }
  }
  return null;
}
function lznt1Limit(buf, n) {             // first n chunks only
  let i = 0, cnt = 0, parts = [];
  while (cnt < n && i + 2 <= buf.length) {
    const h = buf.readUInt16LE(i), len = (h & 0x0fff) + 1;
    if (h === 0 || (h & 0x7000) !== 0x3000 || i + 2 + len > buf.length) return cnt ? { out: Buffer.concat(parts), end: true } : null;
    const r = lznt1(Buffer.concat([buf.subarray(i, i + 2 + len), Buffer.alloc(2)]));
    if (!r) return cnt ? { out: Buffer.concat(parts), end: true } : null;
    parts.push(r.out); i += 2 + len; cnt++;
  }
  return { out: Buffer.concat(parts), end: cnt < n };
}

if (require.main === module) {
  const [, , bodyPath, keyHex, outPath] = process.argv;
  const r = decode(fs.readFileSync(bodyPath), Buffer.from(keyHex, 'hex'));
  if (!r) { console.error('no layout verified'); process.exit(1); }
  console.error(`nonce at ${r.nonce_offset}, ciphertext at ${r.ciphertext_offset}, id8 ${r.id8}, ${r.message.length} bytes (nonce verified)`);
  if (outPath) fs.writeFileSync(outPath, r.message); else process.stdout.write(r.message);
}
module.exports = { decode };
