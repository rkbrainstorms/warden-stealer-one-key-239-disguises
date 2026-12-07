# Listings for the Reversing section (static, from the samples; addresses are virtual addresses)

## L1. Loader fdd903d0: decoder calls for the three blobs (len in r8d, shift key in r9b)
```
140006803  mov      rax, qword ptr [rip + 0x73f76]
14000680a  lea      rdx, [rip + 0x683a3]
140006811  lea      rsi, [rsp + 0x1c8]
140006819  mov      r8d, 0x174
14000681f  mov      rcx, rsi
140006822  mov      r9b, 0x7e
140006825  call     rax
140006827  mov      rax, qword ptr [rip + 0x73fa2]
14000682e  lea      rdi, [rsp + 0x228]
140006836  mov      edx, 0x5cf00
14000683b  mov      rcx, rdi
14000683e  call     rax
140006840  mov      rax, qword ptr [rip + 0x73f39]
140006847  lea      rdx, [rip + 0x1437f]
14000684e  lea      rcx, [rsp + 0x198]
140006856  mov      r8d, 0x536b8
14000685c  mov      r9b, 0x11
```

## L2. Loader fdd903d0: decode-table builder (table[alphabet[i]] = (i - key) & 0x3f)
```
14000268d  neg      bl
14000268f  movzx    eax, bl
140002692  lea      r13, [rip - 0x59]
140002699  lea      rcx, [rip + 0x6c9d3]
1400026a0  mov      r8, qword ptr [rip + 0x79981]
...
1400026ec  lea      r8, [rdx + 1]
1400026f0  movzx    r9d, byte ptr [rdx + rcx]
1400026f5  add      edx, eax
1400026f7  and      dl, 0x3f
1400026fa  mov      byte ptr [rsp + r9 + 0x88], dl
140002702  mov      rdx, r8
140002705  jmp      0x1400026a0
```

## L3. Stage 2 of 1c852cc5: C2 table, 24-byte records {xor_key u64, ptr u64, len u64}
```
05b7d0  ed 00 00 00 00 00 00 00 d5 ad 05 80 01 00 00 00 10 00 00 00 00 00 00 00  key=ed ptr=18005add5 len=16  raw=868c8184829dc09a88898cc3..  ->  kaliop-weda[.]club
05b7e8  9f 00 00 00 00 00 00 00 8a b3 05 80 01 00 00 00 10 00 00 00 00 00 00 00  key=9f ptr=18005b38a len=16  raw=fdf0edf6ecb2e9f3fef8feb1..  ->  boris-vlaga[.]club
05b800  01 00 00 00 00 00 00 00 f7 b6 05 80 01 00 00 00 11 00 00 00 00 00 00 00  key=01 ptr=18005b6f7 len=17  raw=6d686d782c7169686d687172..  ->  lily-philips[.]club
05b818  2f 00 00 00 00 00 00 00 2d 97 05 80 01 00 00 00 14 00 00 00 00 00 00 00  key=2f ptr=18005972d len=20  raw=5c565c5b4a4249405d424e5b..  ->  systemformating[.]rest
```

## L4. Stage 2 of 1c852cc5: build marker record (UUIDv7, XOR key 0xbd)
```
05c9b8  bd 00 00 00 00 00 00 00 b8 5c 05 80 01 00 00 00 24 00 00 00 00 00 00 00 ['0xbd', '0x180055cb8', '0x24']
```

## L5. Stage 2 of fdd903d0: C2 message wrapper (type byte 2, XOR 0x47, then LZNT1 with a u32 length prefix)
```
180045822  mov      rcx, r14
180045825  mov      dl, 2                      ; type byte, pushed before the data
180045827  call     0x1800228c0
...
180045849  mov      cl, byte ptr [rbx + rax]   ; loop over the data
18004584c  xor      cl, 0x47                   ; per-profile XOR byte
18004584f  mov      byte ptr [r14 + r15], cl
...
180045a4d  mov      cx, 2                      ; COMPRESSION_FORMAT_LZNT1
180045a51  call     rsi                        ; RtlGetCompressionWorkSpaceSize
...
180045b0c  mov      dword ptr [rsp + 0x28], 0x1000   ; chunk size 4 KB
180045b14  mov      cx, 2
180045b18  mov      rdx, r14                   ; type byte + XORed data
180045b1b  mov      r8d, r15d
180045b1e  call     qword ptr [rsp + 0x118]    ; RtlCompressBuffer, output at buffer + 4
...
180045bc5  mov      dword ptr [r12], r15d      ; uncompressed length in front
```
Other builds: 74a28581 `xor cl, 0xf8` at 0x180020f5e; 1c852cc5 `xor cl, 0x50` at 0x1800286ef; 55cd3d36 `xor cl, 0x50` at 0x1800396c9 with type byte 3 (`mov dl, 3` at 0x180039386). Reply decoding loops: 1c852cc5 0x180039f89, 55cd3d36 0x1800589dc (`xor dl, 0x50`), 74a28581 0x180010128 (`xor cl, 0xf8`).
