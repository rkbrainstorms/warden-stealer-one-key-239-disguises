# Emulated C2 request bodies

One folder per sample (SHA-256), holding every POST body the stealer produced in the main emulation run (`body_NN.bin`, in call order). These are emulator output, not captured network traffic. The 287 bodies of the 239 builds with a key in `../c2_key_profiles.csv` all decode with `python3 -I tools/warden_c2_decode.py BODY --v2 KEY` (checked 5 December 2026: every body, nonce verified, 8-byte value and nonce offset as recorded).

Scope: 327 bodies in total. The 40 bodies outside the 239 key-captured builds (older-scheme builds and one failed key probe) are not covered by the all-key check.
