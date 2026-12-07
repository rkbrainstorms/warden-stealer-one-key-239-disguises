# Reproducing the results

**From the companion archive alone** (no samples needed): the configuration parser, the old-format decoder self-test, the late-2026 decoder and the second decoder on any saved body, the all-keys check, the novelty manifest and the IOC release. The extractor, unpacker, emulation and key-probe steps need the samples, fetched by SHA-256. The clean-corpus and YARA steps need the PyPI wheels rebuilt as described below.

Checked on 5 December 2026 in a fresh Python virtual environment (Python 3.13, Linux). Every command below was run from that environment and gave the results in the paper. Samples are not included: fetch them by SHA-256 from public sources (Appendix A, `data/new_samples_04Dec/`). Never run a sample natively.

## Environment

```
python3 -m venv v
v/bin/pip install pefile==2024.8.26 capstone==5.0.9           # static tools
v/bin/pip install speakeasy-emulator==2.1.0                    # emulation only (pulls unicorn 2.1.4)
v/bin/pip install dissect.util                                 # optional: LZNT1 cross-check in the decoder self-test
# also: Node.js 22 (second decoder), YARA 4.5.0 (rules), sigma-cli 4.1.2 (Sigma conversion), jq and tesseract (screenshots only)
```

Always pass `-I` to Python when a sample directory is involved, so nothing is imported from it.

## Commands and expected results

| Step | Command | Expected |
|---|---|---|
| Configuration parser | `v/bin/python -I tools/warden_dyncfg_parse.py warden_stealer_configuration.bin` (from Gen's IOC repository, branch master, SHA-256 f03cd4ab...) | 309 targets, 10 clipper addresses, 3 registry targets; identical to `data/gen_example_config_parsed.json` |
| Static extractor | `v/bin/python -I tools/warden_extract.py --table SAMPLES/*.bin` | C2 hostnames and build markers for 7 of 9 samples, jli.dll builds via the unpacker (paper table) |
| jli.dll unpacker | `v/bin/python -I tools/warden_jli_unpack.py 0e0596763d99*.bin -o out.bin` | stage 2 SHA-256 7a60e07e... (f61de4d3: a3782955...) |
| Old-format decoder | `v/bin/python -I tools/warden_c2_decode.py --selftest` | ALL PASS (synthetic round trips) |
| Emulation | `unshare -rn v/bin/python -I tools/emulation/warden_emu.py LOADER OUTDIR` | e.g. 3f21e245...: gate word `carbines`, stage 2 e73bc998..., three `.website` hostnames, bodies `body_NN.bin` |
| Key probe | `unshare -rn v/bin/python -I tools/emulation/warden_c2_keyprobe.py OUTDIR/stage2.bin KPDIR` | `hashes.json` (key, nonce inputs) and `lznt1_in_00.bin` (plaintext before compression) |
| Late-2026 decoder | `v/bin/python -I tools/warden_c2_decode.py KPDIR/body_00.bin --v2 KEY -o msg.bin` (or any `data/new_samples_04Dec/c2_bodies/SHA/body_NN.bin` with that build's key from `c2_key_profiles.json`) | "nonce verified"; `msg.bin` byte-identical to `lznt1_in_00.bin` |
| Second decoder | `node tools/js/warden_c2_decode_v2.js KPDIR/body_00.bin KEY msg2.bin` | same layout, `msg2.bin` byte-identical |
| Clean corpus count | `v/bin/python -I tools/clean_corpus_stats.py CLEAN1 CLEAN2` | 662 unique PE files, 26 x64 EXEs with a debug directory |
| YARA false-positive check | `yara -w -r rules/yara/warden_binary.yar DIR` per clean directory | 0 matches |
| All-key check | `v/bin/python -I tools/check_all_bodies.py` | 239 builds, 287 bodies, 81 keys: 239 builds decode and match, 0 fail. Scope: the 287 saved bodies of the 239 key-captured builds. The archive holds 327 bodies; the other 40 belong to builds with no captured key and are not covered by this result |
| Both decoders on every build | the loop in `figures/screens/term_decoders_compared.png` (Python and Node decoders on `body_00.bin` of each of the 239 key-captured builds, then `cmp`) | 239 same |
| Sigma conversion | `pip install sigma-cli==4.1.2 pysigma-backend-splunk`, then `sigma convert -t splunk --without-pipeline rules/sigma/RULE.yml` | one Splunk query per rule, no errors |
| Passive lookup counts | `v/bin/python -I tools/lookups_brief.py` | 141 hostnames: SERVFAIL 62, NXDOMAIN 56, NOERROR 23; RDAP creation date for 121; crt.sh 7; OTX 23. 277 samples: 201 with a tria.ge report |
| Screenshot boxes | `python3 tools/annotate_screens.py` (needs tesseract) | rewrites `figures/screens/*.png` from `figures/screens/raw/` |
| Novelty manifest | `v/bin/python -I tools/make_novelty_manifest.py` | 23 rows, earliest 2026-11-01 14:49; `novelty_manifest.md` and `novelty_manifest_otx.csv` unchanged |
| IOC release | `v/bin/python -I tools/make_ioc_release.py` | 919 STIX objects, 499 CSV rows; `stix2_validator` 3.3.2 (`pip install stix2-validator==3.3.2`) reports Valid, also with `--strict` (saved output: `release/stix2_validator_strict.txt`) |

The keys of all 81 build profiles are in `data/new_samples_04Dec/c2_key_profiles.csv` and in the release CSV. The clean corpus is the Windows binaries from public PyPI `win_amd64` wheels listed in the research log; rebuild it by downloading those wheels and unzipping them.
