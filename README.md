# One Key, 239 Disguises: Warden Stealer companion files

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24917012.svg)](https://doi.org/10.5281/zenodo.24917012)

Companion files for the independent research paper **"One Key, 239 Disguises: How Warden Stealer's C2 encryption links its constantly changing builds"** (Rhishav, December 2026, TLP:CLEAR). The paper is in [`paper/One_Key_239_Disguises.pdf`](paper/One_Key_239_Disguises.pdf). A web version is on [Medium](https://medium.com/@rhishav.kanjilal14/one-key-239-disguises-d374eba653e9).

**No malware samples are included.** Samples are listed by SHA-256 in `samples_list/` and `data/new_samples_04Dec/`; fetch them from public sources and never run them natively.

## Contents

| Folder | What it holds |
|---|---|
| `paper/` | The paper (PDF, DOCX, Markdown source and build files) |
| `tools/` | Configuration parser, static extractor, jli.dll unpacker, both late-2026 C2 decoders (Python and Node.js), emulation harness, key probe, figure and release builders |
| `rules/` | Seven YARA rules (six binary, one configuration) and four Sigma rules |
| `release/` | Community IOC release: 141 hostnames, 277 hashes and 81 key profiles as defanged CSV and a STIX 2.1 bundle (strict-mode validator output included) |
| `data/` | Emulation results, key profiles, the 327 emulated C2 request bodies, passive-lookup results, wallet explorer responses, reversing outputs |
| `figures/` | All figures; `figures/screens/raw/` holds the unannotated screenshots |
| `provenance/` | Dated research log |
| `REPRODUCE.md` | Exact commands, versions and expected output for every step |

## Quick check (no samples needed)

```
python3 -I tools/warden_c2_decode.py --selftest   # ALL PASS
python3 -I tools/check_all_bodies.py              # 239 builds, 287 bodies, 81 keys: 239 decode and match, 0 fail
```

## Handling

Files meant for tools keep C2 hostnames live (not defanged): the raw JSON responses under `data/`, the domain lists and CSVs under `data/infra/` and `data/new_samples_04Dec/`, the emulation output, the STIX bundle and the Sigma DNS rule. Do not visit them. The paper, the log and the other prose files defang them. No malware samples are included; samples are identified by SHA-256 only. All lookups were passive; no C2 hostname was contacted.

## Citation

Please cite the archived release: Rhishav (2026). *One Key, 239 Disguises: How Warden Stealer's C2 encryption links its constantly changing builds (companion files)*, version 1.0.1. Zenodo. https://doi.org/10.5281/zenodo.24917012

## Licence

Code in `tools/`: MIT (see `LICENSE`). Paper, figures, rules, data and IOC release: CC BY 4.0 (see `LICENSE-CONTENT`).

## Citation

See `CITATION.cff`.
