# Warden Stealer independent research: provenance and analysis log

Purpose: a dated record of where every sample, fact and figure came from, so the work can be shown to be independent of any client engagement.

Rules followed throughout
- Public sources only. No client data, no client case files, no employer-licensed feeds or tools used.
- No case file in the project folder is opened for this research. The only exception is a final grep for overlap against the exclusion list, which is logged as such and adds nothing to the paper.
- Passive only. No logging in to, registering with, or sending requests to operator panels or C2. No purchase of the MaaS.
- Samples are opened read-only, statically. They are never executed.
- IOCs are defanged in all shared text. Confirmed and inferred facts are labelled.

Times are UTC.

| Time (UTC) | Step | Source or tool | Notes |
|---|---|---|---|
| 2026-12-02 14:31 | Topic scouting from public news and vendor blogs | Web search | Shortlist file Candidate_Campaigns_02Dec.md. Warden chosen 17:01. |
| 2026-12-02 17:10 | Cloud analysis box network allow-list extended | cloud analysis box | Added abuse.ch API hosts, GitHub, and public block explorers (mempool.space, blockstream.info, litecoinspace.org, blockcypher, toncenter, tonapi). |
| 2026-12-02 17:15 | MalwareBazaar and ThreatFox API return 401 without key | abuse.ch | Samples to be downloaded by the researcher from his personal account and uploaded. |
| 2026-12-02 17:25 | Ghidra built from public source | github.com/NationalSecurityAgency/ghidra (git clone, depth 1, Ghidra 12.3 DEV) | Release binaries not reachable from the box, so built from source. Tooling: OpenJDK 25 (Ubuntu), YARA 4.5.0, radare2 5.5.0, 7-Zip (Ubuntu packages). |
| 2026-12-02 17:30 | Prior-art review: Gen Threat Labs (8 Oct), SonicWall (6 Nov), securityonline, SOC Prime, Cyber Press (KrakenLabs, 24 Jul), Gridinsoft, BornCity, PCrisk | Public web pages | Summary kept in paper section "Prior work". KrakenLabs X post not readable (robots). |
| 2026-12-02 17:30 | Gen public IOC repo cloned | git clone github.com/gendigitalinc/ioc (HEAD b57947e, 27 Nov 2026), folder WardenStealer | 1,049 SHA-256, 256 C2 domains, example dynamic config warden_stealer_configuration.bin (SHA-256 f03cd4abb35d302c2249fe33d76d4e32d8428ea86e2ca28b6a3e5957a3103ef9). |
| 2026-12-02 17:40 | Dynamic config format reverse engineered from the public example | tools/warden_dyncfg_parse.py (own code) | Full parse: header, 8 flag bytes, 10 clipper addresses, 309 target entries, 3 registry targets. Layout inferred from bytes, labelled inferred. |
| 2026-12-02 17:45 | Ghidra 12.3 DEV built from source | Commit 30daeb956564273a7bc860c83258ba74d9ffd904, dist zip SHA-256 83a40ba1ce1e9b8847b011cbf1f92b2f99b3c54456faa421d3a0c335b8e997c1 | SymbolicSummaryZ3 extension and BSim PostgreSQL source left out (hosts not reachable); neither is used for this work. |
| 2026-12-02 17:50 | Clipper wallet snapshot | Public explorers: mempool.space (BTC), blockcypher (LTC), eth.blockscout.com (ETH), api.trongrid.io (TRON), api.mainnet-beta.solana.com (SOL), xrplcluster.com (XRP), api.koios.rest (ADA), toncenter/tonapi (TON) | Raw JSON saved in data/wallets_raw/. BCH not yet read (blockchair rate limit). XMR not observable. |
| 2026-12-02 17:55 | Passive infrastructure enrichment of 258 C2 domains | tools/infra_passive.py: dns.google DoH, rdap.org, crt.sh | Never contacts the domains. Raw JSON in data/infra/raw/. |
| 2026-12-02 17:55 | Hash cross-check | Gen samples.sha256 | SonicWall f61de4d3..., Threadlinqs 0e059676... and Gen's own early build 241df5a4... are NOT in Gen's 1,049 list. |
| 2026-12-02 18:00 | Detection rules written and tested | YARA 4.5.0 (match on Gen config, no hits on Linux /usr/bin), pySigma parse and Splunk conversion | rules/yara (1), rules/sigma (4). |
| 2026-12-02 18:09 | Draft paper built | pandoc + Playwright, Latin Modern | Reversing section pending samples. |
| 2026-12-02 18:10 | Certificate history (crt.sh), partial | crt.sh | 67 of 159 live or registered domains done before the cloud box restarted. |
| 2026-12-03 22:30 | Hash list check | Gen README vs samples.sha256 | 19 of the 20 hashes named in Gen's README are not in Gen's samples.sha256. Combined unique list = 1,071 hashes. |
| 2026-12-03 22:30 | Sample download script prepared for the researcher's own Kali VM | tools/mb_download.sh (MalwareBazaar API, personal Auth-Key) | Each zip kept encrypted in its own folder. download_log.csv records time, source and hashes. |
| 2026-12-04 10:26 to 10:31 | Priority sample download | Researcher's own Kali VM, tools/mb_download.sh, MalwareBazaar API with personal key (key never stored in project files) | 4 of 23 priority hashes found. Log: provenance/MalwareBazaar_download_log_04Dec.csv. |
| 2026-12-04 11:02 to 11:45 | Full-list sample download | Same script, all_hashes.txt (1,071 hashes) | 9 samples in total; 1,100 not found; 19 blank answers (network). |
| 2026-12-04 12:24 | Samples received | warden_samples_upload.zip (SHA-256 4ae9547d1c98308731461111dbf2f98a3002f8346404b360f1cfa5c628892e07) | Unpacked with password infected into an isolated folder on the cloud box. All 9 SHA-256 values match their folder names. Files set read-only. Never executed or emulated. |
| 2026-12-04 12:26 | Ghidra 12.2 public release installed | ghidra_12.2_PUBLIC_20261016.zip from the SourceForge mirror of the NSA GitHub releases (SHA-256 2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67), OpenJDK 25 | GitHub release downloads not reachable from the box. Headless import plus tools/ghidra/ExportDecomp.java (decompiler export only). |
| 2026-12-04 12:35 | Loader payload decoding reversed (format A) | Capstone disassembly of fdd903d0, own Python reimplementation | Shifted Base64-like decode plus LZSS; PE header stored separately with MZ and PE blanked. Stage-2 DLLs rebuilt as data only. |
| 2026-12-04 12:40 | crt.sh, BCH explorer, OTX and urlscan lookups attempted from a new cloud box | cloud analysis box | All refused by the box's network policy (HTTP 403 at the egress proxy). No data collected. Remaining crt.sh list saved as data/infra/crtsh_remaining.txt (95 domains, including earlier empty results). Script tools/passive_lookups_remaining.py written to finish the lookups from an allowed box or the researcher's Kali VM. |
| 2026-12-04 12:50 | Format B LZSS variant identified | 55cd3d36, a24930f4, dd1c3b2b | Different flag order and reference encoding. |
| 2026-12-04 12:55 | Stealer string pool decoded; C2 table and UUIDv7 build marker found | Ghidra decompiler output of the rebuilt DLLs, own code | C2 hosts XORed per host. ACRStealer-labelled 55cd3d36 shares build marker and C2s with 1c852cc5. |
| 2026-12-04 13:05 | Extractor written and run on all 9 samples | tools/warden_extract.py, own code | C2 hosts and marker from 7 of 9. Output data/reversing/. All 11 hosts are in Gen's published list. |
| 2026-12-04 13:10 | Binary YARA rules written and tested | rules/yara/warden_binary.yar, YARA 4.5.0 | 12 of 14 sample files match. Clean corpus: 111 Windows x64 PE files from public PyPI win_amd64 wheels (bcrypt, cryptography, grpcio, jiter, lxml, numpy, orjson, pillow, psutil, pydantic-core, pyinstaller, pywin32, rpds-py, ruff, tokenizers, uv, watchfiles), 0 hits. |
| 2026-12-04 13:15 | Paper Reversing section written; Word and PDF rebuilt | paper/build/build.sh | Key findings, method, detection, limitations and appendices updated. Restored and rebuilt at 13:40 after a shared-folder overwrite. |
| 2026-12-04 13:50 | Loader PDB names and version info checked on all 9 samples | pefile, own code | Randomised per build; no two samples share a name, company or version. Added to paper Stage 1 and memory section 16. |
| 2026-12-04 14:05 | Figures 5 to 7 added (loader decoder calls, decode-table builder, C2 record table) | Headless Ghidra and capstone output, Ghidra GUI decompiler excerpt from the researcher's session; rendered with Playwright | Paper rebuilt. |
| 2026-12-04 14:10 | jli.dll loader codec reimplemented (0e059676): alphabet shuffle, splitmix keystream, bit-level LZ; TLS+0x58 read from the .tls template | Ghidra decompiler output (FUN_18000217c, FUN_180002992), capstone, own code | Checked on loader strings (RtlAcquireSRWLockExclusive, RtlLeaveCriticalSection). Static only; Rhishav chose static over emulation at 14:07. |
| 2026-12-04 14:15 | 0e059676 stealer rebuilt | Chunk table in .data (202 chunks); seeds inverted from inlined alphabet parameters; tools/warden_jli_unpack.py | Stealer SHA-256 7a60e07e..., compiled 28 Nov 18:07:05. 446 strings decoded; C2 mikklon[.]info. |
| 2026-12-04 14:20 | f61de4d3 stealer rebuilt (older codec: base32, xorshift64) | Ghidra (FUN_18000352a, FUN_1800033cd), own code | Stealer SHA-256 a3782955..., compiled 19 Oct 14:30:01. 351 strings decoded; C2 svinger[.]club. Both hosts in Gen's list. |
| 2026-12-04 14:30 | Fourth YARA rule (codec constants), stage 2 zip, extractor data, paper and memory updated | YARA 4.5.0, clean corpus as before | 4 of 4 jli files match, 0 clean hits. Paper rebuilt, 18 pages. |
| 2026-12-04 13:42 | BCH clipper address read | api.haskoin.com (synced to block 980,255 at 13:42) | qpc9nvgmgtu3sht2ym52e7llk8v6rf48ls6kr473ep: 0 transactions, 0 balance. Blockchair refused (code 430, temporary IP block); fullstack.cash returned HTML. Raw JSON data/wallets_raw/bch_haskoin_*.json. |
| 2026-12-04 13:42 to 14:24 | crt.sh history finished for the remaining 95 domains; OTX and urlscan search for all 258 | crt.sh, otx.alienvault.com (indicator general), urlscan.io search API (no key, read-only). Run from a cloud environment that allows these hosts, using tools/passive_lookups_remaining.py split into three parallel parts (crt.sh with two workers and 5 retries) | No request to any C2 domain and no scan submitted. All 159 crt.sh domains now have a result. Every request logged in data/infra/lookup_run_log_crtsh.csv, _crtsh_rev.csv, _bch.csv, _otx_urlscan.csv (684 requests: 623 HTTP 200, 48 crt.sh 502s and 10 timeouts that were retried). |
| 2026-12-04 14:00 | Public label pivots for TRON and SOL counterparties | api.trongrid.io (account and getcontract), api.mainnet-beta.solana.com (getAccountInfo), web search | TJ4Kei... is a contract named "Bridgers" (SWFT Blockchain product); TXtEs6t2... is an unnamed contract. No public labels for the other addresses. Raw JSON data/wallets_raw/labels/. Tronscan tag API needs a key (401); Solscan and solana.fm not reachable. |
| 2026-12-04 14:29 | One-hop pivot on a lure page seen in public scans | urlscan.io search and OTX for private-installer[.]cc (read-only) | 110 public scans on 28 and 29 Nov, 97 of them via gerhodd[.]com subdomains. Raw JSON data/infra/raw/pivot_private-installer.cc.*.json. Page not visited. |
| 2026-12-04 14:35 | Summary CSV and paper section written | tools/build_passive_summary.py (own code, reads saved JSON only) | data/infra/c2_domains_certs_otx_urlscan.csv; paper/Section_Certificates_BCH_and_Public_Pivots.md (not merged into the paper source yet). |
| 2026-12-04 14:35 | jli.dll YARA rule tested against a genuine OpenJDK jli.dll; fifth rule for printable-blob loaders (covers dd1c3b2b) | jdk4py 25.0.5.1 win_amd64 wheel from PyPI (96 runtime binaries added to the clean corpus, now 335 files), YARA 4.5.0 | No clean hits. 8 of 9 samples matched; fea95380 dump remains a gap. |
| 2026-12-04 14:40 | Certificates, BCH and public-pivots section merged into the paper; TRON payee corrected to the Bridgers (SWFT) contract; Key finding 9 and lure domains added | paper/Section_Certificates_BCH_and_Public_Pivots.md (lookups session) | Paper rebuilt, 20 pages. |
| 2026-12-04 14:55 | C2 message wrapper read: type byte (2, or 3 in 55cd3d36), per-profile XOR byte, LZNT1 via RtlCompressBuffer with u32 length prefix, HTTP POST | Rebuilt stage 2 DLLs, capstone, references to decoded API-name strings | XOR byte 0x47 (fdd903d0), 0xf8 (74a28581), 0x50 (1c852cc5 and 55cd3d36). Other five builds not located. Listing L5 added; paper rebuilt. |
| 2026-12-04 15:20 to 15:45 | Real tool screenshots taken in the cloud container | Ghidra 12.2 GUI on Xvfb (projects for loader fdd903d0 and its stage 2), xterm runs of YARA 4.5.0, warden_extract.py, warden_jli_unpack.py, warden_c2_decode.py | Captures in figures/screens/, cropped only. Reconstructed code panels (old figures 5 to 7) moved to figures/superseded/. Nothing executed: Ghidra and the tools read the files statically. |
| 2026-12-04 15:40 | C2 traffic decoder written and self-tested | tools/warden_c2_decode.py; dissect.util LZNT1 decoder (PyPI) used only as an independent check | Round trip passes for all four known build profiles; blind key recovery correct. No real traffic available, so untested on captures. |
| 2026-12-04 15:45 | Extractor extended to the jli.dll builds and given a --table mode | tools/warden_extract.py now calls warden_jli_unpack.py | All nine samples in one run, about 90 s. |
| 2026-12-04 15:55 | Loader header timestamps found to be back-dated | pefile: COFF TimeDateStamp against debug directory TimeDateStamp, stage 2 PE time and UUIDv7 time | Five standard loaders: header 3 to 22 days earlier than the debug directory, which sits 8 to 10 s after the stage 2 compile. dd1c3b2b: both fields 25 days before its build marker. Sixth YARA rule (hunting) added: 5 of 5, 0 of 335 clean (36 relevant clean EXEs). Format A and B date ranges in the paper corrected. Build timeline figure added (tools/make_timeline.py). |
| 2026-12-04 16:00 | ATT&CK mapping table added to the paper | MITRE ATT&CK Enterprise (DLL side-loading under T1574.001) | Each row labelled code, strings, configuration or on-chain. |

## 4 Dec 2026, sample search (cloud)
- 15:35 UTC: cloud environment allow-list extended (abuse.ch APIs, Triage, Malpedia, vendor blogs). MalwareBazaar, ThreatFox and URLhaus APIs still answer 401 without a key; YARAify lookup and get_file work without a key.
- 15:40: public hash sources read: Cyberint blog "WardenStealer Malware: Turning AI Access into an Underground Commodity" (IOC sample dated 15 Nov 2026: 13 SHA-256, bjyunte[.]com/comp.exe, proklyod1211[.]com and 38 .tattoo domains), Malpedia win.warden_stealer (MalwareBazaar 2dda0c1d..., VenzoV GitHub deep dive of 0e059676...). Gen IOC repo unchanged since b57947e/08c0b6e.
- 15:45 to 16:30: 1,085 candidate hashes looked up on YARAify (41 present). Pivot on public YARAify rules VIGIA_WARDENStealer_{016370ac,054a1bab,28e714b9,8f4ac3a9,ba7b5083,12c9bcf3,77eeb848,94a64399}: 1,136 files, first seen 29 Oct to 4 Dec. 342 downloaded (all multi-rule hits, all lookup hits, 15 random 8f4ac3a9-only hits). Log: provenance/YARAify_download_log_04Dec.csv.
- 16:30 to 17:45: our YARA (rules/yara) and tools/warden_extract.py run statically on all 342. Results: data/new_samples_04Dec/.
| 2026-12-04 17:42 to 17:48 | Web screenshots of third-party pages for the paper | Playwright Chromium, 1400x900, deviceScaleFactor 2, wait for results then networkidle plus 4 s. No C2 domain visited | paper/figures/screens/: web_crtsh_systemformating.png (https://crt.sh/?q=systemformating[.]rest, 17:42:21 UTC, 7 certificates; an earlier try at 15:47 got a 502), web_crtsh_mikklon.png (https://crt.sh/?q=mikklon[.]info, 17:45:57 UTC, "None found"), web_urlscan_systemformating.png (https://urlscan.io/search/#domain%3Asystemformating.rest, 17:48:22 UTC, 0 results within urlscan's 30-day anonymous window), web_urlscan_private_installer.png (https://urlscan.io/search/#domain%3Aprivate-installer.cc, 15:54:12 UTC, 110 results). |
| 2026-12-04 17:55 | crt.sh and urlscan.io screenshots (taken in the separate passive-lookups environment) added to the paper | figures/screens/web_*.png, cropped copies *_crop.png | crt.sh systemformating[.]rest (7 certificates), crt.sh mikklon[.]info (none found), urlscan private-installer[.]cc (110 scans). urlscan systemformating[.]rest (0 results within the 30-day anonymous window) mentioned in a caption only. |
- 17:45 to 18:20: remaining 813 VIGIA_WARDENStealer_8f4ac3a9-only files downloaded from YARAify (1 no longer served). Total in samples_new: 1,155.
- 18:20 to 19:30: our YARA and the fixed tools/warden_extract.py (marker-in-same-table check) run statically on all 1,155. Summary rewritten: data/new_samples_04Dec/new_samples_summary.csv.

## Emulation of the late-2026 samples (4 Dec 2026, cloud, no network)
- 19:30 to 21:10 UTC: tools/emulation/warden_emu.py built and tested (Speakeasy 2.1.0 on Unicorn, run under `unshare -rn`, a network namespace with no interface). Hooks: tray window and explorer PID, any non-standard environment variable answered "1", PEB.ImageBaseAddress for the stand-in explorer, WriteProcessMemory capture and entry-point snapshot of the injected stealer, BCrypt SHA-256 via hashlib, WinHTTP recording. No sample was run natively; no network call left the emulator.
- 21:14 to 23:14 UTC: batch over 806 queued files (616 newer loaders, 191 stealer memory dumps), 4 in parallel. A container restart at about 21:14 killed the first launch; the relaunch stopped at the cloud runner's 2-hour limit with 512 files done. Results: data/new_samples_04Dec/emulation/ (one JSON per file), emulation_results.json (summary plus all results), emulation_c2_hosts.csv.
- Outcome: C2 hosts from 203 files (197 loaders, 6 dumps); 105 distinct hosts, all port 443, POST /, none in Gen's 256 or our 258. 135 loaders fault before any API call (124 are UPX-packed with the write flag removed from UPX sections; `upx -d` refuses them; a write-flag patch in a copy gets past the first fault but not through the stub). 132 never inject, 9 inject without a recoverable image, 33 run stage 2 without a WinHTTP call.
- Old C2 decoder (warden_c2_decode.py) rejects the new 322 to 345 byte bodies (bad length prefix); entropy 7.2 to 7.5 bits per byte. Scheme not identified.
- 23:20 to 23:25 UTC: terminal screenshots taken under Xvfb (figures/screens/term_emulate_loader_3f21.png, a live re-run of 3f21e245bfc1 in the namespace; term_emulation_tally.png). Figure 9 (figures/fig9_c2_rotation.png) from tools/make_c2_rotation.py.
- 23:40 UTC: paper updated (Method, Reversing intro, key finding 11, new section "Emulating the late-2026 loaders", ATT&CK T1480, Limitations, Appendix A and B) and rebuilt: 19 pages.

## Second emulation run, C2 encryption and review revisions (5 Dec 2026, cloud, no network)
- 02:26 to 03:06 UTC: remaining 295 queued files emulated (approved by the researcher at 02:25). 23 truncated memory dumps failed in relocation and IAT restore; warden_emu.py now pads dumps to SizeOfImage and bounds the IAT walk; rerun 03:10, all 807 have results. Final: 277 files with C2 hostnames (267 loaders, 10 dumps), 141 hostnames, none in the 258 published domains.
- 02:40 UTC: VenzoV "WardenStealer DeepDive" read via raw.githubusercontent.com (SHA-256 in data/prior_work/README.md; the copy is not redistributed). It already covers the 0e059676 build, the string codec, the check-in TLV message with LZNT1, and Gen's config layout (309 rules, 9 AI apps). Paper's related work and claims revised to match.
- 02:35 to 03:00 UTC: tools/emulation/warden_c2_keyprobe.py (LZNT1 via Python, logging every BCrypt SHA-256 input) on 276 stealers. Builds compiled from 7 Nov: nonce = SHA-256(K,0x4E,msg)[:16]; keystream block i = SHA-256(K,0x4B,nonce,u32 i); body = junk prefix, nonce, gap, (id8, LZNT1(msg), junk tail) XOR keystream. warden_c2_decode.py --v2 decodes 239 of 239 real emulated bodies with nonce verified. 37 builds (14 Oct to 7 Nov) use another scheme, not decoded. 81 key profiles (data/new_samples_04Dec/c2_key_profiles.*).
- AI strings: no AI app names or paths in eleven decoded string pools or in the 276 key-probe traces.
- 03:09 to 03:15 UTC: terminal screenshots retaken at 11 pt (term_emulate_loader_3f21, term_emulation_tally, term_c2_decode_late2026, term_c2_key_profiles); fig9 rebuilt.
- 03:20 UTC: paper revised (grouped key findings, prior-work table, config and YARA wording, C2 terminology, new section "The late-2026 C2 encryption", T1573.001, appendices) and rebuilt: 21 pages.

## Campaign clusters, second decoder and IOC release (5 Dec 2026, 03:45 to 04:20 UTC)
- Passive lookups (DNS, RDAP, crt.sh, OTX, urlscan, YARAify) refused from this environment; run separately in the passive-lookups environment (inputs in data/new_samples_04Dec/lookups_request/).
- tools/js/warden_c2_decode_v2.js written independently (Node.js). Python and JS decoders both recover the key-probe plaintext from the main-run bodies (compressed by Speakeasy's RtlCompressBuffer) for 239 of 239 builds and agree on all 239.
- data/new_samples_04Dec/campaigns.json: 81 profiles; 239 files have 220 import hashes, 189 icons, 218 version blocks; no import hash shared across profiles. 20 profiles (148 samples) had samples first seen 27 Nov to 3 Dec. P01: 73 samples, 24 hostnames, 10 Nov to 3 Dec.
- Clean corpus extended with 524 PE files from 16 more PyPI win_amd64 wheels (second clean directory); warden_binary.yar: 0 matches; 842 clean PE files in total, 38 of them x64 EXEs with a debug directory.
- Web search for setorderta[.]rest, trykow[.]cc, 22mardukcybernetics, malaga-city[.]club: no relevant results. None of the 141 in VenzoV's text.
- release/: warden_late2026_iocs.csv (defanged), warden_late2026_stix21.json (919 objects; OASIS stix2-validator: valid), README.md.
- Figures fig10_sample_flow.png and fig11_campaign_timeline.png (tools/make_campaign_figs.py).

### 2026-12-05 04:05 to 05:15 UTC: passive lookups on the 141 late-2026 hostnames and 277 samples (lookups session)
- tools/lookups_141_277.py in env "Warden research (passive lookups)": dns.google DoH (A, AAAA, NS), RDAP (rdap.org plus registry RDAP servers, added to the env allowlist with the researcher's approval), crt.sh, OTX, urlscan; YARAify lookup_hash, tria.ge public search pages, OTX file, urlscan hash. No request to any hostname; no MalwareBazaar, no keys.
- Output and per-request UTC log: data/new_samples_04Dec/lookups_request/results/ (README.md, CTI_FINDINGS.md). CentralNic RDAP (18 hosts) refused with 403; OTX passive DNS needs login.

## 5 December 2026, paper revision with the passive lookups (CTI layer)

- Read the passive-lookups results (`data/new_samples_04Dec/lookups_request/results/`, run 04:05 to 05:15 UTC in the passive-lookups environment; nothing sent to the hostnames).
- Checked the tria.ge HijackLoader label against our own files: 35 samples labelled (P01 28, P04 5, P14 1, P66 1); 35 of 35 runs execute a dropped file and 34 download a PE; none of the 35 submitted files contains Inno Setup, Delphi or HijackLoader markers. Conclusion: follow-on payload fetched at run time, not the Warden loader (inferred: download-and-run task from the C2). XMRig: 13 `.mom` samples, all download a PE, 1 contains an xmrig marker.
- New from our profile data: setorderta[.]rest is the only hostname of 15 key profiles, laperoter[.]rest is used by 8 (shared-gate pattern, as systemformating[.]rest in August). Overlap counts: 10 hostnames under two profiles, 6 under three, 1 under 8, 1 under 15. Earlier text said "18 under two profiles"; corrected.
- Paper: novelty wording changed to "no public source ties them to Warden; 23 appear unlabelled in LTNA-Australia OTX Botnet_C2 pulses"; new key finding 5; live status bullets; "Delivery and follow-on payloads" subsection; ATT&CK T1583.001, T1496, T1105 extended; limitations and Appendix B updated. Release README novelty line updated. Rebuilt: 24 pages, no em-dashes, no placeholders.

## 5 December 2026, pre-publication fixes (third external review)

- Clean corpus recounted by unique SHA-256 with new tools/clean_corpus_stats.py: first set 335 files = 318 PE = 206 unique (files extracted twice); second set 524 unique PE, 68 already in the first set; total 662 unique PE, 26 unique x64 EXEs with a debug directory. Earlier 842/335/36/38 counts were wrong (duplicates and non-PE). YARA: 0 matches on both sets.
- Nonce input confirmed from the key-probe trace: SHA-256(K, 0x4E, M) where M is the uncompressed TLV message, byte-identical to the RtlCompressBuffer input (307 bytes for build 3f21e245). Paper text states this.
- Decoder validation reworded: bodies produced by the emulated stealers, not captured traffic. 4-day median qualified as over the 121 hostnames with RDAP dates. "Customer" headings changed to "build profile".
- All 8 terminal screenshots re-captured with the prompt name set to kali@kali (cosmetic; the paper says so); YARA caption corrected to 21 hits in 8 of 9 samples.
- Reproducibility: every file named in the paper exists; release CSV and STIX agree (141 hostnames, 277 hashes, 81 keys); CSV gained key, id8, hostnames columns; STIX revalidated. Fresh venv (pefile 2024.8.26, capstone 5.0.9, speakeasy 2.1.0) reran parser (identical to saved), extractor, jli unpacker (same hashes), emulator, key probe and both decoders (byte-identical plaintext). REPRODUCE.md added.
- Citations: References section added (14 sources). Cyberint report of 15 Nov 2026 (Bleih) added to prior work: lists ClickFix delivery and 37 domains, none in our 141; proklyod1211[.]com resembles P66's proklayod names.
- Rebuilt: 25 pages.

## 5 December 2026, fourth review: corrections and redesign

- Corrections: key finding 1 now states the 1,155 / 807 / 328 / 20 selection; determinism scoped to one build (fixed key, 8-byte value, framing); DNS categories made exclusive (23 NOERROR = 14 with address + 9 without; 56 NXDOMAIN, of which all 39 registry holds; 62 SERVFAIL; total 141); RDAP months complete (103 Nov, 15 Oct, 1 Sep, 1 Dec 2026, 1 Dec 2012). Median recomputed from raw: 4 days using YARAify first sighting (49 within 3 days, 79 within 7), 3 days if tria.ge dates are included. P01 has seven gate words, not six. Sigma "few legitimate readers" now a hypothesis.
- New data/new_samples_04Dec/novelty_manifest.md: sources, retrieval times, normalisation, the 23 OTX matches; urlscan responses for all 141 contain no "Warden".
- Redesign: Inter/JetBrains Mono typography, navy cover with data-derived art (81 key profiles), one-page research brief with metric tiles and an observed/inferred/not-verified panel, evidence badges generated from the confirmed/inferred labels (build/post.py), single TLP marking in the footer, references list.
- New figures (tools/make_story_figs.py): fig12 chain, fig13 protocol, fig14 key-profile treemap and shared gates, fig15 infrastructure lifecycle, fig16 detection coverage, cover_art. Older figures restyled to the same palette; fig9 no longer uses a second y-axis.
- Rebuilt: 31 pages (cover + 30).

## 5 Dec 2026, 09:10 UTC: fifth review (figures, manifest, tables)
- novelty_manifest.md regenerated from raw OTX JSON by tools/make_novelty_manifest.py on an explicit 10-column schema; "from 1 November" now names the oldest pulse creation time (2026-11-01 14:49 UTC).
- Profile release checked against all saved bodies: every body of all 239 builds decodes with the released key; id8 and nonce offset match. Bodies kept in data/new_samples_04Dec/c2_bodies/.
- Figures 1, 10, 12, 13, 14, 15, 16 redrawn as hand-built SVG (tools/make_story_svgs.py, make_story_figs.py) in one editorial style: square marks, greys, one blue, one red accent, direct labels, source line.
- Interior tables enlarged to 9.3pt; terminal screenshots re-captured at 100 columns, 13pt. PDF rebuilt: 34 pages.

## 5 Dec 2026, 09:55 UTC: sixth review (release checks)
- Headline now "One key per build profile..."; cover subtitle "build profiles and possible campaign relationships"; "campaign" kept only where the reading is labelled inferred. Section renamed "Build profiles and possible campaigns".
- Chain figure stage 06 labelled "Seen in public sandbox reports (tria.ge); link to C2 inferred". Funnel: "348 not emulated" (20 analysed statically instead). Every data figure caption now states its evidence level.
- Limitations separate the two decoders: older format tested on synthetic round trips only; late-2026 decoder checked against 239 emulated bodies; neither on captured traffic.
- novelty manifest: tool now self-checks all 23 rows (10 cells, typed date/time cells) and also writes novelty_manifest_otx.csv.
- New tools/check_all_bodies.py: 239 builds, 287 bodies, 81 keys, all decode and match.
- Companion archive release/Warden_Stealer_companion.zip (SHA-256 09a1aeef5a3570ff2b89b548b11dff04b20e8173d5da3c55fbfae0ecea3dcdea; no samples, scanned: no PE/ELF content). Every Appendix B entry present. Rerun from the unzipped archive in a fresh venv: decoder self-test ALL PASS; all-keys check 239/239; Python and Node decoders byte-identical on 3f21e245 body_00; manifest, CSV and IOC release regenerate byte-identical (919 STIX, 499 rows, validator Valid); Gen config parse identical (309 targets, 10 clipper); clean corpus 662 / 26; YARA 0 hits on both clean sets.

## 5 Dec 2026, 10:30 UTC: seventh review (proofread, scope, reversing flow)
- Appendix B now states two levels of reproduction (saved artefacts vs full pipeline); Limitations adds that no other analyst has rerun the work.
- New fig17_unpack_flow.svg (Reversing section): loader stage 1 steps 01 to 05, stealer steps 06 to 09, evidence level per step.
- Proofread pages 12 to 32 at 75 dpi: fixed a broken italic run caused by VIGIA_WARDENStealer_* (now code); fig11 redrawn with larger labels and house colours.
- Companion archive rebuilt with these changes.

## 5 Dec 2026, 12:30 UTC: eighth review (loader diversity wording, STIX)
- Brief, lede, key finding 3 and chain figure no longer say every loader is unique: 239 files carry 220 distinct import hashes, 189 icons, 218 version-information blocks.
- Method "Terms" now defines file/sample, build (one decoded file; 239 files, not 239 distinct binaries) and build profile (81; a grouping, not proof of one customer).
- OASIS stix2-validator 3.3.2 on the final bundle (SHA-256 272d4eaa...b601): Valid, also with --strict.

## 5 Dec 2026, 13:20 to 14:10 UTC: ninth review (audit, independence, editorial)
- Brief: seven YARA rules (six binary, one configuration); "reconstructed, validated against emulated request bodies" replaces "decoded". Timeline: first public notice 24 July 2026 (seller claims, KrakenLabs); Gen's technical analysis 8 October.
- Decoder check scope stated: 287 of the 327 saved bodies (the 239 key-captured builds); the other 40 are not covered.
- Screenshot captions now state the evidence type (static code, static extraction, emulator output, synthetic test, rule test).
- Independence audit of paper, archive, IOC release, rules, log, PDF/DOCX metadata and screenshots: no client, employer or engagement content. Removed the employer's name from the log's ground rules, a home-directory path visible in the YARA screenshot (re-captured), hard-coded paths in the key probe, and workflow notes from this log. PDF metadata set to title and author only.
- strict stix2-validator output saved as release/stix2_validator_strict.txt.
- Editorial pass: long sentences in key findings and infrastructure sections split; filler removed; "customer" kept only as a labelled inference.
- 5 Dec 15:05 UTC: paper renamed "One Key, 239 Disguises" (Rhishav's choice); PDF/DOCX now paper/One_Key_239_Disguises.*; STIX identity renamed, bundle regenerated (919 objects) and strict-validated again.

## 5 Dec 2026, 15:30 to 16:10 UTC: tool screenshots, method flowchart, red boxes
- New terminal captures (prompt kali@kali, no home paths): both decoders compared (one body, then the first body of all 239 builds: 239 same; all-key check 239/0), STIX bundle by type (919) and stix2-validator 3.3.2 --strict Valid, sigma-cli 4.1.2 Splunk conversion of the four rules, passive lookup counts (new tools/lookups_brief.py, read from the saved results), TRON clipper totals from the saved TronGrid response (36 transfers, in 1,052.76, out 1,392.57 USDT; largest payee contract named Bridgers).
- Extractor screenshot re-captured: the old one showed a home-directory path.
- Red boxes on the key values of all 19 screenshots in the paper (tools/annotate_screens.py; tesseract word boxes for terminal captures, fixed rectangles for Ghidra and web pages). Unannotated captures kept in figures/screens/raw/.
- New fig18_method_flow.svg in the Method section. Paper, Medium version and companion archive rebuilt.
- 5 Dec 16:40 UTC: tables restyled to ruled research-journal tables (top, header and bottom rules; no filled header or zebra rows); brief tiles, evidence badges and the confidence box lose their tinted fills.
- 5 Dec 17:00 UTC: SVG figures redrawn in a technical schematic style (mono labels, // titles, dot-and-line flows, byte-strip config layout); no numbered box grids, accent bars or tracked capitals.
- 5 Dec 17:15 UTC: brief page: number tiles replaced by a ruled monospace at-a-glance list; evidence badges now plain [observed]/[inferred] tags; headings in sentence case.
- 5 Dec 17:30 UTC: YARA counts reconciled with the saved scan (screenshot): Encoded_Payload and Backdated_Header match 5 of the 6 format A/B loaders (all but dd1c3b2b, C++ host); Printable_Blob 6 of 6. Key finding 7 and the back-dating section reworded to match; stale clean-set counts (335/36) in two YARA rule meta fields updated to 662/26.
- 5 Dec 17:35 UTC: DNS Sigma rule described as covering the 258 published domains, with the attribution left to the publishers (paper table and rule description/title).

## Pre-publication audit of the companion repository (7 Dec 2026)
- Scanned for secrets, personal data, executables, large files, non-defanged C2 names and third-party content. No secrets, no PE or ELF files, no personal data beyond the author name.
- The full copy of the VenzoV report was removed (third-party work); data/prior_work/README.md now gives its URL, the date read and the SHA-256 of the copy used. Paper reference 4 and Appendix B updated.
- paper/Section_Certificates_BCH_and_Public_Pivots.md removed: an old draft already merged into the paper source on 4 Dec (entry 14:40 above).
- C2 and lure names in this log and in tool comments defanged. Data files, the STIX bundle and the Sigma rule keep plain names because tools read them.
