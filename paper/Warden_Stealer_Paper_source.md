---
title: "One Key, 239 Disguises"
subtitle: "How Warden Stealer's C2 encryption links its constantly changing builds"
author: "Rhishav, independent threat research"
date: "December 2026"
tlp: "TLP:CLEAR"
---

<section class="brief">
<div class="kicker">// research brief</div>
<h1 class="brief-title">One key per build profile: what 807 emulated Warden Stealer files reveal about its operating model</h1>
<p class="lede">Warden Stealer is a Rust infostealer sold as a service, first reported publicly in July 2026 and known for stealing AI agent credentials. Its late-2026 loaders are heavily diversified from file to file, and their C2 hostnames change within days. This paper emulates 807 public samples with no network, reconstructs the C2 encryption they use from about 7 November (validated against emulated request bodies), and shows that one value stays fixed across a build profile: its 32-byte C2 key. Grouping by that key turns 239 unrelated-looking files into 81 build profiles. The profiles point to possible campaign relationships and to shared gates; public sandbox reports record follow-on payloads after some of them.</p>
<div class="glance">
<div><b>807</b>late-2026 files emulated with no network; nothing run natively</div>
<div><b>141</b>C2 hostnames recovered; none tied to Warden by any public source checked</div>
<div><b>81</b>build keys group 239 decoded builds; two independent decoders agree on all 239</div>
<div><b>4 days</b>median from domain registration to first sample; 14 of 141 still resolved on 5 Dec</div>
</div>

<div class="brief-grid">
<div>
<h3>What is new</h3>
<ul>
<li><b>The late-2026 C2 encryption, reconstructed:</b> validated against emulated request bodies, not captured traffic. A SHA-256 keystream with a synthetic nonce and a key per build profile, with an offline decoder and the 81 keys released.</li>
<li><b>Key profiles as a fingerprint:</b> the 239 decoded files carry 220 distinct import hashes, 189 distinct icons and 218 distinct version-information blocks, yet the decoded C2 key groups them into 81 build profiles and stays fixed while hostnames rotate. P01 alone spans 73 samples and 24 hostnames.</li>
<li><b>Shared gates:</b> setorderta[.]rest is the only hostname of 15 different keys.</li>
<li><b>Run gates and follow-on payloads:</b> 26 loaders exit unless a word-named environment variable is set; public sandbox reports record HijackLoader and XMRig after the stealer runs (link to the Warden C2 inferred).</li>
<li><b>Released:</b> extractor, unpackers, two decoders, emulation harness, seven YARA rules (six binary, one configuration), four Sigma rules, and a STIX 2.1 bundle of 141 hostnames, 277 hashes and 81 key profiles.</li>
</ul>
</div>
<div class="conf">
<h3>How sure</h3>
<p><span class="ev ev-c">Observed</span> Hostnames, keys, layouts and gates seen in emulation; the 239 decodes; DNS and RDAP state on 5 Dec.</p>
<p><span class="ev ev-i">Inferred</span> That a key is one customer; that shared hostnames are seller-run gates; that the C2 pushed the follow-on payloads.</p>
<p><span class="ev ev-n">Not verified</span> Real C2 traffic (none captured); whether each hostname ever served C2; production false-positive rates of the rules.</p>
<p class="small">Prior work by Gen Threat Labs, VenzoV, SonicWall and Cyberint is compared item by item in <i>Background and prior work</i>.</p>
</div>
</div>
<figure class="chain"><img src="../figures/fig12_chain.svg" alt="The late-2026 Warden chain"><figcaption>The late-2026 Warden chain at a glance. Stages 01 to 05 are observed or from public reports; stage 06 is seen in public sandbox reports and its link to the Warden C2 is inferred (figure)</figcaption></figure>
</section>

# Key findings

The findings fall into five groups. The first group is new in this paper; the comparison with earlier public work is in *Background and prior work*.

**Late-2026 builds: new results from emulation**

1. **141 C2 hostnames that no public source ties to Warden.** From 1,155 public late-2026 files, 807 plausible Warden loaders (616) and stealer memory dumps (191) were emulated with no network. 328 files had nothing tying them to Warden and were left out; 20 were decoded statically. 277 emulated files gave up their C2 hostnames: 141 names, in samples first seen between 29 October and 3 December 2026. None is in Gen's list, the two later public lists or any Warden-labelled feed checked. 23 appear, with no family name, in one automated OTX "Botnet_C2" feed whose oldest matching pulse was created on 1 November 2026. These are hostnames recovered from samples, not servers shown to be live. They are released with the keys as CSV and STIX 2.1. *(Confirmed from emulated WinHTTP calls; nothing was contacted.)*
2. **The late-2026 C2 encryption, reconstructed.** From about 7 November the stealer compresses each message with LZNT1 and encrypts it with a keystream built from SHA-256 (key, a tag byte, a 16-byte nonce and a block counter). The nonce is a SHA-256 of the key and the uncompressed message. Within one build (fixed key, 8-byte profile value and framing), the same message always yields the same body; a different key or framing yields a different body. Junk bytes of a length fixed per build surround the ciphertext, so the layout shifts from build to build. VenzoV saw LZNT1 followed by an unnamed encryption; this paper names the scheme, recovers the 32-byte key of each build by emulation and releases an offline decoder. Against the bodies the emulated stealers produced, it recovered the exact pre-compression message for all 239 builds tested. A second decoder, written separately in another language, gave the same 239 results. Neither was run on captured network traffic. *(Confirmed in emulation; no real traffic was available.)*
3. **The key groups builds into profiles.** The 239 decodable builds share 81 keys. Builds with one key also carry one 8-byte value inside every message and rotate through related hostnames: one key covers 73 samples and 24 hostnames such as 22mardukcybernetics\[.\]website and 22abraxasnetwork\[.\]website from 10 November to 3 December. The key is a build-profile fingerprint that survives hostname changes. The loaders, by contrast, are heavily diversified: the 239 files contain 220 distinct import hashes, 189 distinct icons and 218 distinct version-information blocks. 20 profiles were still producing new samples in the week before collection. *(Grouping confirmed; that a profile is one customer or campaign is inferred.)*
4. **A run gate keyed on an environment variable.** 26 loaders exit at once unless an environment variable named with an ordinary English word (`carbines`, `celandine`, `marathons`, and so on) is set. The word changes with every build, even under one key. A sandbox that runs the loader alone sees nothing. *(Confirmed in emulation.)*

5. **Throwaway gates, shared gates and bundled payloads.** Passive lookups on 5 December show three things. The hostnames are registered a median of 4 days before the first sample that names them (121 of 141 have an RDAP creation date). They sit behind Cloudflare. Few get a certificate in CT logs (7 of 141). Only 14 still resolved to an address that day. Two hostnames are shared far more widely than one build profile would explain: setorderta\[.\]rest is the only hostname of 15 different key profiles and laperoter\[.\]rest is used by 8, as systemformating\[.\]rest was in the August builds. Public sandbox reports show the largest build profile downloading a HijackLoader installer chain, and the `.mom` profiles an XMRig miner, after the stealer runs; neither is inside the Warden files. Public sandboxes label 1 of 201 of these samples as Warden. *(Lookups and overlaps confirmed; shared seller gates and follow-on payloads pushed by the C2 are inferred.)*

**How the loaders and the stealer are built**

6. **The stealer's static C2 list and build marker can be read without running it.** In nine public samples, the loader stores the stealer DLL as text in a per-build alphabet, compressed with one of two LZSS formats, with the PE header split off and its signatures blanked. Once rebuilt, the DLL lists one to four C2 hostnames, each XORed with its own byte, and a version 7 UUID whose timestamp matches the build time to within seconds. A static extractor released with this paper recovers both from seven of the nine samples. A second static unpacker rebuilds the stealer from the two jli.dll sideload loaders and confirms their C2 hostnames, svinger\[.\]club (October build) and mikklon\[.\]info (November build). In these builds, C2 messages are a type byte plus data XORed with one constant byte per build profile, then LZNT1-compressed. A decoder is released; for this format it was validated on synthetic round trips only, because no capture of real traffic was available. *(Wrapper confirmed from the code.)*
7. **Loader compile times are forged.** In five of the six format A and B loaders, the PE header is back-dated by 3 to 22 whole days, to a time before the stealer inside it was even compiled, while the debug directory keeps the real link time, 8 to 10 seconds after the stealer. In the sixth (dd1c3b2b, a C++ host) both fields were moved back 25 days. Header-based dating puts these builds up to three weeks too early, and the mismatch is a usable hunting signal. *(Confirmed from the headers; deliberate forging inferred.)*
8. **A sample labelled ACRStealer is Warden, and one C2 hostname recurs across build profiles.** The ACRStealer-labelled sample carries the same build marker and the same four C2 hostnames as a WARDENStealer sample. systemformating\[.\]rest sits at the end of the C2 list in three different build profiles. *(Confirmed. That it is a seller-run shared gate is inferred.)*

**What it steals, and where the money went**

9. **The configuration structure is reconstructed and parser-validated.** VenzoV described the layout of Gen's example configuration on 1 December 2026. This paper releases a parser that consumes every byte of the file: a 16-byte header, 8 feature flags, 10 clipper addresses, 309 target entries and 3 registry targets. The meanings of the header, the flags and the kind values are still inferred. *(Structure confirmed by the parser; field meanings partly inferred.)*
10. **AI targeting lives only in the server's configuration.** Gen named four AI tools (Claude, Codex, Grok, Cursor). Gen's example configuration targets nine, as VenzoV also listed: Claude Desktop, Claude Code, Codex CLI, Gemini CLI, Cursor, Windsurf, ChatGPT Desktop, OpenCode and Aider. It also targets 21 cloud, DevOps and package-registry credential stores. Grok is not in this configuration. None of the decoded string pools of eleven builds, from August to November, contains an AI app name or path, so a sample alone never shows whether a build targets AI tools. *(Confirmed from the file and the string pools.)*
11. **The clipper wallets in the public configuration were live and were swept on one night.** Five of the ten addresses received funds between 7 September and 6 October 2026. The TRON address alone moved 1,052.76 USDT in and 1,392.57 USDT out. Between 01:02 and 07:20 UTC on 6 October, the TRON, Ethereum and Solana addresses were all emptied, two days before Gen's report went public. The Ethereum leg went through the SWFT cross-chain swap service, and the largest TRON payee is SWFT's "Bridgers" swap contract. *(Confirmed on-chain. That one person controls all three keys is inferred from the timing.)*
12. **The clipper wallets are themselves targeted by address-poisoning bots.** Within minutes of each large Solana outflow, the wallet received dust from look-alike addresses that copy the first four characters of the real counterparty. One dust payment carried a fake "Ledger support" phishing memo. *(Confirmed on-chain.)*

**Infrastructure**

13. **Most of the C2 domain estate is already dead.** Of 258 publicly listed C2 domains, 91 resolved on 2 December 2026, 96 returned SERVFAIL (consistent with suspension) and 71 did not exist. 86 used Cloudflare name servers. Some Cloudflare-hosted domains point at addresses that cannot host a server, such as a multicast address, which suggests parked or decoy records. *(DNS answers confirmed. The decoy reading is inferred.)*
14. **Aged domains and a fake installer lure.** At least 20 C2 domains are old names re-registered in 2026, nine with certificates going back to 2016 to 2021. Public scans show gerhodd\[.\]com short links leading to private-installer\[.\]cc, a "PowerShell / Installer" page that fits a ClickFix-style lure. That domain is not in Gen's list. *(Confirmed from crt.sh and third-party scans. The lure reading is inferred.)*

**Detection**

15. **New detection content.** Six binary YARA rules for the loaders, the rebuilt stealer DLL, the jli.dll sideload loader, the text codec of the late-2026 builds and the back-dated loader header. Together they match 8 of the 9 original samples and 7 of the 8 rebuilt stealer DLLs. An initial false-positive check found no match in 662 unique clean Windows PE files (by SHA-256) from PyPI Windows wheels and the OpenJDK runtime, including a genuine jli.dll; that is not proof of zero false positives in production. Also released: one YARA rule for the decoded configuration in memory and four Sigma rules. The most useful Sigma rule flags any process other than the app itself reading AI agent credential files. Its path list comes straight from the configuration.

# Background and prior work

Warden Stealer (first sold as CallbackBeaver) is a Rust infostealer offered as malware-as-a-service on Russian-language forums. The first public notice, on 24 July 2026, rested on the seller's own claims (KrakenLabs); Gen Threat Labs published the first technical analysis on 8 October. Its sellers claim support for more than 330 applications and 200 crypto wallet extensions. Prices rose from 349 US dollars a month at launch to 450 dollars for a Personal plan and 1,500 dollars for Enterprise in version 1.9 (29 September 2026).

| Source | Date | What it covers |
|---|---|---|
| KrakenLabs (Outpost24), via Cyber Press, Gridinsoft, PCrisk, BornCity | 24 Jul 2026 | First public notice. Seller claims only. |
| Gen Threat Labs, "Warden Stealer" (Krejsa, Rubín) | 8 Oct 2026 | Deep technical report: loader modes, per-build alphabet, explorer.exe injection, anti-VM, App-Bound Encryption bypass, clipper networks, pricing. Public IOC repository with 1,049 hashes, 256 C2 domains and one decoded dynamic configuration. |
| SonicWall Capture Labs | 6 Nov 2026 | rundll32 variant, TLS callback, Chrome hooking, C2 svinger\[.\]club. |
| SOC Prime | 12 Oct 2026 | Detection titles only. |
| VenzoV, "WardenStealer DeepDive" (GitHub, indexed by Malpedia) | 1 Dec 2026 | One November build (loader 0e059676, stage 2 dumped with a debugger): jli.dll side-loading, the per-string codec with a decoder script, 111 run-time APIs, seven anti-VM checks, C2 mikklon\[.\]info, User-Agent `pcestoonn`, the first check-in message (tag, length, value fields, LZNT1 then an unnamed encryption), and a walk-through of Gen's configuration: header, ten clipper addresses, 309 file rules, nine AI apps, three registry rules. One YARA rule for stage 2. |
| Cyberint, "WardenStealer Malware: Turning AI Access into an Underground Commodity" (Bleih) | 15 Nov 2026 | Forum offer, AI token theft, delivery by ClickFix lures, malvertising, cracked software and game cheats; 50 indicators including 37 domains (36 under `.tattoo`). |
| Threadlinqs Intelligence, TL-2026-7184 | 1 Dec 2026 | Summary of the sources above, with detection queries. |

Most of this paper was written before the VenzoV report appeared on 1 December 2026, but that report was public first, so the paper does not claim anything it covers as new. The table below separates the two.

| Topic | Already public before this paper | Added by this paper |
|---|---|---|
| Configuration | Layout of Gen's example, 309 rules, 9 AI apps, 10 clipper addresses (VenzoV) | A parser that consumes every byte, the target groups counted, the AI and developer file paths compared with Gen's AI list |
| Clipper wallets | The addresses (Gen, VenzoV) | Their on-chain history: funding, the 6 October three-chain sweep, the swap services used, address poisoning aimed at the operator |
| Infrastructure | 256 domains (Gen), mikklon\[.\]info and svinger\[.\]club | DNS, RDAP and certificate state of all 258; re-registered aged domains; a likely ClickFix lure; C2 hostnames from 277 more samples |
| Loaders | Injection and side-loading modes (Gen); one jli.dll loader dumped with a debugger (VenzoV) | Static unpackers for formats A and B and both jli.dll codecs (payload chunk table, base32 October codec); back-dated header times; the environment-variable run gate; a modified-UPX variant |
| Stealer | String codec of one build (VenzoV) | The 24-byte C2 records and the UUID version 7 build marker of the August to October builds |
| C2 traffic | Check-in fields, LZNT1 compression (VenzoV) | The XOR wrapper of the August and September builds; the encryption of the late-2026 builds (a SHA-256 keystream with a synthetic nonce and a key per build profile), with an offline decoder; build-profile clustering by key |
| Detection | One stage 2 YARA rule (VenzoV); paywalled queries (SOC Prime, Threadlinqs) | Six loader and stealer YARA rules, a configuration rule and four Sigma rules, with rule bodies |

# Method and provenance

All inputs are public. No client data or client case material was used, and nothing here comes from any incident response engagement.

- **Configuration.** The decoded example published by Gen in `github.com/gendigitalinc/ioc`, folder `WardenStealer/extras` (file SHA-256 `f03cd4abb35d302c2249fe33d76d4e32d8428ea86e2ca28b6a3e5957a3103ef9`, repository state 27 November 2026).
- **Wallets.** Public block explorers and public RPC endpoints, read on 2 December 2026. Raw responses are kept with the paper.
- **Infrastructure.** Google DNS-over-HTTPS, RDAP and the crt.sh certificate log. Passive only. No request was sent to any C2 domain, panel or gate, and the MaaS was not bought or contacted. Certificate history came from crt.sh. Public prior reporting and third-party scans came from read-only searches of AlienVault OTX and urlscan.io. Wallet labels came from on-chain account names (TronGrid, Solana RPC) and web search. The BCH address was read through the Haskoin explorer API. No scan was submitted and no domain was contacted.
- **Samples.** Nine samples were downloaded from MalwareBazaar on 4 December 2026 with the researcher's own account, kept in encrypted zips and analysed statically. A further 1,155 public files were collected the same day through keyless abuse.ch YARAify lookups, and 807 of them were emulated (see *Emulating the late-2026 loaders* for the selection). No sample was ever run natively. Emulation used Speakeasy, a Windows emulator in which every instruction is emulated and every Windows API is a Python stub, inside a Linux network namespace with no network interface. Emulated network calls were recorded inside the emulator and never left it.
- **Tools.** Python 3 parsers and an extractor written for this paper, YARA 4.5, sigma-cli 4.1.2 (pySigma, Splunk backend), stix2-validator 3.3.2, Node.js 22 (second decoder), Capstone, pefile, Ghidra 12.3 built from public source (configuration work) and the Ghidra 12.2 public release (headless decompiler export of the samples).

![Method overview: the two sample sets, the steps applied to each, and the passive context and outputs shared by both (diagram)](../figures/fig18_method_flow.svg)

Red boxes in the screenshots mark the values the text relies on. The unannotated captures are in `figures/screens/raw/`.

Terms. A *C2 domain* is a name in a published list (Gen's 256 plus two). A *C2 hostname* is a name found in a sample, here by decoding or emulation. A hostname in a sample shows where the build was told to connect; it does not show that a server was ever live there. No C2 hostname or domain was contacted. A *file* or *sample* is one public file, counted by SHA-256. In the late-2026 set, a *build* means one emulated file whose check-in was decoded; the 239 builds are 239 files, not 239 distinct binaries (several differ only in their packer). A *build profile* is the set of builds that share one C2 key and 8-byte value: 81 in all. A profile is a grouping, not proof of one customer or campaign.

Every step is listed with its time and source in the companion Research Log. Facts are marked *confirmed* when they come straight from the data, and *inferred* when they are a reading of it.

# The dynamic configuration format

Gen reports that the stealer fetches this configuration from its C2 after registration. The file in Gen's repository is already decoded, so the format below is the plaintext layout. All integers are little-endian. Every string is a 64-bit length followed by the bytes, with no terminator.

![Layout of the decoded Warden Stealer dynamic configuration (figure; layout observed, field meanings marked inferred)](../figures/fig1_config_layout.svg)

| Offset | Field | Value in the public example |
|---|---|---|
| 0x000 | Header, 16 bytes | `8de4e5e4b4b7b0b0e0b0e5b7e45a2781`. Meaning not known (inferred: build or session marker). |
| 0x010 | Flags, 8 bytes | `81 01 01 01 00 01 01 01`. One byte per feature switch (inferred). |
| 0x018 | Clipper addresses, 10 strings | BTC, ETH, TRX, XMR, SOL, TON, LTC, XRP, ADA, BCH, in that order. |
| 0x277 | Target count, u64 | 309 |
| 0x27F | Target entries | See below. |
| 0xA56A | Registry count, u64 | 3 |
| end - 10 | Tail | One empty string list and 2 bytes, meaning unknown. |

Each target entry has this shape:

| Field | Type | Example ("Claude Code") |
|---|---|---|
| name | str | `Claude Code` |
| rules | u64 count, then per rule: base path (str) and glob list | `%USERPROFILE%\.claude` with `*.json`, `*.md`; `%USERPROFILE%` with `.claude.json` |
| kind | u8 | 2 |
| label | str | empty. `files` for the three file-grabber entries (Desktop, Documents, Key & Wallet Files). |
| list b | str list | empty in every entry of this example |
| list c | str list | process names, set on 6 entries: `discord` (3 builds), `steam`, `grass`, `roblox` (inferred: processes to close before copying locked files) |

The parser (`warden_dyncfg_parse.py`) reads the public file end to end with zero bytes left over, which is the main check that the layout is right.

The `kind` byte splits the 309 targets into six groups. The meaning of each value is inferred from the entries that carry it:

![Target entries per kind value (figure; counts observed, kind meanings inferred)](../figures/fig2_target_kinds.png)

| kind | Count | What the entries have in common (inferred) |
|---|---|---|
| 0 | 94 | Single credential files: CLI tokens, password-manager stores, SSH keys |
| 1 | 4 | Special handlers: Binance, Bytecoin, Roblox, Minecraft Launcher |
| 2 | 185 | App data folders, mostly wallets and Electron apps with LevelDB |
| 3 | 13 | Recursive folder grabs (Desktop, Documents, Monero, GnuPG, DBeaver) |
| 4 | 3 | Wildcard folder names (MetaTrader, Chia, JetBrains DataGrip\*) |
| 6 | 10 | Telegram clients and forks (tdata) |

The three registry targets all read PuTTY's default session (`UserName`, `HostName`, `PublicKeyFile`).

# What Warden steals: AI, cloud and developer secrets

Public reports focus on browsers and wallets. The configuration shows a strong focus on developers.

| Group | Entries in the configuration |
|---|---|
| AI assistants and coding agents (9) | Claude Desktop, Claude Code, Codex CLI, Gemini CLI, Cursor, Windsurf, ChatGPT Desktop, OpenCode, Aider |
| Cloud, DevOps and package registries (21) | AWS CLI, Azure CLI, Azure MSAL cache, Google Cloud SDK, GitHub CLI, kubeconfig, Docker, Terraform, Heroku, Vercel, Netlify, Firebase, Supabase, DigitalOcean doctl, Linode, Scaleway, Backblaze B2, ngrok, npm, PyPI, SSH keys |
| Database clients | DBeaver, DataGrip, HeidiSQL, Navicat, Beekeeper Studio, Aqua Data Studio |
| Remote access | PuTTY (registry), Xshell, SecureCRT, FireSSH |
| Messengers | Telegram and 9 forks, Discord (3 builds) |
| Wallets | About 95 desktop wallet entries |

For the AI tools the stealer copies the files that hold sessions and API keys. For desktop apps built on Electron (Claude Desktop, ChatGPT, Cursor, Windsurf) it takes `Local Storage\leveldb`, `Cookies` and `Local State`. That is the same set it takes from browsers, so session cookies can be decrypted with the browser key material it also collects. For command-line agents it takes the config folders (`.claude`, `.codex`, `.gemini`, `.config\opencode`) and Aider's chat history, which can hold pasted secrets.

Gen's report lists Grok as a target. Grok is not in this configuration, which suggests that target lists change between builds or customers (inferred).

# Following the clipper money

The clipper swaps a crypto address on the clipboard for the attacker's address of the same coin. Gen's example configuration carries ten such addresses. Gen did not report on them. They were read on public explorers on 2 December 2026.

| Coin | Address | Activity (confirmed on-chain) |
|---|---|---|
| BTC | bc1qk8g89a63nnu0yv2r7z8qt7vwvgz8l8wka2tpnf | One receipt of 17,019 sats on 13 Sep 17:10 UTC. Spent 39 minutes later. 501 sats left. |
| ETH | 0xE7Fd1e1Ae478eB2835Fa22457D9778678AF678ef | In: 84 USDT (25 Sep), 0.0386 ETH (26 Sep), 0.0074 ETH (28 Sep), 0.0063 ETH (1 Dec). Out: 84 USDT and 0.0378 ETH to one address (26 Sep). 0.0080 ETH sent through SWFT Swap (6 Oct 01:03). |
| TRX | TKLJrCwcnBqrH6B1sQ8YUaEfoY8UwKCLD6 | 36 USDT transfers, 7 Sep to 6 Oct. In 1,052.76 USDT, out 1,392.57 USDT. |
| XMR | 4AGw2pX6...ztJijfJMQAFMMB | Not observable on a public chain. |
| SOL | CkPT8wStSfeZyAiDB9xgXQTHDorUXFaHX1qAJDqPuW3t | In 2.33 SOL (28 Sep), 30.59 USDC (30 Sep), 15.64 SOL (6 Oct). Both SOL receipts forwarded within 11 minutes. |
| TON | UQBV1xoybFKJH78aRMDS9X5WtBUutU-h89CQwv3QgCK7vGml | Never used. |
| LTC | ltc1qmffzuwklqau9kw8pzpakq6fckt5u0gjnm6xz40 | One receipt of 0.00353 LTC (27 Sep). Unspent. |
| XRP | rBeMtZbkYfHAsXmjHHMVWfc1nXMbwCoR19 | Never activated. |
| ADA | addr1q8znd6q98fs5...rmc674 | No history. |
| BCH | qpc9nvgmgtu3sht2ym52e7llk8v6rf48ls6kr473ep | Never used. No transactions and a zero balance on 4 December 2026 (Haskoin, synced to block 980,255). |

## TRON

![USDT received and sent by the TRON clipper address (figure; observed on-chain)](../figures/fig3_tron_usdt.png)

![The TRON clipper address read from the saved TronGrid TRC-20 response: 36 USDT transfers, the totals in and out, the largest payer and payee, and the payee's on-chain contract name (terminal screenshot; saved explorer data, read offline)](../figures/screens/term_wallet_tron.png)

- 889 of the 1,052.76 USDT received (84 percent) came from one address, TJApHMtrUYpRRGw25ojLypF41gLsf1CSS9, in 16 payments. That address was created on 31 July 2026 and deals with 79 other addresses.
- The largest outflows went to TJ4KeiGTvTX4wRUgLARiwr8rGLaurmVkdZ (679.62 USDT), which holds about 240,000 USDT and makes 200 transfers in 12 minutes. It is the "Bridgers" swap contract (see below), not a hot wallet.
- The owner rents TRON energy before each USDT transfer. Every outflow is wrapped in a DelegateResource and UnDelegateResource pair from a rental provider, plus a small TRX fee. This is a cost-saving habit of someone who moves USDT often (inferred).
- Sends exceed receipts by about 340 USDT, so the address had inflows that the TRC-20 index does not show (for example swaps). The totals are lower bounds.
- **The largest TRON payee is a swap contract, not a wallet.** TJ4KeiGTvTX4wRUgLARiwr8rGLaurmVkdZ (679.62 USDT from the clipper address) is a smart contract whose on-chain account name is "Bridgers" (confirmed from TronGrid). Bridgers is the cross-chain swap product of SWFT Blockchain (public product pages). The Ethereum address also used SWFT Swap on 6 October. So the clipper funds left at least two chains through the same swap provider *(the use of one provider is confirmed; that it was a deliberate choice of one person is inferred)*.
- TXtEs6t2oUWQsNos7m68gbHdE9Q5n6x2oN, which received the 6 October sweep, is also a contract, not a wallet. It has no on-chain name and no public label was found, so its owner is unknown.
- No public label was found for the main paying address TJApHMtrUYpRRGw25ojLypF41gLsf1CSS9, for the other TRON counterparties, or for the Solana payer BrGihgGjCmpu2p96rou6GQj3sQpwgeud937jf4RvZP9G. The Solana funds came from a wrapped-SOL token account holding about 314 SOL whose owner, ZfctMHBkZNTqeYGE47ekxtydgXgpo9xKJCAasjaCLTU, also has no public label. The exchange-withdrawal reading of that payment stays inferred.

## One sweep across three chains

| Time (UTC, 6 Oct 2026) | Chain | Action |
|---|---|---|
| 01:02 | TRON | 226.09 USDT to a deposit address created the same minute, forwarded at once to contract TXtEs6t2oUWQsNos7m68gbHdE9Q5n6x2oN (owner unknown) |
| 01:03 | Ethereum | 0.0080 ETH into SWFT Swap |
| 04:10 | Solana | 15.64 SOL to 9L5EJm1KGNbL6UxHwiHPFGB6XJ7Y6H55TtdCvx93ATQx |
| 07:20 | Solana | 30.59 USDC swapped to SOL, then 0.247 SOL out |

Gen published its report on 8 October. All three wallets were emptied in a six-hour window less than two days earlier. Gen may have shared the IOCs before publication, or the timing may be a coincidence. Either way, one controller signing on three chains in one night is the strongest public evidence so far that the ten addresses belong to one party (inferred). After 7 October the addresses saw only dust, one small Solana round trip on 30 October, and 0.0063 ETH arriving on 1 December.

## Who paid the clipper?

On-chain data cannot show whether a payment came from a clipper victim. Two readings fit:

- **Victim payments.** A victim pays a regular payee many times, and the clipper swaps the address each time.
- **Operator's working wallet.** The addresses are the operator's or a customer's own wallets. The repeat counterparty is a trading partner, and the example configuration carried the customer's real wallets.

Fast forwarding, energy rental and the cross-chain sweep fit the second reading better. This paper does not claim victim losses from these numbers.

## The clipper's own wallet is a poisoning target

Address-poisoning bots watch for transfers and send dust from addresses that look like a recent counterparty, hoping the owner copies the wrong one later. The Solana clipper address shows this:

| Real counterparty (received SOL from the clipper) | Look-alike dust sender | Delay |
|---|---|---|
| E7gdwZbDmkoL58E5... (2.33 SOL, 28 Sep 10:29) | E7gdXg5C... | 3 minutes |
| 9L5EJm1KGNbL6UxH... (15.64 SOL, 6 Oct 04:10) | 9L5Eckrr... | about 1 minute |

Two more same-prefix pairs (3RM6UAU9 and 3RM6VQTe, EFkR3NFB and EFkRMh31) both sent small inbound payments on 30 October within the same minute. Their roles are unclear.

On 30 October a dust payment carried the memo "LEDGER SUPPORT URGENT: Your device may be compromised...". TRON shows the same pattern, with 0.000001 TRX dust after each outflow. A clipper operator is, in turn, being targeted by other clipboard-style fraud.

# C2 infrastructure

Gen lists 256 C2 domains, SonicWall adds svinger\[.\]club, and one more (mikklon\[.\]info) appears in secondary reporting, for 258 in total. Each was looked up on 2 December 2026 through Google DNS-over-HTTPS and RDAP.

| DNS result | Domains | Reading |
|---|---|---|
| Resolves | 91 | 89 with an A record |
| SERVFAIL | 96 | Consistent with suspension or broken delegation (inferred) |
| NXDOMAIN | 71 | Expired, deleted or never registered |

- **Cloudflare.** 86 domains use Cloudflare name servers and 84 of those resolve. This matches the seller's claim of "Cloudflare-backed gates". The origin servers are not visible passively.
- **Odd A records.** Seven Cloudflare-delegated domains answer with addresses that are not Cloudflare and cannot be real servers, for example a multicast address (224.132.214\[.\]24) and unrelated corporate or consumer ranges. This looks like parking or deliberate decoy records while a domain is idle (inferred).
- **A shared non-Cloudflare cluster.** clearorbit\[.\]org, freshtrail\[.\]org and plainhorizon\[.\]org share name servers ns1/ns2.emailverification\[.\]info and resolve to OVH addresses (94.23.162\[.\]163 twice, 54.38.220\[.\]85). This may be a parking or sinkhole provider rather than the operator (inferred).
- **Registration.** RDAP answered for 103 domains. Most were registered in August to October 2026, with a peak in September (60), which matches the MaaS launch and the version 1.9 release. Dominet (HK) Limited is the most common registrar (47), then NameSilo (11).
- **Naming.** Top-level domains are .com (97), .club (48), .cc (18), .website (18), .cloud (12) and .rest (10). Many names are Russian slang or obscenities and keyboard mashes. A few imitate brands (web03-azureupdate\[.\]com, webex-028ue2\[.\]com, app-shopifyes\[.\]com), and some come in numbered series (redlable1 to redlable4, kertc1 to kertc3, konradkertc2 to konradkertc6). Numbered series point to bulk registration by individual customers (inferred).

![C2 domain registration month, where RDAP answered (figure; observed)](../figures/fig4_registration_months.png)

## Certificate history

All 159 domains that resolved or had registration data on 2 December were checked in the crt.sh certificate log (finished 4 December 2026). 148 had at least one certificate, 1,765 certificates in total. Let's Encrypt issued 829, ZeroSSL 310, Google Trust Services 210, and Sectigo, including its older COMODO and cPanel issuing names, 315.

- **Most domains were new.** For 113 of the 148, the first certificate is from August to October 2026 (34, 68 and 11 per month). This matches the registration peak in RDAP and the version 1.9 period *(confirmed)*.
- **Some domains are old names bought again.** 20 domains have certificates from more than 30 days before their current RDAP registration date, so someone held the name before. Nine go back to 2016 to 2021: herbtrends\[.\]com (first certificate March 2016), tohidco\[.\]com (November 2016), shur-stepflooring\[.\]com (June 2017), azcosteel\[.\]com (July 2018), berdsa\[.\]com (November 2018), inet-news\[.\]com (2019), jcfcpa\[.\]com (2020), mypscae\[.\]com (2021) and modicontools\[.\]com (2021). Their current registrations are all from August to October 2026, mostly at NameSilo, Dominet (HK) and Global Domain Group *(confirmed)*. Five more show a gap of 1.4 to 4.2 years with no certificates before a new one in 2026 (witchcandp\[.\]com, modicontools\[.\]com, ls119\[.\]com, culture-shock\[.\]club, clickit\[.\]rent). Re-registering expired names that look like small businesses is a common way to get a domain that reputation filters already know and trust. That this was the reason here is inferred.
- **Subdomains are few and generic.** Names in 2026 certificates other than the bare and www forms were staging, api, admin, test, mx, mta-sts, m and app. None names a panel or gate *(confirmed)*.

![crt.sh for systemformating\[.\]rest, the host shared by three build profiles: seven wildcard certificates from Let's Encrypt, Google Trust Services and Cloudflare, issued 16 July and 1 August 2026, none renewed after they expired in October. Screenshot taken 4 December 2026, 17:42 UTC; names appear as crt.sh prints them](../figures/screens/web_crtsh_systemformating_crop.png)

The two jli.dll-era hosts were checked the same way. crt.sh returned "None found" for mikklon\[.\]info (screenshot in `figures/screens/`), so the November build's host never had a publicly logged certificate. It may sit behind a provider whose edge certificates are not logged for the name, or it may use plain HTTP *(confirmed absence; the reason is inferred)*.

## What other public sources already knew

Read-only searches of AlienVault OTX and urlscan.io, run on 4 December 2026 for all 258 domains. No request went to any of the domains.

- **OTX.** 98 of 258 domains sit in at least one public pulse. Most pulses are from October 2026 and copy Gen's IOC list. A few domains were reported before Gen's report of 8 October: kaiangelsystems\[.\]rest, matie-bal\[.\]club, kaliop-weda\[.\]club, boss1huesos\[.\]cc, creativex5\[.\]cc and ziewqdsaw\[.\]cloud as "Botnet_C2" on 18 to 23 September, sderfjs42\[.\]com on 6 October, and errakgrwenmjibedi\[.\]cc as payload delivery on 22 July *(confirmed)*. brokenheart\[.\]club, systemformating\[.\]rest and zolotoy\[.\]club appear in a pulse on 21 August, and systemformating\[.\]rest in two "Remus" stealer pulses on 31 August and 1 September. qq-0732gwh22\[.\]com appeared in May 2026 pulses about a macOS stealer campaign (SHub, AMOS), months before Warden's first known domains. Gen's list may therefore include some shared or reused infrastructure, or these early labels may be wrong. Which one is unknown *(inferred)*.
- **urlscan.io.** 47 domains have public scans (190 in total), all from 4 November to 4 December 2026, so after Gen's report *(confirmed)*. On 38 of them, Cloudflare answered with its own warning page ("Suspected Phishing" or "Suspected Malware", HTTP 403). This means Cloudflare has flagged these domains at its edge, but it does not show that they were taken down *(the warning pages are confirmed; their effect on live C2 traffic is unknown)*. plainhorizon\[.\]org showed a registrar "Contact Verification Suspension Page", which supports the parking or suspension reading of the OVH cluster above.
- **gerhodd\[.\]com is a lure, not only a C2.** 117 public scans from 28 to 30 November 2026 show short links on gerhodd\[.\]com subdomains (win, win49, cloud, bit, link, drift, vega, delta and others) and two github.io pages leading to private-installer\[.\]cc/install-new/, a Cloudflare-hosted page titled "PowerShell / Installer - Install" *(confirmed from third-party scans)*. activation-gateway\[.\]com also led to that page once. The title and rotating subdomains fit a ClickFix-style fake installer that tells the user to paste a PowerShell command. Gen and SonicWall describe the same delivery method *(inferred; the page was not visited)*. private-installer\[.\]cc is not in Gen's list and had no OTX pulses on 4 December.

![urlscan.io search for private-installer\[.\]cc: 110 public scans of /install-new/, all five to six days old on 4 December 2026 (screenshot, 15:54 UTC; the page itself was not visited). A search for systemformating\[.\]rest returned 0 results, but anonymous urlscan search covers only the last 30 days, so that says nothing about earlier scans](../figures/screens/web_urlscan_private_installer_crop.png)

# Reversing the loader and stealer

Nine public samples were downloaded from MalwareBazaar under the researcher's own account on 4 December 2026 and analysed statically in an isolated container. They were not executed or emulated; emulation was used only for the later, larger set described in *Emulating the late-2026 loaders*. Tools: Ghidra 12.2 (headless decompiler export, and the Ghidra GUI on a virtual X display for the screenshots), Capstone, pefile, YARA 4.5, and the Python tools released with this paper. Every screenshot in this section is an unedited capture of the tool running on the sample or on its rebuilt stage 2, cropped only. Terminal captures show the commands exactly as run; the shell prompt name is cosmetic. Hashes, MalwareBazaar labels and download times are in the Research Log.

| SHA-256 (first 12) | MalwareBazaar label | What it is | Build marker time (UTC) | C2 hostnames recovered |
|---|---|---|---|---|
| fdd903d07811 | none | Loader, format A | 26 Aug 11:44 | systemformating\[.\]rest |
| 74a28581cdc9 | WARDENStealer | Loader, format A | 31 Aug 09:01 | dexgqzmok\[.\]cloud, egyoast\[.\]cloud, systemformating\[.\]rest |
| 1c852cc5ab08 | WARDENStealer | Loader, format A | 3 Sep 00:45 | kaliop-weda\[.\]club, boris-vlaga\[.\]club, lily-philips\[.\]club, systemformating\[.\]rest |
| 55cd3d36fdcc | ACRStealer | Loader, format B | 3 Sep 00:45 (same marker as 1c852cc5) | same four as 1c852cc5 |
| a24930f4cd5e | none | Loader, format B | 16 Sep 23:47 | wosback\[.\]cc, kaiangelsystems\[.\]rest |
| dd1c3b2bfe32 | none (Gen loader) | Loader, format B in a C++ host | 27 Sep 19:04 | skibidistealer\[.\]team |
| fea9538084b7 | WARDENStealer | Stealer DLL, memory dump | 4 Oct 22:46 | patduggan\[.\]com, modicontools\[.\]com |
| f61de4d38d34 | WARDENStealer | Sideload loader posing as jli.dll (SonicWall sample), older codec | none found (stealer compiled 19 Oct 14:30) | svinger\[.\]club |
| 0e0596763d99 | WARDENStealer | Sideload loader posing as jli.dll (Threadlinqs sample), newer codec | none found (stealer compiled 28 Nov 18:07) | mikklon\[.\]info |

*Confirmed:* the build marker, C2 hostnames and formats above come straight from the files. All thirteen hosts are in Gen's published list of 256.

![How a format A or B loader carries and starts the stealer, and the two values that survive repacking (diagram; steps confirmed from the files and the decompiler, injection use and marker meaning inferred)](../figures/fig17_unpack_flow.svg)

## Stage 1: the loader stores the stealer as text

Every format A and format B loader is a 64-bit Windows executable of 0.5 to 1 MB with three to five imported DLLs and a heavily flattened control flow. The stealer DLL is not stored as binary. It is stored as one long run of text, between 340,000 and 550,000 characters, in `.rdata`. Next to it the loader keeps a 64-character alphabet, which changes per build. Three builds use the URL-safe Base64 alphabet in normal order. The others use a shuffled alphabet, for example `1FE4JIVc3sNrlwd8UzLY5knR0aqoHPu2pmXDbOSAe+ZfTvhtiQ9xKWj/CMBgy6G7` in 55cd3d36. *(Confirmed.)* Each loader also carries a made-up PDB path and, in six of nine samples, made-up version information: fdd903d0 claims to be "Fraueltaiox 1.2.22.6490" from "istsotsoocy s.p. z o.o" with the PDB name fraueltaiox.pdb, and 1c852cc5 claims to be "Scheauwugh 2.1.19.3826" from "szawailtork LLC". No two samples share a name, company or version. *(Confirmed from the PE headers.)* The aim is probably to make each build look like a different small vendor's program and to defeat hash or metadata matching *(inferred)*.

The loader calls one decoding routine three times, with the text pointer, its length and a one-byte key (listing L1). The routine builds a reverse table in which each alphabet character maps to its position minus the key, modulo 64 (listing L2). It then reads 6 bits per character, like Base64, and decompresses the result with LZSS. The first four bytes of the decoded data give the decompressed size. *(Confirmed: the reimplementation in the extractor reproduces every byte count the loader asks for.)*

![Ghidra 12.2 on loader fdd903d0 at 0x140006803. The listing shows the decoder call with length 0x174 and key 0x7e; the decompiler shows the same call next to a decoy path and junk English text (screenshot; static code in Ghidra)](../figures/screens/ghidra_decoder_call_fdd903.png)

![Decode-table builder in loader fdd903d0 at 0x1400026ec. Each alphabet byte indexes a 256-byte table and stores its position, masked with 0x3f. Ghidra cannot recover the jump table that follows, which is the flattened control flow the YARA rules key on (screenshot; static code in Ghidra)](../figures/screens/ghidra_alphabet_builder_fdd903.png)

Two LZSS formats are in use:

- **Format A** (builds from 26 August to 6 September 2026, by the debug-directory times): the flag byte is read from its lowest bit, a set bit means a back reference, and a reference is a big-endian 16-bit word with a 12-bit offset and a 4-bit length (minimum 3).
- **Format B** (builds from 12 September 2026): the flag byte is read from its highest bit, a set bit means a literal, and a reference is a little-endian 16-bit word with an 11-bit offset and a 5-bit length (minimum 4).

The three blobs are:

1. **The stealer's PE header, 768 bytes,** with the `MZ` and `PE` signatures zeroed. A scanner that looks for an embedded PE finds nothing even after decoding. *(Confirmed.)*
2. **The rest of the stealer DLL,** 0.38 to 0.55 MB, starting at file offset 0x300. Header plus body rebuild a valid DLL with one export, `DllMain`. *(Confirmed.)*
3. **A 333 to 512 byte stub** that links the mapped DLL into the PEB loader lists, runs its TLS callbacks and calls its entry point. Later builds pad it with junk instructions such as `xchg r, r` and `pushfq; popfq`. This matches Gen's description of manual mapping with PEB linking. *(Confirmed.)*

The loader's own strings use the same scheme. In 1c852cc5 they include `Shell_TrayWnd`, `FindWindowA`, `GetWindowThreadProcessId`, `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory` and `CreateRemoteThread`, which is the explorer.exe injection path Gen describes, and a per-build marker path `C:\ProgramData\request\honteeff.txt`. *(Confirmed strings. Their use is from Gen and the decompiler, not observed at run time.)*

## Stage 2: the stealer DLL

The rebuilt stealer is a Rust DLL. It carries no crate paths or panic strings, so the crates cannot be named. Two toolchain fingerprints remain *(confirmed strings, inferred meaning)*:

- The August and September builds contain `WakeByAddressSingle`, `NtCreateKeyedEvent` and `NtReleaseKeyedEvent`. This is the Rust standard library's Windows 7 fallback for thread parking. The Rust standard library dropped it from its main Windows target in 2024, so these builds were made with an older compiler or with the Windows 7 target. That fits the seller's "Windows 7 to 11" claim.
- The October memory dump (fea95380) and both jli.dll loaders lack the keyed-event fallback. Their toolchain changed between late September and early October.

Strings are encoded like the loader's payload: shifted Base64 then LZSS, each string with its own key, packed together in `.rdata` and mixed with junk English and compiler-message text. The extractor decodes about 450 strings per build. They include the whole browser and wallet collection vocabulary (`Login Data`, `Local State`, `app_bound_encrypted_key`, `key4.db`, `logins.json`, `RobloxCookies.dat`, `.ROBLOSECURITY`), the API names it resolves at run time (WinHTTP, BCrypt AES-GCM, `CryptUnprotectMemory`, `RtlCompressBuffer`, `GetSystemFirmwareTable`, `EnumDisplayDevicesW`, clipboard and GDI screenshot functions), the anti-VM registry path `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, and `Keyboard Layout\Preload`, which fits the claimed CIS geofence. `RtlCompressBuffer` supports the LZNT1 compression reported for the C2 protocol. *(Confirmed strings. How the stealer uses `RtlCompressBuffer` is shown under "The C2 message wrapper" below.)*

## The static C2 list and the build marker

The C2 hostnames are not in the string pool. Each host is stored on its own, XORed with its own one-byte key, and listed in a table of 24-byte records: key, pointer, length (listing L3). The compiler reorders these three fields from build to build. The stealer loops over the table, strips any `http://` or `https://` prefix and connects with WinHTTP, to port 443 by default and to port 80 for an `http://` entry. Builds carry one to four hosts. *(Confirmed from the decompiler and the data.)*

![The released extractor run over all nine samples in one pass: loader codec, C2 hostnames (defanged by the shell) and build marker. The two jli.dll builds are handed to the jli unpacker automatically (terminal screenshot; static extraction, nothing run)](../figures/screens/term_extract_all_nine.png)

The same record type holds a 36-character UUID (listing L4). Every one is a version 7 UUID, whose first 48 bits are a Unix time in milliseconds. In three builds the UUID time is 12 to 28 seconds before the stealer DLL's PE compile time: 26 August 11:44:42 against 11:45:05 (fdd903d0), 3 September 00:45:02 against 00:45:14 (1c852cc5), and 4 October 22:46:43 against 22:47:11 (fea95380). In three others the DLL was compiled 2 to 9 days after the UUID time, with the UUID unchanged. The UUID is therefore created by the builder when a build profile is first compiled and kept on later rebuilds. A UUID is 16 bytes, so it is likely the 16-byte build marker that the secondary reporting mentions (inferred). *(The timestamps are confirmed; the link to the marker is inferred.)*

Two observations follow from the marker:

- **The "ACRStealer" sample is Warden.** 55cd3d36, labelled ACRStealer on MalwareBazaar, carries the same build marker and the same four C2 hostnames as the WARDENStealer sample 1c852cc5. Its stealer DLL was compiled on 12 September, nine days after the first, and was wrapped with format B instead of format A. A build marker therefore survives a rebuild, so it identifies a build profile rather than one compile (inferred). Both samples carry the MalwareBazaar tag `kaliop-weda-club`.
- **One host recurs across build profiles.** systemformating\[.\]rest appears in three different build profiles (26 August, 31 August and 3 September), always as the last entry and always with key 0x2F. This reads as a seller-run shared gate placed behind each customer's own domains, which matches the seller's "private and shared gates" claim (inferred).

The marker also dates infrastructure. patduggan\[.\]com and modicontools\[.\]com were registered on 3 October 2026 (RDAP), one day before the fea95380 build that uses them. *(Confirmed dates.)*

## Back-dated loader timestamps

The COFF header of five of the six group 1 and 2 loaders claims a build time that is impossible: it is earlier than the compile time of the stealer DLL the loader carries inside it. The PE debug directory of the same file still holds a time 8 to 10 seconds after the stealer's compile time, which is what a real build looks like and matches the 8-second gap in the jli.dll builds. *(Confirmed from the PE headers of those five loaders; the sixth, dd1c3b2b, is covered below.)*

| Loader | COFF header time | Debug directory time | Stealer compile time | Header moved back by |
|---|---|---|---|---|
| fdd903d0 | 23 Aug 11:35:57 | 26 Aug 11:45:15 | 26 Aug 11:45:05 | 3 days 0:09 |
| 1c852cc5 | 30 Aug 00:37:00 | 3 Sep 00:45:22 | 3 Sep 00:45:14 | 4 days 0:08 |
| 74a28581 | 2 Sep 09:22:13 | 6 Sep 09:26:38 | 6 Sep 09:26:29 | 4 days 0:04 |
| 55cd3d36 | 9 Sep 16:12:00 | 12 Sep 16:26:37 | 12 Sep 16:26:29 | 3 days 0:14 |
| a24930f4 | 27 Aug 15:57:51 | 18 Sep 16:06:51 | 18 Sep 16:06:42 | 22 days 0:08 |

Every shift is a whole number of days plus 4 to 15 minutes, so the builder rewrites only the header field, by a random number of days and a few minutes *(inferred)*. The result is a sample that looks days or weeks older than it is, which misleads any triage that sorts by compile time. In dd1c3b2b, which sits in a C++ host, the header and the debug directory agree on 2 September 18:56, yet its build marker dates the build profile to 27 September 19:04; both fields were moved by 25 days there *(confirmed dates, inferred cause)*. Earlier drafts of this paper, and any public dating that relies on header times, put group 1 and 2 builds three to 22 days too early. The jli.dll builds and the October memory dump do not do this.

The mismatch is itself a detection lead. `Warden_Stealer_Loader_Backdated_Header_Timestamp` fires when an x64 executable's debug directory is one to 40 days newer than its header. It matches 5 of the 6 format A and B loaders (all but dd1c3b2b, the C++ host build) and none of the 662 unique clean PE files, but only 26 of those are x64 executables with a debug directory, so it is a hunting rule, not a verdict.

![Build timeline of the nine samples. Hollow squares are the loader header times; filled squares are the real link times from the debug directory (figure; observed)](../figures/fig8_build_timeline.png)

## The C2 message wrapper

The stealer wraps what it sends in three layers, which can be read in the code next to the decoded names `RtlGetCompressionWorkSpaceSize`, `RtlCompressBuffer` and `POST` (listing L5):

1. One leading type byte, written before the data: 2 in most builds, 3 in the 12 September rebuild (55cd3d36). It is not XORed. *(Confirmed. That it is a message type or protocol version is inferred.)*
2. The data, each byte XORed with one constant byte: 0x47 in fdd903d0, 0xf8 in 74a28581, and 0x50 in both 1c852cc5 and 55cd3d36. The same constant decodes replies, in a second loop elsewhere in the code. The two samples with the same build marker share the byte, so it belongs to the build profile and survives a rebuild, like the marker. *(Confirmed for these four builds. For the other five builds the loop is spread across the flattened code and was not located.)*
3. LZNT1 compression of the whole buffer through `RtlCompressBuffer` (format 2, 4 KB chunks), with the uncompressed length written in front as a 32-bit integer. The result is sent with an HTTP `POST` through WinHTTP. *(Confirmed.)*

![Stage 2 of fdd903d0 in Ghidra at 0x180045822: `mov dl, 2` writes the type byte, then the loop at 0x180045849 XORs each data byte with 0x47; the decompiler shows `^ 0x47` (screenshot; static code in Ghidra)](../figures/screens/ghidra_c2_wrapper_xor_fdd903.png)

![The same function at 0x180045b0c: chunk size 0x1000 and `CX = 2` (COMPRESSION_FORMAT_LZNT1) before the call through the resolved `RtlCompressBuffer` pointer (screenshot; static code in Ghidra)](../figures/screens/ghidra_lznt1_compress_fdd903.png)

The XOR byte is not a secret key, because it is a constant in every copy of the build. Anyone with a sample can decode captured traffic from that build: strip the length, decompress with LZNT1, drop the type byte and XOR the rest with the build's byte. The format of the data inside (field names such as `"id"` appear in the string pool) was not mapped.

`tools/warden_c2_decode.py` does this offline for a saved request body. It never opens a network connection. Its self-test builds a message for each of the four known builds, compresses it with its own LZNT1 encoder, decodes it again and recovers the key by scoring all 256 candidates; a separate LZNT1 decoder (the dissect.util library) is used to check the encoder's output. No real Warden traffic was available to test it on, so it is confirmed against the code, not against a capture. *(Confirmed round trip; real-traffic behaviour untested.)*

![C2 decoder self-test: all four build profiles round-trip, the key is recovered blind, and the LZNT1 stream is cross-checked with an independent decoder (terminal screenshot; synthetic test data)](../figures/screens/term_c2_decode_selftest.png)

## Version differences

Gen dates version 1.9 to 29 September 2026. The samples sort into three groups by date and code *(grouping confirmed, version labels inferred)*:

| Group | Dates | Loader | Stealer toolchain | Likely version |
|---|---|---|---|---|
| 1 | 26 Aug to 6 Sep | Format A, plain or shuffled alphabet | Windows 7 fallback present | 1.7 |
| 2 | 12 to 27 Sep | Format B; one build in a C++ host with icons and version information | Windows 7 fallback present | 1.8 |
| 3 | 4 Oct to 28 Nov | jli.dll sideload loader with a different packer | Fallback absent | 1.9 |

The decoded string pools show what changed *(confirmed strings; 223 strings are common to all seven decoded builds)*:

- **Anti-VM wording.** The 27 September build (dd1c3b2b) carries "Sorry, this application cannot be run under a Virtual Machine. Shout out to my homies from ESET, Avast, WD!!!". The 4 October build (fea95380) replaces it with "I love stealing cookies, but not on this machine. Sorry!". Gen saw a message box titled "DEBUG" in its builds.
- **Download and run tasks.** Only the October build has `certutil.exe -urlcache -split`, `curl.exe` with `-fs -o`, and `powershell.exe -ex bypass -File` with `.ps1`. They look like the methods for fetching and running follow-on payloads (inferred). The certutil one is what the companion Sigma rule watches for.
- **Browser coverage.** The October build adds `aster_app_bound_encrypted_key` and `aster_encryption_key`, keys used by the Aster browser.
- **Per-build decoy paths.** Each build has one to three made-up paths such as `C:\ProgramData\LGHUB\irtaiagy.pdf` and `C:\Program Files (x86)\Dolphin Anty\oialdauds.pdf`. They are unique to each build (inferred: a per-build install marker or a sandbox check).

## Stage 1 in the jli.dll builds

The two group 3 samples are DLLs named after the Java launcher library, jli.dll, meant to be loaded by a genuine java.exe from the same folder. They store the stealer differently from groups 1 and 2, and the two builds, six weeks apart, use two different codecs. Both were unpacked statically for this paper. *(Confirmed: the rebuilt DLLs parse as valid PE files and every input character is consumed.)*

- **The text is split into about 200 chunks.** A table in `.data` lists 202 (0e059676) or 205 (f61de4d3) pointer and length pairs. The chunks alternate between `.rdata` and `.data`, so no single run of text holds the payload. Read in table order, the first two or four chunks are the PE header (1,024 bytes, `MZ` and `PE` zeroed as before) and the rest are the body. *(Confirmed.)*
- **The October build (f61de4d3)** uses base32 over a 32-character alphabet, shuffled from `abc...z0123456789` by a Fisher-Yates pass driven by a splitmix generator, with a `-` after every 55 characters. The decoded bytes are XORed with a xorshift64 keystream and then expanded by a bit-level LZ decoder with 5-bit lengths. *(Confirmed.)*
- **The November build (0e059676)** uses 6 bits per character over a 64-character alphabet shuffled the same way, a keystream from a splitmix-style generator and a bit-level LZ decoder with 4-bit lengths and offsets of 4 to 13 bits sized to the output. *(Confirmed.)*
- **The keys are compile-time constants.** The decoder is a generic routine that takes a 64-bit seed. For the payload, the compiler inlined it and folded the seed into the alphabet parameter and the keystream state. The seeds were recovered by inverting the splitmix finaliser from the alphabet parameter in the code (0e059676) and by testing each 64-bit constant in the code as a keystream state (f61de4d3). The obfuscator also hides constants in thread-local storage. For example, the value at TLS offset 0x58 in 0e059676 is 0x80f49636a7887f1e, read here from the `.tls` template rather than at run time. *(Confirmed.)*
- **The same codec protects the strings.** Each string is decoded once, on first use, with its own seed and an 8-byte key. Brute-forcing the seeds against the 64-bit constants near each reference decodes 446 strings in the November stealer and 351 in the October stealer. *(Confirmed.)*

The rebuilt stealers have no export and no group 1 or 2 string pool. The 24-byte C2 records and the UUID build marker of earlier builds were not found in them. The C2 hostname is one of the codec-protected strings, next to the WinHTTP imports. *(Confirmed. That the marker moved or was dropped is inferred.)* Each stealer was compiled 8 seconds before its loader (14:30:01 and 14:30:09 on 19 October, 18:07:05 and 18:07:13 on 28 November), which fits an automated builder. *(Confirmed timestamps; builder inferred.)* ![The jli.dll unpacker rebuilding both stealers. The hashes match the published rebuilt files, `grep` shows the C2 names are not in the stage 2 as plain text, and the hosts come from the decoded string tables (terminal screenshot; static unpacking, nothing run)](../figures/screens/term_jli_unpack.png)

The November stealer still carries the October additions (certutil, curl and PowerShell tasks, Aster browser keys) and adds `dQw4w9WgXcQ:`, the Discord token prefix that other stealers also search for. *(Confirmed.)*

## Emulating the late-2026 loaders

**Which files, and why.** Public YARAify rules for Warden (`VIGIA_WARDENStealer_*`) listed 1,136 files first seen between 29 October and 4 December 2026, and 1,155 files were collected from them and from hash lookups. The static extractor decodes 20 of them. Of the rest, this paper emulated every file of the two kinds that look like Warden: 616 loaders that match this paper's YARA rules but use a newer packer, and 191 DLLs with no export that are memory dumps of the stealer. The other 328 files (mostly larger executables without a `.tls` section, plus non-PE and Go files) were not emulated, because nothing yet ties them to Warden. Files were not de-duplicated beyond their SHA-256: the 277 files that gave C2 hostnames hold 248 distinct stealer images, and many builds differ only in their packer. Counts below are per file. *(Confirmed.)*

![From public files to build profiles: how many files reached each stage, and why the others dropped out. The 348 not emulated were left out of emulation only; 20 of them were analysed statically (figure; counts observed)](../figures/fig10_sample_flow.svg)

**Method.** `tools/emulation/warden_emu.py` runs each file under Speakeasy 2.1 (Unicorn engine) inside `unshare -rn`, a Linux network namespace with no interface; the first command in the screenshot below shows that a connection attempt fails. Nothing runs natively. Hooks do six things:

- answer `FindWindowA("Shell_TrayWnd")` and `GetWindowThreadProcessId` with Speakeasy's stand-in explorer.exe, which has no tray window;
- answer any non-standard environment variable with "1", which opens the run gate described below;
- fill in `PEB.ImageBaseAddress` when the loader reads the stand-in explorer's PEB;
- record every `WriteProcessMemory`, and take a copy of the injected stealer when execution reaches its entry point, after it has decrypted itself;
- compute BCrypt SHA-256 with Python's hashlib, so the host fingerprint step completes;
- record WinHTTP host, port, verb, path and request body.

The copy is unmapped into a DLL and emulated again from its entry point. Memory dumps skip the loader stage: their base is recovered from the TLS directory, their pointers are relocated back to a normal base, and their import table is restored from the original thunks. One loader takes a median of 75 seconds.

![One loader emulated end to end in a namespace with no network: the run gate word, two writes into the stand-in explorer.exe, the rebuilt stealer, its compile time and three C2 hostnames, then WinHTTP `POST /` calls whose 328-byte bodies carry 7.3 bits of entropy per byte (terminal screenshot; emulator output, no network)](../figures/screens/term_emulate_loader_3f21.png)

**Results.** All 807 files were emulated. Per-file results are in `data/new_samples_04Dec/emulation_results.json`. *(Confirmed.)*

| Outcome | Loaders | Memory dumps |
|---|---|---|
| C2 hostnames recovered | 267 | 10 |
| Stealer ran, no WinHTTP call | 37 | 181 |
| Loader injected, stealer image not recovered | 9 | |
| Loader ran but never injected | 157 | |
| Loader faulted before its first API call | 146 (135 of them packed with a modified UPX) | |
| Total | 616 | 191 |

C2 hostnames came from 277 of 807 files (34%), from 267 of the 313 loaders that injected (85%), and from only 10 of the 191 dumps, which mostly crash on run-time state captured in the dump. The modified-UPX loaders have the write flag removed from their UPX sections, which stops both `upx -d` ("possibly modified/hacked/protected") and the emulator. *(Confirmed; why 157 loaders never inject is not yet known.)*

![The emulation summary, read from the results file: outcomes, and the twelve hostnames with the most samples, with the first and last public sighting of those samples (terminal screenshot; summary of emulator output)](../figures/screens/term_emulation_tally.png)

**141 C2 hostnames.** The 277 files name 141 distinct hostnames, all reached on port 443 with `POST /`. 228 files name one hostname, 42 name two, and 7 name three to five. None of the 141 is in Gen's list of 256, in svinger\[.\]club or mikklon\[.\]info, or among the 28 hostnames the static extractor found in the other new samples. Novelty was checked on 5 December 2026 against those lists, the full text of the VenzoV report, the visible indicators of Threadlinqs TL-2026-7184, the 37 domains in Cyberint's report of 15 November, a web search for the busiest names, and OTX, urlscan and tria.ge lookups of all 141. No source names any of them as Warden. The sources, retrieval times, matching rules and the 23 OTX matches are listed in `data/new_samples_04Dec/novelty_manifest.md`; this is a bounded search, not proof that no earlier attribution exists. Cyberint's list shares no hostname with the 141, but one of its domains, proklyod1211\[.\]com, follows the same naming as four hostnames of profile P66 here (0411proklayod, 1111yodprokl, 1211yodprikl, proklayod1111) *(similarity confirmed; same operator inferred)*. 23 appear in automated OTX pulses titled "Botnet_C2" by one user, LTNA-Australia. The pulses give no family name. The oldest to list any of the 23 was created on 1 November 2026 at 14:49 UTC. Those 23 were known as C2 but not as Warden. *(Confirmed.)* The samples first appeared publicly between 29 October and 3 December 2026, and the stealers inside were compiled between 14 October and 3 December. *(Confirmed from emulated calls and public first-seen dates.)* The busiest are setorderta\[.\]rest (24 samples), 22mardukcybernetics\[.\]website (16), trykow\[.\]cc (15) and malaga-city\[.\]club (12). A few names look like ordinary businesses, such as christianbookexchange\[.\]com and djemaimports\[.\]com, and may be compromised sites *(inferred; not checked)*. The full list is in Appendix A and `data/new_samples_04Dec/emulation_c2_hosts.csv`.

![C2 hostnames recovered by emulation, by the first public sighting of the earliest sample that names each one. New names appeared at a rate of several a day through November (figure; observed)](../figures/fig9_c2_rotation.png)

**A run gate keyed on an environment variable.** Before unpacking, 26 loaders look up an environment variable named with an ordinary English word, such as `carbines`, `celandine`, `marathons`, `summariser` or `waitress`, and exit if it is missing. All 26 words are different, including within one key profile (below), so the word belongs to the individual build. A sandbox that runs the loader on its own sees it exit at once. *(Confirmed in emulation. That the dropper sets the variable before it starts the loader is inferred.)*

## The late-2026 C2 encryption

The scheme below is reconstructed from emulation and validated against emulated request bodies. No production traffic was captured, so it is not confirmed against live Warden servers.

The August and September wrapper (length, LZNT1, type byte, XOR) does not decode the new bodies, which are 322 to 345 bytes with 7.2 to 7.5 bits of entropy per byte. To find the new scheme, `tools/emulation/warden_c2_keyprobe.py` re-runs a stealer in the emulator and records what goes into `RtlCompressBuffer` and every input to BCrypt SHA-256. For a build compiled on 7 November or later, the trace shows the scheme directly *(confirmed)*:

1. The message, a tag, length and value list as VenzoV described (here starting `00 a9`, then the victim ID, CPU ID, adapter, locale and so on), is compressed with LZNT1.
2. A nonce is computed as the first 16 bytes of SHA-256(K, 0x4E, message), where K is a 32-byte key and message is the uncompressed tag, length and value list: the same bytes passed to `RtlCompressBuffer`, without the 8-byte value or any junk. The key probe confirms this: the hashed input and the compression input are byte-identical (307 bytes in the build shown below). Because it depends only on the key and the message, it works as a synthetic IV. Within one build, where the key, the 8-byte value and the junk lengths are fixed, the same message therefore gives the same body; this was observed directly, as each emulated stealer sent byte-identical bodies to all of its hostnames. Builds with another key or framing produce a different body for the same message.
3. An 8-byte value, the compressed message and a few junk bytes are XORed with a keystream whose 32-byte blocks are SHA-256(K, 0x4B, nonce, block counter as a 32-bit little-endian integer).
4. The body is a junk prefix, the nonce, a short gap and the ciphertext. The prefix, gap and tail lengths are fixed per build and vary between builds (prefix 0 to 28 bytes), which breaks fixed-offset network signatures.

![The late-2026 C2 encryption and the offline decoder's check (diagram; observed in emulation and decoding, not in captured traffic)](../figures/fig13_protocol.svg)

There is no separate message authentication code. What the nonce check does verify, for this paper's decoder, is narrow: that decrypting with this key at this layout gives an LZNT1 stream whose output hashes, with the same key, to the nonce in the body. That rules out a wrong key, a wrong offset or a corrupted body with overwhelming probability. It is not called authentication here, because the receiving server's behaviour was not observed. K is not stored as plain bytes in the stealer and was read from the emulated hash calls.

`tools/warden_c2_decode.py --v2 KEY` decodes a saved body offline: it tries each nonce position and gap, decompresses, and accepts a layout only when the recomputed nonce matches. To check the result independently, a second decoder was written from the description above in a different language with no shared code (`tools/js/warden_c2_decode_v2.js`, Node.js, its own LZNT1 and SHA-256 calls). Both were run on the bodies from the main emulation run, which were compressed by the emulator's own `RtlCompressBuffer`, not by this paper's code, and compared with the plaintext captured before compression in the separate key-probe run. Both decoders recovered that plaintext exactly for all 239 builds, and they agree with each other on all 239. The 37 builds compiled between 14 October and 7 November use neither `RtlCompressBuffer` nor BCrypt for their messages and were not decoded. *(Confirmed for 239 builds. That the server's replies use the same scheme is inferred.)*

![The key probe on one stealer: keystream inputs (tag 4B, nonce, counter), the key and the nonce input, then the decoder recovering the 307-byte message from the emulated body, with the nonce verified (terminal screenshot; emulator trace, then offline decoding)](../figures/screens/term_c2_decode_late2026.png)

![The Python and Node.js decoders give byte-identical output on one saved body; the loop repeats the comparison on the first body of each of the 239 builds, and the all-key check covers all 287 bodies (terminal screenshot; offline decoding of saved bodies)](../figures/screens/term_decoders_compared.png)

**Build profiles.** Grouping the 239 builds by key gives 81 profiles. Within a profile, the 8-byte value inside each message is also constant, and no key or value is shared between profiles. 27 profiles cover more than one sample and 22 more than one hostname. The largest covers 73 samples from 10 November to 3 December and 24 hostnames, nearly all of the `22<name>.website` series (22mardukcybernetics, 22abraxasnetwork, 22astarothnexus and others). Another covers the `<city>-city.club` names (malaga, liverpool, impala, orenburg), a third the `.cc` names trykow, tibow, tyhos, heret and tyroky. *(Confirmed from the decoded messages.)* A key that stays fixed while hostnames rotate is a stable fingerprint for a build profile, like the UUID build marker of the earlier builds. Reading a profile as one paying customer is an inference. 18 hostnames appear under two or more profiles (see *Shared hostnames* below). The table is in `data/new_samples_04Dec/c2_key_profiles.csv`.

![The largest key profiles: samples, hostnames, first and last public sighting, the start of the key and the first hostnames (terminal screenshot; derived from the decoded messages)](../figures/screens/term_c2_key_profiles.png)

## Build profiles and possible campaigns

The key profiles turn 239 unrelated-looking files into 81 build profiles. This section reads the larger profiles as possible campaigns. *(Counts confirmed from the files and the decoded messages; the campaign reading is inferred.)*

**Nothing else links them.** The loaders are made different on purpose. The 239 files have 220 different import hashes, 189 different icons and 218 different version-information blocks, each with a made-up vendor, product and file name such as "Sligiak Studio, sligiak-app.exe" or "Okiant Group Inc., ospoa.exe". No import hash is shared between two profiles. Within the largest profile, all 73 files have their own import hash and version block. File similarity, icons and metadata therefore do not group these samples, and the C2 key does. *(Confirmed.)*

![The 81 key profiles by size and recent activity, and the two hostnames shared by many keys (figure; grouping observed, campaign and seller-gate reading inferred)](../figures/fig14_profile_map.svg)

**The largest profile rotates a hostname every day or two.** Profile P01 (73 samples, first public sighting 10 November to 3 December) used 24 hostnames under `.website`, almost all invented science or mythology names: 22mardukcybernetics, 22abraxasnetwork and 22astarothnexus at first, then marinelifeexplorer, shiitaketech, cordycepslab and aspergilluswebsite, and from 28 November radiolaria, aureliaquantum, turritopsislabs, cyaneatechnologies and others, ending with chanterellesync\[.\]com on 3 December. After the first week, most names appear in samples for only one to three days before the next one takes over. Its loaders carry seven different run-gate words. *(Confirmed.)*

**Other profiles.** P02 (16 samples, 11 to 29 November) used `<city>-city.club` names, from malaga and liverpool to impala, impala2 and orenburg, and reserve-proxy1\[.\]club. P03 (15 samples, 14 November to 3 December) rotated short `.cc` names: trykow, tibow, tyhos, heret and tyroky. P04 (7 samples, 22 to 28 November) used sea-life `.website` names such as jellyfishnode, snailcache and squidbyte; it is the build in the screenshots above. 54 profiles have only one sample in this set. *(Confirmed.)*

![The 14 largest key profiles. Each dot is a sample at its first public sighting; lines show how long each hostname stayed in use (figure; observed)](../figures/fig11_campaign_timeline.png)

**Shared hostnames.** 18 hostnames appear under more than one profile: 10 under two, 6 under three, one under 8 and one under 15. The small overlaps, such as the `.cc` names trykow, tibow, heret and tyroky under P03 and one other profile each, fit one operator with a few build profiles. The two large ones do not. setorderta\[.\]rest is the only hostname of 15 profiles, almost all with one or two samples first seen between 14 and 22 November, and laperoter\[.\]rest is used by 8 profiles between 17 and 28 November. Fifteen different keys pointing at one hostname looks like a gate run for many customers, the same pattern as systemformating\[.\]rest at the end of three build profiles in August and September, and it fits the seller's "shared gates" offer. *(Overlap confirmed; shared seller gate inferred.)* setorderta\[.\]rest still resolved on 5 December.

**Still active.** 20 profiles, covering 148 samples, had new samples first seen in the last week before collection (27 November to 3 December), including P01, P02 and P03. Passive lookups on 5 December 2026 (DNS between 04:05 and 05:02 UTC, plus RDAP, crt.sh, OTX and urlscan; nothing was sent to the hostnames) show how short-lived this infrastructure is. *(Confirmed for that snapshot.)*

- **Registered just before use.** RDAP gives a creation date for 121 of the 141: 103 in November, 15 in October, one each in September and December 2026, and one in December 2012 (wxhd-gree\[.\]com, an old domain). Over those 121, the median gap from registration to the earliest YARAify sighting of a sample naming the hostname is 4 days; 49 were used within 3 days and 79 within a week, and none appear in a sample before they were registered. (Counting tria.ge submission dates as well, the median is 3 days.)
- **Mostly gone already.** The DNS answers fall into three exclusive groups that add up to 141: 23 NOERROR, 56 NXDOMAIN and 62 SERVFAIL. Registry status is a separate RDAP field that overlaps them: all 39 hostnames on registry hold are among the 56 NXDOMAIN. Of the 23 NOERROR, 9 had name servers but no address. 14 still returned an address: 9 on Cloudflare, one parked (barigamarketmaker\[.\]rest) and four whose Cloudflare-hosted records point elsewhere (setorderta\[.\]rest, barterry\[.\]skin, vimontix\[.\]mom and bivan-mix\[.\]mom). bivan-mix\[.\]mom points to 0.72.206.51, a range that cannot host a server, like the decoy records in Gen's list. Of the 39 on registry hold, 32 are in the `.website` series. Still resolving were two P01 names (bruzanelmori\[.\]website, registered 1 December, and chanterellesync\[.\]com). 12 of the 20 recently active profiles still had at least one resolving hostname.
- **Behind Cloudflare, invisible in CT.** 22 of the 23 hostnames that still had name servers used Cloudflare, and every urlscan result but one shows a Cloudflare address. Only 7 of the 141 have a certificate in crt.sh, so certificate transparency, a good pivot for the August domains, finds almost nothing here *(inferred: TLS ends at Cloudflare's edge)*.
- **One registrar per series.** 38 of the 42 `.website` names are at Dynadot; the `.rest` names at NameSilo; the `.club` names at Gname and Global Domain Group; the `.cc` names at NiceNIC and NameSilo.

For a defender this means blocklists of these hostnames age within days; the key profiles and the run-gate words are the longer-lived indicators.

![Registration, use and DNS state of the late-2026 hostnames (figure; observed on 5 December 2026)](../figures/fig15_infra_lifecycle.svg)

![The 5 December passive lookups, summarised from the saved results: HTTP status per service, then DNS, RDAP, crt.sh and OTX results for the 141 hostnames and tria.ge labels for the 277 samples (terminal screenshot; saved lookup results, nothing sent to the hostnames)](../figures/screens/term_passive_lookups.png)

**Delivery and follow-on payloads.** Public sandbox reports (tria.ge, 201 of the 277 samples) and submitter file names add the delivery side. *(Report contents confirmed; readings inferred.)*

- **P01 drops a HijackLoader installer after it runs.** tria.ge labels 35 samples HijackLoader: 28 in P01, 5 in P04, 1 each in P14 and P66. All 35 runs execute a dropped file and 34 download a PE. None of the 35 submitted files contains HijackLoader or Inno Setup code; they are ordinary Warden loaders. The HijackLoader stage is therefore fetched at run time, probably as a download-and-run task from the Warden server *(inferred)*. It is not a loader that delivers Warden. 47 of the 73 P01 samples were submitted as `kliulij.exe`, and 44 of the 53 samples in Whack.sh's "cloaked malware" pulses, files served only to residential or mobile addresses, are P01.
- **The `.mom` profiles add a miner (sandbox-observed; link to the C2 inferred).** tria.ge reports XMRig for 13 of the 17 reported samples that use `.mom` hostnames (P06, P07, P16, P17, P46, P67 and two without a captured key) and for no other sample. All 13 download a PE, and only one contains XMRig itself. This fits one distributor who sells mining on top of stealing, with several build keys.
- **Lures.** File names point to cracked software, games and ClickFix: `Installer.zip` (P03), `Glacier.zip` (P05), `nexus launcher.zip` (P29), `Gta_6_Exe_File_Download.exe` and `Download_Movie_Maker_2.6_For_Windows_7.exe` (P08), and `kehr_clickfix.exe` (P19), matching the delivery methods Cyberint listed on 15 November (ClickFix lures, cracked software, game cheats). These are submitter-supplied names, not delivery URLs, which no keyless source exposed.
- **A caveat on one key, one customer.** The lure name `saguramo.exe` appears in five profiles (P02, P07, P17, P64 and P66). Either one distributor works for several customers, or one customer runs several keys. Together with the shared gates above, this is why the paper calls a key profile a build profile and treats "customer" as an inference.
- **Sandboxes mostly miss the family.** tria.ge labels 1 of the 201 as `warden_stealer`; 31 sit in OTX pulses that name Warden. Emulation and the key profiles find what family labels do not.

**Community release.** The 141 hostnames, 277 hashes and 81 key profiles (key, 8-byte value, hostnames, dates) are released as a defanged CSV and a STIX 2.1 bundle (418 indicators, one grouping per profile) in `release/`. The bundle passes the OASIS STIX 2.1 validator. A defender who captures a late-2026 Warden body can try every published key with the decoder: a match names the build profile even when the hostname is new.

![The STIX 2.1 bundle by object type (919 objects) and the OASIS validator in strict mode (terminal screenshot; validation of the released file)](../figures/screens/term_stix_validate.png)

**What the samples do not contain: AI targets.** None of the decoded string pools of eleven builds, from August to late November, contains the name or path of an AI app, and none of the 276 stealers re-run with the key probe opened a path under an AI app's folder. The AI targets arrive only in the configuration the server sends after the first check-in (VenzoV saw a sandbox run list Claude Desktop's folder). So static or sandbox analysis of a sample cannot tell whether a given build steals AI tokens; that has to be caught on the host, for example with the AI credential Sigma rule in this paper. *(Confirmed for the builds examined.)*

## Static extractor

`tools/warden_extract.py` takes loaders, stealer DLLs or memory dumps and prints JSON: loader format, alphabet, per-blob key and LZSS format, the rebuilt stealer's hash, C2 hostnames with their XOR keys, the build marker and its time, and optionally the decoded string pool. It needs only `pefile` and `capstone` and never runs the sample. On the nine samples it recovers the C2 hostnames and build marker from seven: all six format A and B loaders (including dd1c3b2b, whose header blob was not found, from its header-less body) and the fea95380 memory dump (by rebasing pointers through the relocation table). For the two jli.dll loaders it calls `tools/warden_jli_unpack.py`, which rebuilds their stealers from the constants recovered for each build, and reports their C2 hostnames from the decoded string tables. A `--table` switch prints one line per sample. All nine samples run in about 90 seconds on one core.

## Binary YARA rules

`rules/yara/warden_binary.yar` adds six rules:

| Rule | Matches |
|---|---|
| Warden_Stealer_Loader_Encoded_Payload | 5 of the 6 format A and B loaders: 1c852cc5, 55cd3d36, 74a28581, a24930f4, fdd903d0. Not dd1c3b2b, whose payload sits in a C++ host |
| Warden_Stealer_Stage2_DLL | The five stealer DLLs rebuilt from those five loaders (5 of 5) |
| Warden_Stealer_JLI_Sideload_Loader | Both jli.dll sideload loaders (2 of 2) |
| Warden_Stealer_JLI_Era_String_Codec | Both jli.dll loaders and both stealers rebuilt from them (4 of 4), by the codec constants |
| Warden_Stealer_Loader_Printable_Blob | All 6 format A and B loaders (6 of 6): the five above plus dd1c3b2b in its C++ host, by the run of several hundred thousand printable characters |
| Warden_Stealer_Loader_Backdated_Header_Timestamp | Hunting rule: the same 5 of 6 loaders (not dd1c3b2b), by a debug directory 1 to 40 days newer than the header |

![Which rule matches which sample and rebuilt stealer, and the clean-set result (figure; observed)](../figures/fig16_detection_coverage.svg)

The loader and stealer rules key on the build obfuscator rather than on strings, which change per build: conditional moves feeding an indirect `jmp` to a register, and rotate-computed jump targets, together with the long encoded text blob or the encoded string pool. None of the six rules matched any file in a clean set of 662 unique Windows PE files (counted by SHA-256 with `tools/clean_corpus_stats.py`). The first set, collected on 4 December, holds 206: 110 x64 PE files from public Python wheels, many of them Rust builds (ruff, uv, pydantic-core, cryptography, orjson, tokenizers), and the 96 binaries of the OpenJDK 25 Windows runtime from the jdk4py wheel, including a genuine jli.dll. The second, collected on 5 December from 16 more wheels (Qt, wxPython, OpenCV, SciPy, pywin32 and others), adds 456 new files. Earlier drafts gave 335 and 842; those counts included copies of the same files extracted twice and files that are not PE. Together the rules match eight of the nine samples and seven of the eight rebuilt stealers. Gaps: the fea95380 memory dump (a different obfuscation profile) and the header-less dd1c3b2b stealer body, which is not a valid PE.

![YARA 4.5 run: 21 hits across eight of the nine samples, then 0 hits across both clean sets, 662 unique PE files (terminal screenshot; rule test on files at rest)](../figures/screens/term_yara_samples_and_clean.png)

Listings L1 to L5 are in `data/reversing/listings.md`.

# ATT&CK mapping

Techniques are from MITRE ATT&CK Enterprise; DLL side-loading is filed under T1574.001 (Hijack Execution Flow: DLL) since side-loading was merged into it. "Code" means the behaviour was read in the decompiler or disassembly. "Strings" means only the decoded names were seen, so the use is inferred. Nothing here was observed at run time.

| Tactic | Technique | Evidence in this paper | Basis |
|---|---|---|---|
| Initial access, execution | T1204.004 Malicious Copy and Paste | private-installer\[.\]cc "PowerShell / Installer" page reached from gerhodd\[.\]com short links | Third-party scans; inferred |
| Execution | T1059.001 PowerShell | `powershell.exe -ex bypass -File` with `.ps1` (October and November builds) | Strings |
| Execution, defence evasion | T1218.007 Msiexec | `msiexec.exe` with `/qn /norestart` and `.msi` | Strings |
| Persistence, defence evasion | T1574.001 Hijack Execution Flow: DLL (side-loading) | Loader named jli.dll, built to sit next to a genuine java.exe | Code and file layout |
| Defence evasion | T1027.009 Embedded Payloads; T1027.013 Encrypted/Encoded File | Stealer DLL stored as shifted Base64 or base32 text, compressed, PE signatures zeroed | Code, confirmed by rebuilding |
| Defence evasion | T1140 Deobfuscate/Decode Files or Information | Decoder routine called three times per loader; per-string decoding in stage 2 | Code |
| Defence evasion | T1620 Reflective Code Loading | Stub links the mapped DLL into the PEB loader lists and runs its TLS callbacks | Code |
| Defence evasion | T1055 Process Injection | `Shell_TrayWnd`, `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread` (explorer.exe path) | Strings, plus Gen's report |
| Defence evasion | T1036 Masquerading | Made-up vendor names, versions and PDB paths per build; COFF header times back-dated by days | PE headers |
| Resource development | T1583.001 Acquire Infrastructure: Domains | Hostnames registered a median of 4 days before first use, one registrar per series, behind Cloudflare | RDAP, DNS |
| Defence evasion | T1480 Execution Guardrails | Newer loaders exit unless an environment variable with a per-build English name is set | Emulation |
| Defence evasion | T1497.001 System Checks | Hypervisor vendor strings (VMware, KVM, Xen, bhyve and others), anti-VM message box text, `VEN_1AF4` | Strings |
| Privilege escalation | T1134.002 Create Process with Token | `OpenProcessToken`, `DuplicateHandle`, `CreateProcessWithTokenW` | Strings |
| Discovery | T1614.001 System Language Discovery | `Keyboard Layout\Preload`, fits the claimed CIS geofence | Strings |
| Discovery | T1082 System Information Discovery; T1518 Software Discovery | `GetSystemFirmwareTable`, `EnumDisplayDevicesW`, `GlobalMemoryStatusEx`; the `Uninstall` registry keys with `DisplayName` and `DisplayVersion` | Strings |
| Credential access | T1555.003 Credentials from Web Browsers | `Login Data`, `Local State`, `app_bound_encrypted_key`, `key4.db`, `logins.json` | Strings and configuration |
| Credential access | T1539 Steal Web Session Cookie | `Network\Cookies`, `cookies.sqlite`, `.ROBLOSECURITY` | Strings |
| Credential access | T1552.001 Credentials in Files | AI agent, cloud and package-registry credential files in the configuration | Configuration |
| Collection | T1005 Data from Local System | Wallet, Steam and Roblox files and the Discord token prefix `dQw4w9WgXcQ:` | Strings and configuration |
| Collection | T1113 Screen Capture | `GetDC`, `CreateCompatibleBitmap`, `BitBlt`, `GetDIBits` | Strings |
| Collection, impact | T1115 Clipboard Data | Clipboard functions plus `bc1`, `ltc1`, `bitcoincash:` prefixes; ten clipper addresses in the configuration, five of them funded | Strings, configuration, on-chain |
| Collection | T1560.002 Archive via Library | `RtlCompressBuffer` with LZNT1 before sending | Code |
| Command and control | T1071.001 Web Protocols | WinHTTP `POST` to the C2 hostname, port 443 by default | Code |
| Command and control | T1001 Data Obfuscation | One-byte XOR per build profile on every message and reply (August and September builds) | Code |
| Command and control | T1573.001 Encrypted Channel: Symmetric Cryptography | SHA-256 counter keystream with a synthetic nonce and a key per build profile, inside HTTPS (late-2026 builds) | Emulation |
| Command and control | T1105 Ingress Tool Transfer | `certutil.exe -urlcache -split`, `curl.exe -fs -o`; 49 of 201 late-2026 sandbox runs download and run a further PE (HijackLoader chain, XMRig) | Strings; public sandbox reports |
| Impact | T1496 Resource Hijacking | XMRig follow-on payload in the `.mom` profiles (13 public sandbox runs; link to Warden C2 inferred) | Public sandbox reports |
| Exfiltration | T1041 Exfiltration Over C2 Channel | Collected data goes out in the same wrapped `POST` | Code |

# Detection

| File | Type | What it catches | Tested |
|---|---|---|---|
| warden_binary.yar | YARA (6 rules) | Format A and B loaders, rebuilt stealer DLLs, jli.dll sideload loaders and their stealers | Original samples: 8 of 9. Rebuilt stealer DLLs: 7 of 8. Clean files: 0 of 662 unique Windows PE files from PyPI Windows wheels and the OpenJDK runtime (206 in a first set, 456 more on 5 December, including Qt, wxPython, OpenCV, SciPy and pywin32), with a genuine OpenJDK jli.dll (an initial false-positive check, not a production rate). |
| warden_dynamic_config.yar | YARA | Decoded dynamic configuration in memory dumps or carved files | Matches the public config. No hits on a Linux /usr/bin corpus. |
| warden_ai_agent_credential_file_access.yml | Sigma | Non-owner process reading AI agent credential files | Converts to Splunk. Needs file-read telemetry. |
| warden_loader_jli_sideload_user_path.yml | Sigma | java.exe or javaw.exe loading an unsigned jli.dll from a user folder | Converts to Splunk. |
| warden_certutil_temp_msiexec_quiet.yml | Sigma | certutil -urlcache into Temp, or msiexec /i /qn /norestart from Temp | Converts to Splunk. |
| warden_c2_dns_query.yml | Sigma | DNS queries for the 258 published domains (Gen's 256, plus one each from SonicWall and secondary reporting). The Warden attribution is theirs, not re-verified here; the 141 hostnames from emulation are in the IOC release instead | Converts to Splunk. |

![sigma-cli with the Splunk backend converting the four Sigma rules; the DNS rule output is truncated and defanged for display (terminal screenshot; rule conversion only, not tested on live telemetry)](../figures/screens/term_sigma_convert.png)

The AI credential rule is the most useful one beyond Warden. Any infostealer that adds AI tools will touch the same files. That few legitimate programs other than the apps themselves read them is a hypothesis to test in each environment's file-read telemetry before alerting on the rule, not a measured property.

# Limitations

- Reproducibility is shown for the saved artefacts in the companion archive, not for the whole pipeline, and no other analyst has yet rerun the work (see Appendix B).
- The configuration analysed is one example from one point in time. Other customers' configurations will carry other wallets and may carry other targets.
- Field meanings marked inferred (header, flags, kind values, list b) need confirming against the stealer code.
- Explorer data can be incomplete, as the TRON totals show. Wallet totals are lower bounds.
- DNS state changes quickly. The certificate and DNS results for the nine original samples describe 2 December 2026; those for the 141 late-2026 hostnames describe 5 December 2026.
- Nine samples is a small set. The jli.dll unpacker uses keys recovered for each of the two known builds. A new build needs its seeds found again, though the method carries over.
- The C2 wrapper (type byte, per-profile XOR byte, LZNT1) was read in four builds only, and the fields inside the message were not mapped. This older-format decoder was tested on synthetic round trips only, because no capture of real Warden traffic was available. The late-2026 decoder is a different, stronger level of evidence: it was checked against 239 emulated request bodies, each matching the plaintext seen before compression. Neither decoder has been run on captured production traffic, so the reconstruction holds under the tested conditions and does not confirm every part of the live server protocol.
- The back-dated timestamp rule was checked against only 26 clean x64 executables with a debug directory. Some legitimate build systems write header times that do not match the debug directory, so it should be used for hunting. Mapping sample groups to versions 1.7, 1.8 and 1.9 is inferred from dates and code changes.
- Emulation gave C2 hostnames for 277 of 807 files. A hostname that a sample connects to in the emulator is a name in its code; it may be a decoy or a fallback, and it does not show a live server. Speakeasy is not Windows, so samples that stopped may behave differently on a real system. The 141 hostnames were checked passively once, on 5 December; RDAP returned nothing for 19 (CentralNic refused all requests for `.mom`, `.homes`, `.skin` and `.quest`), OTX passive DNS needs a login, so there is no IP history, and no keyless source linked a sample to a delivery URL. The delivery and follow-on payload findings rest on tria.ge's public reports and submitter file names, not on this paper's runs. The late-2026 decoder needs the build's key, which so far comes only from emulating that build; builds compiled before 7 November use a scheme that was not decoded. The key-profile grouping covers the 239 builds whose key was captured.
- crt.sh shows only publicly logged certificates. A domain fronted by Cloudflare with only edge certificates may show few or none. OTX and urlscan show what other people chose to report or scan, so a missing result is not evidence that a domain was unused. Blockchair refused the BCH lookup (temporary IP block), so the BCH result rests on one explorer.

# References

All accessed between 2 and 5 December 2026. Web addresses of the security reports are given as published; none are indicators.

1. Gen Threat Labs (Krejsa, Rubín), "Warden Stealer", 8 October 2026. https://www.gendigital.com/blog/insights/research/warden-stealer-rust-infostealer-analysis (archived copy: web.archive.org, 15 October 2026).
2. Gen Digital, public IOC repository, folder WardenStealer (hashes, 256 C2 domains, example configuration). https://github.com/gendigitalinc/ioc (state of 27 November 2026).
3. SonicWall Capture Labs, WardenStealer analysis, 6 November 2026. https://www.sonicwall.com/blog/a-technical-look-at-wardenstealer
4. VenzoV, "WardenStealer DeepDive", 1 December 2026. https://github.com/VenzoV/MalwareAnalysisReports/blob/main/WardenStealer/WardenStealerDeepDive.md (SHA-256 of the copy read: listed in `data/prior_work/README.md`).
5. Cyberint (A. Bleih), "WardenStealer Malware: Turning AI Access into an Underground Commodity", 15 November 2026. https://cyberint.com/blog/dark-web/wardenstealer-malware-turning-ai-access-into-an-underground-commodity/
6. SOC Prime, "Warden Stealer: the rapid rise of an infostealer with an appetite for AI agent data", October 2026. https://socprime.com/active-threats/warden-stealer-the-rapid-rise-of-an-infostealer-with-an-appetite-for-ai-agent-data/
7. Threadlinqs Intelligence, TL-2026-7184, 1 December 2026 (public listing; full queries paywalled).
8. KrakenLabs (Outpost24), first public notice, 24 July 2026, as reported by Cyber Press: https://cyberpress.org/new-warden-stealer-targets-330-apps/
9. abuse.ch YARAify, public rules `VIGIA_WARDENStealer_*` and sample lookups. https://yaraify.abuse.ch
10. Recorded Future Triage (tria.ge), public sandbox reports. https://tria.ge
11. AlienVault OTX, public pulses (including LTNA-Australia "Botnet_C2" and Whack.sh pulses). https://otx.alienvault.com
12. urlscan.io public scans and crt.sh certificate transparency search. https://urlscan.io, https://crt.sh
13. Mandiant, Speakeasy Windows emulator, version 2.1.0. https://github.com/mandiant/speakeasy
14. OASIS, STIX 2.1 validator. https://github.com/oasis-open/cti-stix-validator

# Appendix A: Indicators

All indicators are public. Domains are defanged. The full list of 258 domains and 1,049 Gen hashes is in the companion files.

- Configuration file (Gen example): `f03cd4abb35d302c2249fe33d76d4e32d8428ea86e2ca28b6a3e5957a3103ef9`
- Clipper addresses, in configuration order:
    - BTC `bc1qk8g89a63nnu0yv2r7z8qt7vwvgz8l8wka2tpnf`
    - ETH `0xE7Fd1e1Ae478eB2835Fa22457D9778678AF678ef`
    - TRX `TKLJrCwcnBqrH6B1sQ8YUaEfoY8UwKCLD6`
    - XMR `4AGw2pX6rohbdU2kYaDkQp3MrX4nciuRFJfRTqyzwvPLdMhppRL5Jws6w7iVDnkKCET52ysPmTBzfhJ11ztJijfJMQAFMMB`
    - SOL `CkPT8wStSfeZyAiDB9xgXQTHDorUXFaHX1qAJDqPuW3t`
    - TON `UQBV1xoybFKJH78aRMDS9X5WtBUutU-h89CQwv3QgCK7vGml`
    - LTC `ltc1qmffzuwklqau9kw8pzpakq6fckt5u0gjnm6xz40`
    - XRP `rBeMtZbkYfHAsXmjHHMVWfc1nXMbwCoR19`
    - ADA `addr1q8znd6q98fs5zqm2v6ywahmltfse9w2lv5ladthm4je47ln62yx3pw2n755cfl3fncjk0gjge8v8k0hut7kdkkte9s9srmc674`
    - BCH `qpc9nvgmgtu3sht2ym52e7llk8v6rf48ls6kr473ep`
- Samples analysed (SHA-256), with build marker and C2 hostnames:
    - `fdd903d07811d9e1c843a8c4527936468e54d827cf8cfcc4ff896792c9fced76`, marker `01a03de3-0272-7d94-ac10-f4fc3b182fc0`, systemformating\[.\]rest
    - `74a28581cdc96b69d58c1b2f640c2f3c6932d11eb4b53fb5bf9cf2e89ac30dd4`, marker `01a0570d-bf10-7a33-b460-f0d570b83531`, dexgqzmok\[.\]cloud, egyoast\[.\]cloud, systemformating\[.\]rest
    - `1c852cc5ab0847f57908869ad14b2c1385bec46a8377f67b779aada5a5d59dc0`, marker `01a064b9-f0a8-797e-b9fb-6daf771a4806`, kaliop-weda\[.\]club, boris-vlaga\[.\]club, lily-philips\[.\]club, systemformating\[.\]rest
    - `55cd3d36fdcc58016a64398357b2c9724a060da9f0d09266e537a61ec9552e4f` (labelled ACRStealer), same marker and hosts as 1c852cc5
    - `a24930f4cd5e31f065adac70def28a03d6b5b449fd0ba417d3d0f678ead3e4e5`, marker `01a0ac9e-90ab-7374-b3ce-ebdd71b5b03a`, wosback\[.\]cc, kaiangelsystems\[.\]rest
    - `dd1c3b2bfe32b41902ffe875e568f52f44f0900209b9cb447c9ae4444a5dce4e`, marker `01a0e440-f2bd-70ff-ba34-23ab3246e21d`, skibidistealer\[.\]team
    - `fea9538084b70e9681fd8104b9319792c4d8c2701ae145ec31dc26e7526f2ae0`, marker `01a10919-1f66-7567-9bd4-9a6c9544c6e5`, patduggan\[.\]com, modicontools\[.\]com
    - `f61de4d38d3422349be477f71adf431bc7318794abaa0587fa687e44ba863c37` (jli.dll loader), stealer `a3782955e8b341e490a8ce9ff0c3f5ca74d461b27e665cb913b7bc8ea6d6af06`, svinger\[.\]club
    - `0e0596763d99dfc8bc71c45a51c3a2a03e96c3cf7efcfade2926a29f30e0ad0b` (jli.dll loader), stealer `7a60e07eee9335c543545afa6ca30c9f66b3a7e22749d81ee862f0fe0fde2b2d`, mikklon\[.\]info
- Additional hashes not in Gen's list: `f61de4d38d3422349be477f71adf431bc7318794abaa0587fa687e44ba863c37` (SonicWall), `0e0596763d99dfc8bc71c45a51c3a2a03e96c3cf7efcfade2926a29f30e0ad0b`, `241df5a4ee38658329025152807fcd69b7e40361428000bb56d14cadeb48b437` (Gen early build, named in its text).
- Related lure domains seen only through public scans (not in Gen's list): private-installer\[.\]cc, activation-gateway\[.\]com.
- C2 hostnames recovered by emulation from 277 late-2026 samples, none in Gen's list (141, alphabetical; sample hashes and dates in `data/new_samples_04Dec/emulation_c2_hosts.csv`, key profiles in `c2_key_profiles.csv`): 0411proklayod\[.\]com, 1111yodprokl\[.\]com, 1211yodprikl\[.\]com, 22abraxasnetwork\[.\]website, 22actenovmartin\[.\]website, 22astarothnexus\[.\]website, 22bratcxyhi\[.\]website, 22coccolith\[.\]website, 22ereshkigalsystems\[.\]website, 22mardukcybernetics\[.\]website, 22pensel\[.\]website, 22pup\[.\]website, abosdro-minimum\[.\]info, abrapertor\[.\]website, aspergilluswebsite\[.\]website, astana-city\[.\]club, aureliaquantum\[.\]website, aureliasystems\[.\]website, azunemirato\[.\]website, badabumchik\[.\]work, barigamarketmaker\[.\]rest, barterry\[.\]skin, baxenolira\[.\]website, beijing-city\[.\]club, belmorati\[.\]website, bezuramonti\[.\]website, bimbomhub\[.\]mom, biombi01\[.\]mom, bivan-mix\[.\]mom, blubbbiiirdico\[.\]org, blueupload\[.\]website, bruzanelmori\[.\]website, cassiopealabs\[.\]website, chanterellesync\[.\]com, christianbookexchange\[.\]com, cordycepslab\[.\]website, cyaneatechnologies\[.\]website, daeti\[.\]com, def-hub01\[.\]mom, deporanter\[.\]rest, derfhaertf\[.\]com, dfghdfhg\[.\]com, dhjkfhjkdfg-host\[.\]com, dimon1x2\[.\]mom, djemaimports\[.\]com, dobermaner\[.\]rest, doxlira\[.\]com, dxbar\[.\]forum, dxnoft\[.\]homes, dxshar\[.\]homes, dxyour\[.\]forum, emraldtop\[.\]org, fancy-turnip\[.\]com, fhgtrre\[.\]com, heret\[.\]cc, hheerosvd\[.\]com, homaglofago\[.\]info, huigavnishe\[.\]com, impala-city\[.\]club, impala2-city\[.\]club, informacion800\[.\]com, inuifv\[.\]com, jellyfishnode\[.\]website, jorik-hoster\[.\]com, laperoter\[.\]rest, latesrteroi\[.\]rest, leviathannetwork\[.\]website, limassol-city\[.\]club, liverpool-city\[.\]club, madrid-city\[.\]club, malaga-city\[.\]club, mantislab\[.\]website, marinelifeexplorer\[.\]website, mekopuf\[.\]com, mollusktech\[.\]website, moreltech\[.\]website, mukkik\[.\]forum, nautilix\[.\]website, newfkejr\[.\]org, newnewbibi\[.\]com, nsdiqadha\[.\]website, ntp-sync-wan\[.\]com, nyxcybersystems\[.\]website, opajfnhu\[.\]com, orenburg-city\[.\]club, osarakennus\[.\]com, otp-gateway-ae3bf\[.\]com, patchichocolate\[.\]com, phigerma\[.\]quest, phipixxy\[.\]vip, pi-suxa56\[.\]mom, pluginapi\[.\]rest, poseidonnet\[.\]website, proklayod1111\[.\]com, prolanderup\[.\]rest, quickfilebox\[.\]website, radiolaria\[.\]website, reserve-proxy1\[.\]club, rest-zone\[.\]rest, retolanter\[.\]rest, rezynjyy\[.\]vip, robwejf\[.\]org, rockstarr\[.\]work, routoo\[.\]cc, ryzyrvynn\[.\]com, sdfgdsghgdn\[.\]com, setorderta\[.\]rest, shellbyte\[.\]website, shiitaketech\[.\]website, shiny-autmn\[.\]net, sigmon-zz\[.\]mom, skynett10002\[.\]com, snailcache\[.\]website, soi-space\[.\]mom, sosyn-hq\[.\]mom, sosyn-tech\[.\]mom, squidbyte\[.\]website, stapbystep\[.\]rest, subsidis\[.\]cc, supremegods\[.\]website, tibow\[.\]cc, tomato-city\[.\]club, trykow\[.\]cc, turritopsislabs\[.\]website, tyhos\[.\]cc, tyroky\[.\]cc, ufaufarew1\[.\]org, uhbuhnini\[.\]com, uroker\[.\]casa, velqorixa\[.\]rest, vibok-01\[.\]mom, vilghelmshekspir\[.\]website, vimbab01\[.\]mom, vimontix\[.\]mom, vinip-xup\[.\]mom, wolfspideralgorithm\[.\]website, wrcreckler\[.\]info, wrestprower\[.\]info, wxhd-gree\[.\]com, yatewe\[.\]org, yoounqcc\[.\]com.

# Appendix B: Companion files

The companion archive holds the tools, rules, data, figures and the 327 saved C2 request bodies. It holds no samples. It is published at https://github.com/rkbrainstorms/warden-stealer-one-key-239-disguises and archived on Zenodo as https://doi.org/10.5281/zenodo.24917012 (version 1.0.1); cite that DOI for the files. **Two levels of reproduction apply.** From the archive alone, a reader can rerun the configuration parser, both decoders, the check of all 81 released keys against the saved bodies, the novelty manifest and the IOC release; on 5 December 2026 these reran in a fresh environment with identical output. Reproducing the full pipeline (sample collection, static unpacking, emulation, key probing, passive lookups and the clean-set YARA test) needs the samples fetched by SHA-256 from public sources, the PyPI wheels of the clean set, and lookups that will now return different results. The results are therefore reproducible for the saved artefacts; they have not been independently reproduced end to end by another analyst. `REPRODUCE.md` lists each step, its command and the expected output.

| File | Purpose |
|---|---|
| tools/warden_dyncfg_parse.py | Configuration parser |
| tools/warden_extract.py | Static extractor: loader unpacking, stealer strings, C2 hostnames, build marker |
| tools/warden_jli_unpack.py | Static unpacker for the two jli.dll sideload loaders |
| tools/warden_c2_decode.py | Offline decoder for saved C2 request bodies: the August and September wrapper (LZNT1, type byte, per-build XOR) and, with `--v2 KEY`, the late-2026 SHA-256 keystream format; self-test included |
| tools/make_timeline.py | Rebuilds the build timeline figure |
| tools/emulation/warden_emu.py | Emulates a late-2026 loader or stealer dump under Speakeasy (run inside a namespace with no network) and records the injected stealer and its WinHTTP calls |
| tools/make_c2_rotation.py | Rebuilds the C2 hostnames figure from the emulation results |
| data/new_samples_04Dec/emulation_results.json | Per-file emulation results for all 807 files, with a summary and the hostname table |
| tools/emulation/warden_c2_keyprobe.py | Re-runs a stealer in the emulator and records the message before compression and every SHA-256 input, which gives the build's key |
| data/new_samples_04Dec/c2_key_profiles.csv, .json | The 81 key profiles: key, 8-byte value, samples, hostnames, dates, run-gate words; per-sample decode results |
| data/prior_work/ | Pointer to the VenzoV report used for the comparison (URL, date read, SHA-256 of the copy) |
| tools/js/warden_c2_decode_v2.js | Independent second decoder for the late-2026 format (Node.js, no shared code) |
| data/new_samples_04Dec/campaigns.json | Per-profile campaign features: dates, hostname lifetimes, gate words, packers, import hashes, icons, version information |
| tools/make_story_svgs.py | Rebuilds the vector figures: configuration layout, loader unpacking flow, sample flow, chain, protocol, key-profile map and detection coverage |
| tools/make_story_figs.py | Rebuilds the infrastructure-lifecycle figure and the cover art |
| tools/make_novelty_manifest.py | Regenerates the novelty manifest table from the raw OTX responses |
| data/new_samples_04Dec/novelty_manifest_otx.csv | The same OTX table as CSV, one row per hostname |
| tools/check_all_bodies.py | Decodes the 287 saved bodies of the 239 key-captured builds with the released key and checks nonce, 8-byte value and offset. The archive holds 327 bodies; the other 40 come from builds with no captured key and are not covered by this check |
| data/new_samples_04Dec/c2_bodies/ | The 327 emulated C2 request bodies of 272 samples. 287 of them, from the 239 key-captured builds, are covered by the all-key check |
| tools/make_campaign_figs.py | Rebuilds the campaign timeline figure (fig11) |
| release/ | Community IOC release: defanged CSV and STIX 2.1 bundle of the 141 hostnames, 277 hashes and 81 key profiles, with a README |
| tools/clean_corpus_stats.py | Counts the clean false-positive corpus by unique SHA-256 |
| REPRODUCE.md | Exact commands and package versions to rerun every tool from a fresh environment |
| tools/make_ioc_release.py | Rebuilds the release from the data files |
| data/new_samples_04Dec/lookups_request/results/ | Passive lookups of 5 December: per-hostname DNS, RDAP, crt.sh, OTX and urlscan; per-sample YARAify, tria.ge and OTX; per-profile roll-up; raw responses and query logs |
| data/new_samples_04Dec/novelty_manifest.md | Novelty check for the 141 hostnames: sources, retrieval times, matching rules, the 23 unlabelled OTX matches |
| data/new_samples_04Dec/emulation_c2_hosts.csv | The 141 hostnames with sample counts and first and last public sighting |
| figures/screens/ | Screenshots of every tool used (Ghidra, extractor, unpacker, emulator, key probe, both decoders, YARA, Sigma, STIX validator, passive lookups, wallet data, crt.sh and urlscan.io), cropped, with red boxes on the key values; unannotated captures in `raw/` |
| tools/annotate_screens.py | Draws those red boxes from `figures/screens/raw/` |
| tools/lookups_brief.py | Prints the headline counts of the passive lookups from the saved results |
| tools/ghidra/ExportDecomp.java | Headless Ghidra script used to export decompiler output |
| data/reversing/ | Extractor results, jli.dll unpacking results and decoded strings, C2 comparison with Gen's list, listings, decompiler output |
| tools/infra_passive.py | Passive DNS, RDAP and crt.sh enrichment |
| tools/make_figures.py | Rebuilds every figure from the saved data |
| data/gen_example_config_targets.csv | All 309 targets with paths |
| data/wallets_raw/ | Raw explorer responses |
| data/infra/c2_domains_passive.csv | DNS and RDAP state of the 258 domains |
| rules/ | YARA and Sigma rules |
| provenance/Research_Log.md | Dated log of every step and source |
