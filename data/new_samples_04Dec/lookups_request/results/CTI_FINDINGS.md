# What the passive lookups add (CTI view), 5 Dec 2026

All numbers come from the CSVs in this folder. "Confirmed" = read straight from a public source. "Inferred" = our reading of it. Hostnames are defanged.

## A. Infrastructure lifecycle of the 141 hostnames

1. Registered just in time (confirmed). RDAP gives a creation date for 121 hosts: 103 created in November 2026, 15 in October, 1 in September, 1 on 1 Dec, and one old domain (`wxhd-gree[.]com`, 2012). Median gap from domain creation to the first public sample that names it: 4 days. 49 of 121 within 3 days, 79 within 7 days, none negative.
2. Short-lived (confirmed for the snapshot). At 04:05 to 05:02 UTC on 5 Dec: 56 NXDOMAIN, 62 SERVFAIL, 23 NOERROR, and only 14 hosts return an A record. 39 hosts carry an RDAP "hold" status (client or server hold), 32 of them `.website`.
3. Cloudflare-fronted (confirmed). 22 of the 23 hosts that still return NS records use Cloudflare name servers (the other is `barigamarketmaker[.]rest` on registrar.eu parking NS). Every urlscan result (58 hosts have one, 6 Nov to 4 Dec) shows a Cloudflare IP, except `shiny-autmn[.]net` (Hostinger and Host Europe IPv6).
4. Few certificates in CT logs (confirmed). Only 7 of 141 have any crt.sh entry (Let's Encrypt, GoDaddy, Google Trust Services). Inferred: TLS is terminated at Cloudflare with its edge certificates, so CT logs are a poor pivot for this family.
5. Registrar preference by series (confirmed). The `.website` series is almost all Dynadot (38 of 42). `.com`: NameSilo, Onamae, Dominet (HK). `.rest`: NameSilo. `.club`: Gname and Global Domain Group. `.cc`: NiceNIC and NameSilo.
6. Possibly compromised or repurposed domains (inferred): `wxhd-gree[.]com` (created 2012), `christianbookexchange[.]com` and `shiny-autmn[.]net` do not fit the throwaway pattern.

## B. Overlap with public feeds (matters for the "previously unlisted" claim)

7. 23 of the 141 hostnames already appear in automated OTX pulses by LTNA-Australia titled "Botnet_C2", first on 1 Nov 2026 (`supremegods[.]website`). Those pulses carry no family name. No Warden-labelled pulse (Cyberint, AlienVault, skocherhan, RENIC) lists any of the 141. Suggested wording: "141 hostnames not attributed to Warden in any public source we checked; 23 appear without a family label in one automated C2 feed."
8. 31 of the 277 samples sit in OTX pulses that do name Warden (Cyberint-based pulses from 16 Nov, skocherhan's MalwareBazaar-tag pulse of 25 Nov, a RENIC pulse of 17 Nov). tria.ge gives a `warden_stealer` family label to only 1 of the 201 samples it has reports for. Inferred: public sandboxes mostly miss the family, which strengthens the case for the static and emulation tooling.

## C. Delivery and campaign signals per key profile

9. P01 (the 22*.website series, 73 samples, 24 hosts) is the main distribution stream. tria.ge flags HijackLoader (IDAT Loader) in 28 of its 67 reported samples, with Inno Setup installer signatures in most of them; 47 of the 73 were submitted as `kliulij.exe`; 44 of the 53 samples in Whack.sh "cloaked malware" pulses (files that are only served to residential or mobile IPs) are P01. Inferred: P01 is one operator using a HijackLoader-style installer chain behind geo or IP cloaking. Reversing thread should check whether the HijackLoader label reflects a real HijackLoader stage or a tria.ge rule firing on the Warden loader.
10. The `.mom` series (profiles P06, P07, P16, P17, P46, P67 and two unkeyed samples) arrives with a cryptominer. tria.ge reports an XMRig payload for 13 of the 17 reported `.mom` samples, and for no sample outside `.mom`. Inferred: one distributor bundles Warden with XMRig, and uses several build keys.
11. Shared lure names cross profiles. `saguramo.exe` appears in P02, P07, P17, P64 and P66. Inferred: either one distributor serves several build keys, or the key is per-build rather than per-customer. This is a direct caveat for the "one key = one customer" reading.
12. Lures seen in file names (confirmed as names only): `Installer.zip` (P03), `Glacier.zip`/`glaicer.exe` (P05), `nexus launcher.zip` (P29), `Download_Movie_Maker_2.6_For_Windows_7.exe` and `Gta_6_Exe_File_Download.exe` (P08), `StanentAgread-client.exe` (P04), `apple.exe` (P02), and `kehr_clickfix.exe` (P19). Inferred: cracked-software and game lures dominate; the ClickFix name matches the delivery Cyberint reported.
13. Activity window (confirmed): YARAify first seen runs from 29 Oct to 3 Dec 2026, peaking 14 to 25 Nov.

## D. Not available without a key or login

Delivery URLs, parent archives, historic IPs (OTX passive DNS needs login), MalwareBazaar context (excluded by rule), tria.ge API detail. See README.
