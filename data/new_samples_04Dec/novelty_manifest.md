# Novelty check: source manifest for the 141 C2 hostnames

Question: has any public source attributed one of the 141 hostnames recovered by emulation to Warden Stealer before this paper? This is a bounded search. A negative result covers only the sources and times below; it does not prove that no earlier attribution exists anywhere.

## Normalisation and matching

- Hostnames lower-cased, trailing dot removed, defanging (`[.]`) removed before comparison.
- Exact match on the full hostname, plus a match on the registered domain (last two labels; all 141 are registered domains with no subdomain).
- Each hostname counted once however many samples name it.

## Sources checked

| Source | What was compared | Retrieved (UTC) | Result |
|---|---|---|---|
| Gen Digital IOC repository, WardenStealer (github.com/gendigitalinc/ioc, state of 27 Nov 2026) | 256 C2 domains | 2026-12-02 17:30 | 0 of 141 (exact and registered-domain) |
| SonicWall, VenzoV, Threadlinqs TL-2026-7184 | svinger[.]club, mikklon[.]info and every domain in the VenzoV text | 2026-12-04 to 05 | 0 of 141 |
| Static extractor on the 20 other new samples | 28 hostnames | 2026-12-04 | 0 of 141 |
| Cyberint report, 15 Nov 2026 | 37 domains (36 under .tattoo, plus proklyod1211[.]com) | 2026-12-05 08:40 | 0 of 141; one naming look-alike (see paper) |
| AlienVault OTX, domain indicator API, all 141 | pulse names and authors | 2026-12-05 04:05 to 05:02 | 23 hostnames in pulses; all 23 only in LTNA-Australia "Botnet_C2" pulses with no family name; 0 in any Warden-named pulse |
| urlscan.io domain search, all 141 | scan tags and verdicts | 2026-12-05 04:05 to 05:02 | 58 hostnames have scans; the word Warden appears in none of the responses |
| tria.ge public reports for the 277 samples | family labels | 2026-12-05 04:06 to 05:11 | 1 of 201 reported samples labelled warden_stealer (a sample label, not a hostname attribution) |
| Web search for the busiest hostnames | page text | 2026-12-05 | nothing relevant |

Raw responses and per-request timestamps: `lookups_request/results/raw_hosts/`, `query_log_hosts.csv`.

## The 23 hostnames in OTX pulses

All of them are only in pulses by one OTX user, LTNA-Australia, titled "Botnet_C2 / date / Part n/m" (OTX uses a vertical bar as the separator). These are automated daily pulses, split into numbered parts when long; they carry the tag `botnet_c2` and no malware family. "From 1 November" in the paper means: the oldest of these pulses that lists any of the hostnames was created on 2026-11-01 at 14:49 UTC (supremegods[.]website). It is not the start of the feed itself, which was not checked.

Compared with the earliest YARAify sighting of a sample that names the hostname, the first pulse came earlier for 1 of the 23 hostnames and the same day or later for the rest.

Columns: pulse count as reported by OTX (`pulse_info.count`; all pulses were returned in one response, so there is no paging); author and label of the pulses; creation time (UTC) of the oldest and newest pulse; the date and part number printed in the oldest pulse's title (OTX pulse titles read "Botnet_C2 / date / Part n/m"; the part number is the feed's own splitting of a long daily list, not a query page; the title date is usually one day after the UTC creation time, which fits a feed run on Australian time); earliest YARAify sighting of a sample naming the hostname; time of the OTX query.

| Hostname | Pulse count | Author | Label | Oldest pulse created (UTC) | Oldest pulse: date in title | Oldest pulse: part | Newest pulse created (UTC) | First sample sighting | OTX queried (UTC) |
|---|---|---|---|---|---|---|---|---|---|
| supremegods[.]website | 7 | LTNA-Australia | Botnet_C2 | 2026-11-01 14:49 | Nov 2, 2026 | 1/2 | 2026-11-07 14:49 | 2026-10-29 | 2026-12-05 04:23:50 |
| dxnoft[.]homes | 7 | LTNA-Australia | Botnet_C2 | 2026-11-02 14:47 | Nov 3, 2026 | 1/3 | 2026-11-08 14:53 | 2026-11-01 | 2026-12-05 04:41:44 |
| dxyour[.]forum | 7 | LTNA-Australia | Botnet_C2 | 2026-11-02 14:47 | Nov 3, 2026 | 1/3 | 2026-11-08 14:53 | 2026-11-01 | 2026-12-05 04:43:32 |
| vinip-xup[.]mom | 7 | LTNA-Australia | Botnet_C2 | 2026-11-04 14:48 | Nov 5, 2026 | 1/3 | 2026-11-10 14:49 | 2026-11-01 | 2026-12-05 04:14:45 |
| 0411proklayod[.]com | 7 | LTNA-Australia | Botnet_C2 | 2026-11-11 14:51 | Nov 12, 2026 | 1/2 | 2026-11-17 14:48 | 2026-11-11 | 2026-12-05 04:05:33 |
| proklayod1111[.]com | 6 | LTNA-Australia | Botnet_C2 | 2026-11-12 14:50 | Nov 13, 2026 | 1/2 | 2026-11-17 14:48 | 2026-11-11 | 2026-12-05 04:48:43 |
| tyroky[.]cc | 7 | LTNA-Australia | Botnet_C2 | 2026-11-13 14:49 | Nov 14, 2026 | none | 2026-11-19 20:42 | 2026-11-14 | 2026-12-05 04:20:06 |
| sigmon-zz[.]mom | 10 | LTNA-Australia | Botnet_C2 | 2026-11-15 14:47 | Nov 16, 2026 | none | 2026-11-21 20:43 | 2026-11-14 | 2026-12-05 04:37:47 |
| laperoter[.]rest | 13 | LTNA-Australia | Botnet_C2 | 2026-11-19 08:46 | Nov 19, 2026 | 1/2 | 2026-11-25 08:44 | 2026-11-17 | 2026-12-05 04:51:28 |
| abosdro-minimum[.]info | 10 | LTNA-Australia | Botnet_C2 | 2026-11-20 20:43 | Nov 21, 2026 | 1/2 | 2026-11-27 08:48 | 2026-11-20 | 2026-12-05 04:14:19 |
| astana-city[.]club | 12 | LTNA-Australia | Botnet_C2 | 2026-11-24 08:44 | Nov 24, 2026 | 1/5 | 2026-11-30 20:47 | 2026-11-24 | 2026-12-05 04:16:23 |
| blueupload[.]website | 16 | LTNA-Australia | Botnet_C2 | 2026-11-26 20:46 | Nov 27, 2026 | 1/5 | 2026-12-03 08:47 | 2026-11-25 | 2026-12-05 04:30:20 |
| quickfilebox[.]website | 16 | LTNA-Australia | Botnet_C2 | 2026-11-27 20:47 | Nov 28, 2026 | 1/6 | 2026-12-04 08:43 | 2026-11-27 | 2026-12-05 04:47:46 |
| mukkik[.]forum | 12 | LTNA-Australia | Botnet_C2 | 2026-11-29 08:45 | Nov 29, 2026 | 1/6 | 2026-12-04 20:45 | 2026-11-28 | 2026-12-05 05:00:52 |
| radiolaria[.]website | 12 | LTNA-Australia | Botnet_C2 | 2026-11-29 08:45 | Nov 29, 2026 | 1/6 | 2026-12-04 20:45 | 2026-11-28 | 2026-12-05 04:47:18 |
| reserve-proxy1[.]club | 12 | LTNA-Australia | Botnet_C2 | 2026-11-29 08:45 | Nov 29, 2026 | 1/6 | 2026-12-04 20:45 | 2026-11-29 | 2026-12-05 04:46:55 |
| 22coccolith[.]website | 10 | LTNA-Australia | Botnet_C2 | 2026-11-30 08:46 | Nov 30, 2026 | 1/6 | 2026-12-04 20:45 | 2026-11-29 | 2026-12-05 04:10:41 |
| impala2-city[.]club | 10 | LTNA-Australia | Botnet_C2 | 2026-11-30 08:46 | Nov 30, 2026 | 1/6 | 2026-12-04 20:45 | 2026-11-29 | 2026-12-05 04:49:01 |
| aspergilluswebsite[.]website | 9 | LTNA-Australia | Botnet_C2 | 2026-12-01 08:44 | Dec 1, 2026 | 1/4 | 2026-12-04 20:44 | 2026-11-18 | 2026-12-05 04:15:50 |
| dobermaner[.]rest | 9 | LTNA-Australia | Botnet_C2 | 2026-12-01 08:44 | Dec 1, 2026 | 1/4 | 2026-12-04 20:44 | 2026-11-20 | 2026-12-05 04:39:40 |
| turritopsislabs[.]website | 9 | LTNA-Australia | Botnet_C2 | 2026-12-01 08:44 | Dec 1, 2026 | 1/4 | 2026-12-04 20:44 | 2026-11-30 | 2026-12-05 04:20:48 |
| vimbab01[.]mom | 9 | LTNA-Australia | Botnet_C2 | 2026-12-01 08:44 | Dec 1, 2026 | 1/4 | 2026-12-04 20:44 | 2026-11-19 | 2026-12-05 04:16:44 |
| bruzanelmori[.]website | 2 | LTNA-Australia | Botnet_C2 | 2026-12-04 08:43 | Dec 4, 2026 | 1/4 | 2026-12-04 20:44 | 2026-12-03 | 2026-12-05 04:30:46 |

The same table is in novelty_manifest_otx.csv (one row per hostname, same columns).
