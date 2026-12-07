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

