# Passive lookups: 141 late-2026 C2 hostnames and 277 samples

Run on 5 Dec 2026 in the cloud environment "Warden research (passive lookups)". Passive only: no request was sent to any of the 141 hostnames. Keyless public services only. MalwareBazaar and any API key were not used.

Scripts (in `warden/tools/`): `lookups_141_277.py` (collection, resumable) and `lookups_141_277_summary.py` (builds the CSVs below from the raw JSON).

## Files

| File | What it holds |
|---|---|
| `hosts_141_summary.csv` | One row per hostname: DNS now (A, AAAA, NS), RDAP registrar, creation, expiry and status, crt.sh certificate count with first and last not_before, OTX pulse count, urlscan result count, how many of the 277 samples and which key profiles name it. Each lookup has its own UTC timestamp column. |
| `samples_277_summary.csv` | One row per sample: profile and C2 hosts (from the input), YARAify first seen, sightings, file names, VIGIA rules, ClamAV; tria.ge report count, first report time, file names, tags, family labels, signatures, max score; OTX pulse count and names; urlscan hash hits. Each source has its own UTC timestamp column. |
| `profiles_summary.csv` | Roll-up per key profile (CTI view): sample count, host count, hosts still resolving, sample first-seen range, domain creation range, top registrars and NS providers, file names seen. Profile blank = the 38 samples with no captured key. |
| `raw_hosts/HOST.json`, `raw_samples/SHA256.json` | Raw responses as returned, with a `*_ts` UTC time for every source. Hostnames in raw JSON are not defanged. |
| `query_log_hosts.csv`, `query_log_samples.csv` | Every HTTP request: UTC time, URL, HTTP status, bytes. |

Hostnames are defanged in every summary column whose name ends in `_defanged`.

## Query times (UTC, 5 Dec 2026) and results per source

| Source | Endpoint | First query | Last query | HTTP results |
|---|---|---|---|---|
| DNS (A, AAAA, NS) | dns.google DoH | 04:05:28 | 05:02:01 | 426 x 200 |
| RDAP | rdap.org, then the registry RDAP server it redirects to | 04:05:31 | 05:13:15 | 122 x 200, 87 x 403, 5 x 429, 1 x 404 (retries included) |
| crt.sh | crt.sh JSON, exact name, up to 5 tries | 04:05:41 | 05:14:55 | 142 x 200, 68 x 502, 4 x 404 (all 141 got an answer in the end) |
| OTX (domain) | indicators/domain/HOST/general | 04:05:33 | 05:02:03 | 142 x 200 |
| urlscan (domain) | search q=domain:HOST | 04:05:34 | 05:02:05 | 142 x 200 |
| YARAify | lookup_hash | 04:06:32 | 05:11:19 | 277 x 200 |
| OTX (file) | indicators/file/SHA256/general | 04:06:33 | 05:11:20 | 277 x 200 |
| urlscan (hash) | search q=hash:SHA256 | 04:06:33 | 05:11:20 | 277 x 200, 0 hits |
| tria.ge | public report search reports?q=sha256:H, then up to 3 report overview pages | 04:06:40 | 05:11:26 | 636 x 200 |

## Gaps and limits (confirmed)

- RDAP: CentralNic (`.mom`, `.homes`, `.skin`, `.quest`) answered 403 to every request from this environment, so 18 hostnames have no RDAP data. `otp-gateway-ae3bf[.]com` is not registered (RDAP 404).
- OTX passive DNS needs a login (403, "Authentication required"), so there is no historical IP data. urlscan history shows only Cloudflare front IPs for all but one host.
- tria.ge's API needs a key; the public HTML search and report pages were parsed instead. Delivery URLs and parent archives are not shown on those pages, so the "parent" evidence is limited to file names (for example `Installer.zip`, `Glacier.zip`, `nexus launcher.zip`).
- No keyless source tied a sample hash to a delivery URL: urlscan hash search found nothing, and the OTX feed pulses that list the hashes do not link hashes to URLs.
- DNS state is a snapshot at the times above. SERVFAIL usually means the domain has no working delegation (registry hold or removed NS); it is not proof of a takedown.
- File names from YARAify and tria.ge are submitter-supplied. Names like `2026-11-19_<md5>_cobalt-strike_icedid_ryuk_satacom` are a bulk submitter's naming scheme, not malware labels.
