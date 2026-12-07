# Warden Stealer, late-2026 builds: community IOC release

TLP:CLEAR. Released with the paper "One Key, 239 Disguises". Built by `tools/make_ioc_release.py`.

| File | Contents |
|---|---|
| warden_late2026_iocs.csv | 141 C2 hostnames (defanged), 277 sample SHA-256 hashes, 81 key profiles. Columns: type (hostname, sha256 or key_profile), value, samples, first_seen, last_seen (public first sighting), profiles (key profile IDs), key and id8 (key_profile rows only), hostnames (defanged; for sha256 and key_profile rows) |
| warden_late2026_stix21.json | The same as a STIX 2.1 bundle: 418 indicators, 81 groupings (one per key profile), relationships to the Warden Stealer malware object. Values are not defanged, because STIX patterns must be exact. Validated with the OASIS stix2-validator. |

How the data was made
- Samples: public files from abuse.ch YARAify (rules VIGIA_WARDENStealer_*), collected 4 December 2026.
- Hostnames: recovered by emulating each sample under Speakeasy in a Linux network namespace with no network. No hostname was contacted.
- Key profiles: the 32-byte C2 encryption key and the 8-byte value inside each message, read from the emulated SHA-256 calls and checked by decoding the message each emulated stealer produced (not captured network traffic) with two independent decoders, which both recovered the plaintext captured before compression (tools/warden_c2_decode.py --v2 and tools/js/warden_c2_decode_v2.js).

How to read it
- A hostname here is a name in a sample's code. It is not proof that a server was ever live there. Treat these as hunting leads.
- Samples that share a key profile come from the same build profile. Two hostnames (setorderta[.]rest, 15 profiles; laperoter[.]rest, 8) are shared by many profiles, which suggests gates run for several customers. Reading one profile as one customer or campaign is an inference.
- Novelty: none of the 141 hostnames was in Gen Threat Labs' published list of 256, in svinger[.]club or mikklon[.]info, or in the VenzoV and Threadlinqs reports, and no OTX, urlscan or tria.ge source names any of them as Warden, as checked on 5 December 2026. 23 of them appear without a family name in automated OTX "Botnet_C2" pulses by LTNA-Australia (the oldest such pulse was created 1 November 2026, 14:49 UTC; see data/new_samples_04Dec/novelty_manifest.md). On 5 December only 14 still resolved, so treat the hostnames as historical and use the keys to recognise new hostnames of the same build profiles.
