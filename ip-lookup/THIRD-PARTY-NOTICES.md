# Offline IP lookup data and code

The page reads bundled, prebuilt binary range indexes only after a valid query. It selects small shards for the queried IPv4/IPv6 prefix, searches in a Web Worker, and caches up to 12 shards within the page session. It does not download updates from the internet. Original source files are retained for provenance and offline rebuilding.

Run `python3 scripts/build-ip-db.py` from the repository to rebuild `ip-lookup/data/indexed/`. This uses only Python's standard library and the bundled files. The generated manifest records source SHA-256 digests. Dense networks are split into smaller shards; range endpoints and fields are preserved. Records without usable location or ASN fields are reported as no match.

## ip2region

- Upstream: https://github.com/lionsoul2014/ip2region
- Original query binding: `vendor/ip2region/` (previously adapted for browser in-memory xdb mode; retained as reference, not loaded by the current page).
- Original databases: `data/ip2region/ip2region_v4.xdb` and `data/ip2region/ip2region_v6.xdb`.
- License: Apache-2.0 OR MIT, upstream dual license text in `vendor/ip2region/LICENSE.md`.
- Derived indexes: `data/indexed/ip2region/`.
- Fields: country, province, city, ISP, ISO country code. Upstream data updates irregularly.

## DB-IP Lite Country

- Upstream: https://db-ip.com/
- Original: `data/dbip-country-lite-2026-11.csv.gz`, November 2026 IPv4 and IPv6 country ranges.
- License: CC BY 4.0, https://creativecommons.org/licenses/by/4.0/ . The page displays the required “IP Geolocation by DB-IP” link.
- Derived indexes: `data/indexed/dbip/`. Changes: binary encoding, prefix partitioning, omission of unknown `ZZ` records. Country fields are otherwise unchanged.

## IPtoASN

- Upstream: https://iptoasn.com/
- Original: `data/ip2asn-combined.tsv.gz`, downloaded 2026-12-01.
- License: PDDL 1.0, https://opendatacommons.org/licenses/pddl/1-0/ .
- Derived indexes: `data/indexed/iptoasn/`. Fields: ASN, country code and network organization. Unrouted records with no country or ASN are omitted.
- ASN country values describe the network's registration/mapping and may differ from geographic estimates.

Geolocation is approximate and does not identify a household or individual. These are fixed local snapshots; revisit upstream releases when refreshing the bundled files.
