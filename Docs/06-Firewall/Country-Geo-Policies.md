# Country-based Geo filtering and CSV data management

## Geo policy basics

**Firewall > Country access** uses selected country address databases and explicit scope/action rules. The Geo importer stores selected CSV input in protected AEGIS storage and compiles typed IPv4/IPv6 address sets. The GUI's summary is metadata/coverage reporting, not a cryptographic attestation that each IP database entry is authoritative.

### GUI procedure

1. Obtain a licensed, current country CSV from a trusted source; verify source and update date.
2. Import the dataset using the dedicated Geo importer, choosing IPv4 or IPv6 where required.
3. Select an intended country action and narrow the scope to the necessary interfaces, chains and traffic direction.
4. Preview impact, stage/confirm policy, and test management exemptions and permitted return traffic.
5. Monitor database freshness and geographic match rates; an IP-to-country mapping is an approximation and may shift.

### Native import CLI

```sh
aegis geo-import --state-dir /var/lib/aegis/controller \
  --file /secure/country-v4.csv --family ipv4
# Repeat with v6 data if separately available:
aegis geo-import --state-dir /var/lib/aegis/controller \
  --file /secure/country-v6.csv --family ipv6
```

This imports into private storage; **it does not automatically activate a Geo block policy**. Use the GUI/API to assign and stage the country rule scope. Import must run in an approved maintenance context with correct file ownership and storage isolation.

### CLI toggle

```sh
sudo aegis cli --execute '/security/geo print'
sudo aegis cli --execute '/security/geo set enabled=yes'
sudo aegis cli --execute '/system/policy confirm id=<ID>'
```

The toggle is not a shortcut for selecting country datasets. Always establish adequate allowed management networks before enabling a broad country drop.

### Limits and lifecycle

Historical milestones increased the accepted CSV size. Read the current `src/geo.rs` maximums and the appliance's `GET /api/geo` for its effective capacity; backup size restrictions also depend on the selected datasets. Failed uploads, malformed CSV and unknown address ranges should be rejected instead of silently producing permissive zero coverage.

---

**UX7 implementation references:** `src/geo.rs`, `src/server.rs`, `src/main.rs`, `docs/M23-STREAMING-GEO-MIGRATION-NATIVE-ACCEPTANCE.md`.
