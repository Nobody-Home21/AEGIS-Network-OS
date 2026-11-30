//! Uploaded IP2Location country data and independent geographic enforcement.
//!
//! The caller supplies uploaded bytes. No database path, country list, or network
//! lookup is embedded in the product. Decimal IPv6 endpoints never pass through
//! floating point or a JSON number. A geographical allow is deliberately not an
//! access-control accept: ordinary firewall and IPS stages still decide access.

use crate::{
    policy::{Management, Policy},
    storage,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};

pub const MAX_UPLOAD_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_RANGES: usize = 2_000_000;
pub const MAX_COMPILED_BYTES: usize = 192 * 1024 * 1024;
const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GeoFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnknownAction {
    #[default]
    Allow,
    Block,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GeoChain {
    Input,
    Forward,
    Output,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GeoDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GeoScope {
    pub id: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub chain: GeoChain,
    pub direction: GeoDirection,
    pub interfaces: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct GeoConfig {
    pub enabled: bool,
    pub database_sha256: Option<String>,
    /// Optional simultaneous IPv6 dataset. The primary field retains legacy
    /// IPv4 or IPv6-only support; the same family cannot be selected twice.
    pub ipv6_database_sha256: Option<String>,
    pub blocked_countries: Vec<String>,
    pub scopes: Vec<GeoScope>,
    pub unknown_action: UnknownAction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CountrySummary {
    pub code: String,
    pub name: String,
    pub range_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GeoDatabaseSummary {
    pub format_version: u32,
    pub sha256: String,
    pub bytes: usize,
    pub family: GeoFamily,
    pub row_count: usize,
    pub country_count: usize,
    pub unknown_range_count: usize,
    pub countries: Vec<CountrySummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CountryStatus {
    pub code: String,
    pub name: String,
    pub range_count: usize,
    /// Selected policy intent, independently of the global enable switch.
    pub blocked: bool,
    /// Effective geographic status; does not imply firewall authorization.
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoRange {
    pub start: u128,
    pub end: u128,
    pub country: String,
}

#[derive(Debug, Clone)]
pub struct GeoDatabase {
    pub summary: GeoDatabaseSummary,
    pub ranges: Vec<GeoRange>,
}

#[derive(Debug, Clone, Default)]
pub struct GeoBundle {
    pub ipv4: Option<GeoDatabase>,
    pub ipv6: Option<GeoDatabase>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoCoverage {
    pub ipv4: bool,
    pub ipv6: bool,
    pub ipv4_sha256: Option<String>,
    pub ipv6_sha256: Option<String>,
}

pub fn bundle_coverage(bundle: &GeoBundle) -> GeoCoverage {
    GeoCoverage {
        ipv4: bundle.ipv4.is_some(),
        ipv6: bundle.ipv6.is_some(),
        ipv4_sha256: bundle.ipv4.as_ref().map(|d| d.summary.sha256.clone()),
        ipv6_sha256: bundle.ipv6.as_ref().map(|d| d.summary.sha256.clone()),
    }
}

fn yes() -> bool {
    true
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn valid_interface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
}

pub fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn validate(config: &GeoConfig, interfaces: &[String]) -> Result<()> {
    ensure!(
        config.blocked_countries.len() <= 512,
        "too many selected countries"
    );
    ensure!(config.scopes.len() <= 64, "too many Geo scopes");
    for digest in config
        .database_sha256
        .iter()
        .chain(config.ipv6_database_sha256.iter())
    {
        ensure!(valid_digest(digest), "invalid Geo database digest");
    }
    ensure!(
        config.database_sha256.is_none() || config.database_sha256 != config.ipv6_database_sha256,
        "the same Geo dataset cannot occupy both family slots"
    );
    let mut selected = BTreeSet::new();
    for code in &config.blocked_countries {
        ensure!(country_code(code), "invalid Geo country code");
        ensure!(selected.insert(code), "duplicate selected Geo country");
    }
    let mut ids = BTreeSet::new();
    for scope in &config.scopes {
        ensure!(
            valid_id(&scope.id) && ids.insert(&scope.id),
            "invalid or duplicate Geo scope id"
        );
        ensure!(
            !scope.interfaces.is_empty() && scope.interfaces.len() <= 32,
            "Geo scope requires explicit interfaces"
        );
        ensure!(
            !matches!(
                (scope.chain, scope.direction),
                (GeoChain::Input, GeoDirection::Outbound)
                    | (GeoChain::Output, GeoDirection::Inbound)
            ),
            "Geo scope direction is incompatible with its chain"
        );
        let mut unique = BTreeSet::new();
        for interface in &scope.interfaces {
            ensure!(
                valid_interface(interface) && interfaces.contains(interface),
                "unknown or invalid Geo interface"
            );
            ensure!(unique.insert(interface), "duplicate Geo interface");
        }
    }
    if config.enabled {
        ensure!(
            config.database_sha256.is_some() || config.ipv6_database_sha256.is_some(),
            "Geo enforcement requires an imported database"
        );
        ensure!(
            config.scopes.iter().any(|s| s.enabled),
            "Geo enforcement requires an enabled explicit scope"
        );
    }
    Ok(())
}

fn country_code(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|c| c.is_ascii_uppercase())
}

fn decimal(s: &str, line: usize) -> Result<u128> {
    ensure!(
        !s.is_empty() && s.len() <= 39 && s.bytes().all(|c| c.is_ascii_digit()),
        "invalid decimal IP endpoint at row {line}"
    );
    s.parse::<u128>()
        .with_context(|| format!("IP endpoint overflows 128 bits at row {line}"))
}

/// Bounded RFC-4180-style record parser. Names may contain quoted commas and
/// escaped quotes, but not control characters or embedded newlines. All fields
/// (including unused higher-edition columns) have an explicit length bound.
fn records(
    mut bytes: &[u8],
    mut consume: impl FnMut(Vec<String>, usize) -> Result<()>,
) -> Result<()> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        bytes = &bytes[3..];
    }
    let mut record = Vec::new();
    let mut field = Vec::new();
    let mut quoted = false;
    let mut closed = false;
    let mut i = 0;
    let mut row = 1;
    while i < bytes.len() {
        let c = bytes[i];
        if quoted {
            if c == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    field.push(b'"');
                    i += 1;
                } else {
                    quoted = false;
                    closed = true;
                }
            } else {
                ensure!(
                    c >= 32 && c != 127,
                    "control character in Geo CSV row {row}"
                );
                field.push(c);
            }
        } else if c == b',' || c == b'\n' || c == b'\r' {
            record.push(
                String::from_utf8(std::mem::take(&mut field)).context("Geo CSV is not UTF-8")?,
            );
            closed = false;
            ensure!(record.len() <= 32, "too many Geo CSV columns at row {row}");
            if c != b',' {
                if c == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
                if !(record.len() == 1 && record[0].is_empty()) {
                    consume(std::mem::take(&mut record), row)?;
                } else {
                    record.clear();
                }
                row += 1;
            }
        } else if c == b'"' && field.is_empty() && !closed {
            quoted = true;
        } else {
            ensure!(!closed, "data after quoted field at Geo CSV row {row}");
            ensure!(
                c != b'"' && c >= 32 && c != 127,
                "invalid character in Geo CSV row {row}"
            );
            field.push(c);
        }
        ensure!(
            field.len() <= 4096,
            "Geo CSV field exceeds limit at row {row}"
        );
        i += 1;
    }
    ensure!(!quoted, "unterminated quoted Geo CSV field");
    if !field.is_empty() || !record.is_empty() || closed {
        record.push(String::from_utf8(field).context("Geo CSV is not UTF-8")?);
        consume(record, row)?;
    }
    Ok(())
}

pub fn parse_csv(bytes: &[u8], family: Option<GeoFamily>) -> Result<GeoDatabase> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_UPLOAD_BYTES,
        "Geo upload is empty or exceeds 128 MiB"
    );
    let mut ranges = Vec::new();
    let mut countries: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut width = None;
    let mut first_record = true;
    let mut largest = 0u128;
    records(bytes, |fields, row| {
        ensure!(
            (4..=32).contains(&fields.len()),
            "Geo CSV needs at least four columns at row {row}"
        );
        if first_record
            && fields[0].eq_ignore_ascii_case("ip_from")
            && fields[1].eq_ignore_ascii_case("ip_to")
        {
            ensure!(
                fields[2].eq_ignore_ascii_case("country_code")
                    && fields[3].eq_ignore_ascii_case("country_name"),
                "unrecognized Geo CSV header"
            );
            first_record = false;
            width = Some(fields.len());
            return Ok(());
        }
        first_record = false;
        ensure!(
            width.map(|n| n == fields.len()).unwrap_or(true),
            "inconsistent Geo CSV column count at row {row}"
        );
        width = Some(fields.len());
        ensure!(
            ranges.len() < MAX_RANGES,
            "Geo database exceeds range count limit"
        );
        let start = decimal(&fields[0], row)?;
        let end = decimal(&fields[1], row)?;
        ensure!(start <= end, "inverted Geo range at row {row}");
        let code = &fields[2];
        let name = &fields[3];
        ensure!(
            country_code(code) || code == "-",
            "invalid country code at row {row}"
        );
        ensure!(
            !name.trim().is_empty() && name.len() <= 256 && !name.chars().any(char::is_control),
            "invalid country name at row {row}"
        );
        ensure!(
            code != "-" || name == "-",
            "reserved country code requires reserved name at row {row}"
        );
        match countries.get_mut(code) {
            Some((existing, count)) => {
                ensure!(existing == name, "inconsistent name for country {code}");
                *count += 1;
            }
            None => {
                ensure!(countries.len() < 513, "too many countries in Geo database");
                countries.insert(code.clone(), (name.clone(), 1));
            }
        }
        largest = largest.max(end);
        ranges.push(GeoRange {
            start,
            end,
            country: code.clone(),
        });
        Ok(())
    })?;
    ensure!(!ranges.is_empty(), "Geo database contains no ranges");
    let family = family.unwrap_or(if largest <= u32::MAX as u128 {
        GeoFamily::Ipv4
    } else {
        GeoFamily::Ipv6
    });
    ensure!(
        family != GeoFamily::Ipv4 || largest <= u32::MAX as u128,
        "IPv4 Geo database contains out-of-family addresses"
    );
    ranges.sort_unstable_by_key(|r| (r.start, r.end));
    for pair in ranges.windows(2) {
        ensure!(
            pair[0].end < pair[1].start,
            "overlapping or duplicate Geo ranges are not permitted"
        );
    }
    let unknown_range_count = countries.remove("-").map(|(_, n)| n).unwrap_or(0);
    let countries: Vec<_> = countries
        .into_iter()
        .map(|(code, (name, range_count))| CountrySummary {
            code,
            name,
            range_count,
        })
        .collect();
    Ok(GeoDatabase {
        summary: GeoDatabaseSummary {
            format_version: FORMAT_VERSION,
            sha256: storage::digest(bytes),
            bytes: bytes.len(),
            family,
            row_count: ranges.len(),
            country_count: countries.len(),
            unknown_range_count,
            countries,
        },
        ranges,
    })
}

fn database_dir(dir: &Path) -> Result<PathBuf> {
    let root = dir.join("geo");
    storage::private_dir(&root)?;
    let databases = root.join("databases");
    storage::private_dir(&databases)?;
    Ok(databases)
}

/// Import validates everything before publishing immutable digest-named files.
/// The upload alone never changes the selected policy or live firewall.
pub fn import_csv(
    dir: &Path,
    bytes: &[u8],
    family: Option<GeoFamily>,
) -> Result<GeoDatabaseSummary> {
    let db = parse_csv(bytes, family)?;
    let root = database_dir(dir)?;
    let path = root.join(format!("{}.csv", db.summary.sha256));
    let metadata = root.join(format!("{}.json", db.summary.sha256));
    if metadata.exists() {
        let existing: GeoDatabaseSummary =
            serde_json::from_slice(&storage::read_bounded(&metadata, 1024 * 1024)?)?;
        ensure!(
            existing == db.summary,
            "existing Geo database identity conflicts with uploaded family"
        );
        // Explicitly uploading the exact committed bytes can repair a missing
        // or corrupted data file without changing its identity or policy.
        let valid = storage::read_bounded(&path, MAX_UPLOAD_BYTES as u64)
            .map(|data| storage::digest(&data) == db.summary.sha256)
            .unwrap_or(false);
        if !valid {
            if fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                anyhow::bail!("refusing to repair a symlinked Geo database");
            }
            storage::atomic_bytes(&path, bytes)?;
        }
        return Ok(existing);
    }
    if path.exists() {
        let orphan = storage::read_bounded(&path, MAX_UPLOAD_BYTES as u64)?;
        ensure!(
            storage::digest(&orphan) == db.summary.sha256,
            "orphan Geo data does not match its digest name"
        );
        storage::atomic_json(&metadata, &db.summary)?;
        return Ok(db.summary);
    }
    let mut retained = 0;
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().ends_with(".csv") {
            retained += 1;
        }
    }
    ensure!(retained < 8, "Geo database retention limit reached (8); remove an unreferenced dataset before importing another");
    // Metadata is published last. An interrupted orphan CSV is not an active
    // policy; it may be recovered by an explicit same-content reimport.
    storage::atomic_bytes(&path, bytes)?;
    if let Err(error) = storage::atomic_json(&metadata, &db.summary) {
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    Ok(db.summary)
}

pub fn load_database(dir: &Path, digest: &str) -> Result<GeoDatabase> {
    ensure!(valid_digest(digest), "invalid Geo database digest");
    let root = database_dir(dir)?;
    let summary: GeoDatabaseSummary = serde_json::from_slice(&storage::read_bounded(
        &root.join(format!("{digest}.json")),
        1024 * 1024,
    )?)?;
    ensure!(
        summary.format_version == FORMAT_VERSION && summary.sha256 == digest,
        "Geo database metadata identity mismatch"
    );
    let bytes =
        storage::read_bounded(&root.join(format!("{digest}.csv")), MAX_UPLOAD_BYTES as u64)?;
    ensure!(
        storage::digest(&bytes) == digest,
        "Geo database integrity check failed"
    );
    let db = parse_csv(&bytes, Some(summary.family))?;
    ensure!(
        db.summary == summary,
        "Geo database metadata disagrees with uploaded bytes"
    );
    Ok(db)
}

/// Bounded retained-upload catalog. Published metadata describes the imported
/// bytes; this listing does not replace load_database's integrity check.
/// An interrupted CSV-only import is included using inferred family solely so
/// it can be removed or explicitly reuploaded; it is not silently published.
pub fn stored_databases(dir: &Path) -> Result<Vec<GeoDatabaseSummary>> {
    let root = database_dir(dir)?;
    let mut digests = BTreeSet::new();
    let mut entries = 0;
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        entries += 1;
        ensure!(
            entries <= 256,
            "Geo retained-file catalog exceeds its bound"
        );
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(digest) = name
            .strip_suffix(".csv")
            .or_else(|| name.strip_suffix(".json"))
        {
            if valid_digest(digest) {
                ensure!(
                    entry.file_type()?.is_file(),
                    "retained Geo dataset must be an ordinary file"
                );
                digests.insert(digest.to_string());
            }
        }
    }
    let mut result = Vec::new();
    for digest in digests {
        let metadata = root.join(format!("{digest}.json"));
        let summary: GeoDatabaseSummary = if metadata.exists() {
            serde_json::from_slice(&storage::read_bounded(&metadata, 1024 * 1024)?)?
        } else {
            let bytes = storage::read_bounded(
                &root.join(format!("{digest}.csv")),
                MAX_UPLOAD_BYTES as u64,
            )?;
            ensure!(
                storage::digest(&bytes) == digest,
                "orphan Geo dataset integrity check failed"
            );
            parse_csv(&bytes, None)?.summary
        };
        ensure!(
            summary.format_version == FORMAT_VERSION
                && summary.sha256 == digest
                && summary.bytes <= MAX_UPLOAD_BYTES
                && summary.row_count > 0
                && summary.row_count <= MAX_RANGES
                && summary.country_count == summary.countries.len()
                && summary.country_count <= 512
                && summary.unknown_range_count <= summary.row_count,
            "retained Geo metadata is invalid"
        );
        let mut codes = BTreeSet::new();
        let mut ranges = summary.unknown_range_count;
        for country in &summary.countries {
            ensure!(
                country_code(&country.code)
                    && country.code != "-"
                    && codes.insert(&country.code)
                    && !country.name.trim().is_empty()
                    && country.name.len() <= 256
                    && !country.name.chars().any(char::is_control),
                "retained Geo country metadata is invalid"
            );
            ranges = ranges
                .checked_add(country.range_count)
                .context("Geo metadata range count overflow")?;
        }
        ensure!(
            ranges == summary.row_count,
            "retained Geo range counts are inconsistent"
        );
        result.push(summary);
    }
    Ok(result)
}

/// Remove only an exact unselected upload. The serialized controller caller
/// must protect current/pending policy references before invoking this helper.
pub fn remove_database(dir: &Path, digest: &str) -> Result<()> {
    ensure!(valid_digest(digest), "invalid Geo database digest");
    let root = database_dir(dir)?;
    let paths = [
        root.join(format!("{digest}.csv")),
        root.join(format!("{digest}.json")),
    ];
    for path in &paths {
        match fs::symlink_metadata(path) {
            Ok(metadata) => ensure!(
                metadata.is_file(),
                "refusing to remove a non-regular Geo dataset file"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    for path in paths {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    fs::File::open(&root)?.sync_all()?;
    Ok(())
}

pub fn countries(config: &GeoConfig, db: &GeoDatabase) -> Vec<CountryStatus> {
    db.summary
        .countries
        .iter()
        .map(|country| {
            let blocked = config.blocked_countries.contains(&country.code);
            CountryStatus {
                code: country.code.clone(),
                name: country.name.clone(),
                range_count: country.range_count,
                blocked,
                status: if config.enabled && blocked {
                    "blocked"
                } else {
                    "allowed"
                }
                .into(),
            }
        })
        .collect()
}

/// All selected files are loaded and verified together. Failure of one file
/// fails the entire bundle; live policy must never silently lose one family.
pub fn load_bundle(dir: &Path, config: &GeoConfig) -> Result<GeoBundle> {
    let mut bundle = GeoBundle::default();
    if let Some(digest) = &config.database_sha256 {
        let database = load_database(dir, digest)?;
        match database.summary.family {
            GeoFamily::Ipv4 => bundle.ipv4 = Some(database),
            GeoFamily::Ipv6 => bundle.ipv6 = Some(database),
        }
    }
    if let Some(digest) = &config.ipv6_database_sha256 {
        ensure!(
            bundle.ipv6.is_none(),
            "two IPv6 Geo datasets cannot be combined in one policy"
        );
        let database = load_database(dir, digest)?;
        ensure!(
            database.summary.family == GeoFamily::Ipv6,
            "the IPv6 Geo slot requires an IPv6 dataset"
        );
        bundle.ipv6 = Some(database);
    }
    Ok(bundle)
}

/// Country codes are a shared choice across both families. IPv4 naming wins
/// when two database editions use different display names for the same code;
/// range counts are combined and no country found in either file is omitted.
pub fn bundle_countries(config: &GeoConfig, bundle: &GeoBundle) -> Vec<CountryStatus> {
    let mut catalog = BTreeMap::<String, CountryStatus>::new();
    for database in bundle.ipv4.iter().chain(bundle.ipv6.iter()) {
        for country in countries(config, database) {
            if let Some(existing) = catalog.get_mut(&country.code) {
                existing.range_count += country.range_count;
            } else {
                catalog.insert(country.code.clone(), country);
            }
        }
    }
    catalog.into_values().collect()
}

fn address(family: GeoFamily, value: u128) -> String {
    match family {
        GeoFamily::Ipv4 => Ipv4Addr::from(value as u32).to_string(),
        GeoFamily::Ipv6 => Ipv6Addr::from(value).to_string(),
    }
}

fn append_set(output: &mut String, name: &str, family: GeoFamily, mut ranges: Vec<(u128, u128)>) {
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 || last.1.checked_add(1) == Some(start) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    output.push_str(&format!(
        "  set {name} {{ type {}_addr; flags interval;\n",
        if family == GeoFamily::Ipv4 {
            "ipv4"
        } else {
            "ipv6"
        }
    ));
    if !merged.is_empty() {
        output.push_str("    elements = { ");
        for (index, (start, end)) in merged.iter().enumerate() {
            if index != 0 {
                output.push_str(", ");
            }
            output.push_str(&address(family, *start));
            if start != end {
                output.push('-');
                output.push_str(&address(family, *end));
            }
        }
        output.push_str(" }\n");
    }
    output.push_str("  }\n");
}

/// The unique base-chain priority makes geographic denial independent of
/// ordinary allow rules and existing-connection shortcuts. It does not install
/// flow offload; callers must forbid acceleration that bypasses these hooks.
pub fn compile_nft(
    config: &GeoConfig,
    db: Option<&GeoDatabase>,
    interfaces: &[String],
) -> Result<String> {
    compile_databases(
        config,
        &db.into_iter().collect::<Vec<_>>(),
        interfaces,
        None,
    )
}

pub fn compile_bundle(
    config: &GeoConfig,
    bundle: &GeoBundle,
    interfaces: &[String],
) -> Result<String> {
    compile_bundle_context(config, bundle, interfaces, None)
}

fn policy_interfaces(policy: &Policy) -> Vec<String> {
    policy
        .effective_interfaces()
        .iter()
        .map(|i| i.name.clone())
        .collect()
}

/// Preserve only protected administration while leaving the main firewall and
/// every later enforcement stage responsible for final access authorization.
pub fn compile_policy(policy: &Policy, bundle: &GeoBundle) -> Result<String> {
    compile_bundle_context(
        &policy.geo,
        bundle,
        &policy_interfaces(policy),
        Some(&policy.management),
    )
}

fn compile_bundle_context(
    config: &GeoConfig,
    bundle: &GeoBundle,
    interfaces: &[String],
    management: Option<&Management>,
) -> Result<String> {
    ensure!(
        bundle
            .ipv4
            .as_ref()
            .is_none_or(|d| d.summary.family == GeoFamily::Ipv4)
            && bundle
                .ipv6
                .as_ref()
                .is_none_or(|d| d.summary.family == GeoFamily::Ipv6),
        "Geo bundle family slot mismatch"
    );
    let databases = bundle
        .ipv4
        .iter()
        .chain(bundle.ipv6.iter())
        .collect::<Vec<_>>();
    compile_databases(config, &databases, interfaces, management)
}

fn validate_management(management: &Management, interfaces: &[String]) -> Result<()> {
    ensure!(
        management.additional_interfaces.len() <= 31,
        "too many protected management interfaces"
    );
    let mut names = BTreeSet::new();
    for name in std::iter::once(&management.interface).chain(&management.additional_interfaces) {
        ensure!(
            valid_interface(name) && interfaces.contains(name) && names.insert(name),
            "invalid or duplicate protected management interface"
        );
    }
    ensure!(
        !management.networks.is_empty() && management.networks.len() <= 32,
        "invalid protected management network count"
    );
    for network in &management.networks {
        network
            .parse::<ipnet::IpNet>()
            .context("invalid protected management network")?;
    }
    ensure!(
        management.https_port > 0,
        "invalid protected management HTTPS port"
    );
    Ok(())
}

fn emit_management(output: &mut String, chain: GeoChain, management: &Management) -> Result<()> {
    let (device, address, port, reply) = match chain {
        GeoChain::Input => ("iifname", "saddr", "dport", ""),
        GeoChain::Output => ("oifname", "daddr", "sport", "ct direction reply "),
        GeoChain::Forward => return Ok(()),
    };
    let mut ports = BTreeSet::from([management.https_port]);
    if management.ssh_enabled {
        ports.insert(22);
    }
    let ports = if ports.len() == 1 {
        ports.first().unwrap().to_string()
    } else {
        format!(
            "{{ {} }}",
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let networks = management
        .networks
        .iter()
        .map(|s| s.parse::<ipnet::IpNet>())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for interface in std::iter::once(&management.interface).chain(&management.additional_interfaces)
    {
        for network in &networks {
            let family = if network.addr().is_ipv4() {
                "ip"
            } else {
                "ip6"
            };
            output.push_str(&format!("    {device} \"{interface}\" {family} {address} {} {reply}tcp {port} {ports} counter return comment \"geo:protected-management\"\n", network.trunc()));
        }
        if networks.iter().any(|n| n.addr().is_ipv6()) {
            // Neighbor discovery is required before an authorized IPv6 TCP
            // connection can exist. It is link-scoped, never forwarded, and
            // still reaches the main chain's ICMPv6 policy after this return.
            output.push_str(&format!("    {device} \"{interface}\" ip6 hoplimit 255 meta l4proto 58 icmpv6 code 0 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} counter return comment \"geo:protected-management-nd\"\n"));
        }
    }
    Ok(())
}

fn compile_databases(
    config: &GeoConfig,
    databases: &[&GeoDatabase],
    interfaces: &[String],
    management: Option<&Management>,
) -> Result<String> {
    validate(config, interfaces)?;
    if let Some(management) = management {
        validate_management(management, interfaces)?;
    }
    let mut output = String::from("# AEGIS Geo policy v1\n");
    if management.is_some() {
        output.push_str(&format!(
            "# management-sha256 {}\n",
            fingerprint(config, interfaces, management)?
        ));
    }
    output.push_str("add table inet aegis_geo\ndelete table inet aegis_geo\ntable inet aegis_geo {\n  comment \"aegis:geo:v1\"\n");
    if !config.enabled {
        output.push_str("}\n");
        return Ok(output);
    }
    ensure!(
        !databases.is_empty() && databases.len() <= 2,
        "active Geo database bundle is unavailable"
    );
    let requested = config
        .database_sha256
        .iter()
        .chain(config.ipv6_database_sha256.iter())
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let provided = databases
        .iter()
        .map(|d| d.summary.sha256.as_str())
        .collect::<BTreeSet<_>>();
    ensure!(
        requested == provided && provided.len() == databases.len(),
        "Geo policy/database bundle identity mismatch"
    );
    if let Some(digest) = &config.ipv6_database_sha256 {
        ensure!(
            databases
                .iter()
                .any(|d| d.summary.sha256 == *digest && d.summary.family == GeoFamily::Ipv6),
            "the IPv6 Geo slot requires an IPv6 dataset"
        );
    }
    ensure!(
        databases.len() != 2 || databases[0].summary.family != databases[1].summary.family,
        "Geo bundle contains a duplicate address family"
    );
    for code in &config.blocked_countries {
        ensure!(
            databases
                .iter()
                .any(|d| d.summary.countries.iter().any(|c| &c.code == code)),
            "selected country {code} is absent from the active database bundle"
        );
    }
    let selected = config
        .blocked_countries
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut families = Vec::new();
    for database in databases {
        let family = if database.summary.family == GeoFamily::Ipv4 {
            "ipv4"
        } else {
            "ipv6"
        };
        let protocol = if database.summary.family == GeoFamily::Ipv4 {
            "ip"
        } else {
            "ip6"
        };
        let suffix = if databases.len() == 1 {
            ""
        } else if database.summary.family == GeoFamily::Ipv4 {
            "4"
        } else {
            "6"
        };
        let blocked = format!("blocked{suffix}");
        let known = format!("known{suffix}");
        append_set(
            &mut output,
            &blocked,
            database.summary.family,
            database
                .ranges
                .iter()
                .filter(|r| selected.contains(r.country.as_str()))
                .map(|r| (r.start, r.end))
                .collect(),
        );
        if config.unknown_action == UnknownAction::Block {
            append_set(
                &mut output,
                &known,
                database.summary.family,
                database
                    .ranges
                    .iter()
                    .filter(|r| r.country != "-")
                    .map(|r| (r.start, r.end))
                    .collect(),
            );
        }
        ensure!(
            output.len() <= MAX_COMPILED_BYTES,
            "compiled Geo policy exceeds limit"
        );
        families.push((protocol, blocked, known, family));
    }
    for chain in [GeoChain::Input, GeoChain::Forward, GeoChain::Output] {
        let name = match chain {
            GeoChain::Input => "input",
            GeoChain::Forward => "forward",
            GeoChain::Output => "output",
        };
        output.push_str(&format!(
            "  chain {name} {{\n    type filter hook {name} priority -20; policy accept;\n"
        ));
        if let Some(management) = management {
            emit_management(&mut output, chain, management)?;
        }
        for scope in config
            .scopes
            .iter()
            .filter(|s| s.enabled && s.chain == chain)
        {
            let (device, address) = match scope.direction {
                GeoDirection::Inbound => ("iifname", "saddr"),
                GeoDirection::Outbound => ("oifname", "daddr"),
            };
            let devices = scope
                .interfaces
                .iter()
                .map(|s| format!("\"{s}\""))
                .collect::<Vec<_>>()
                .join(", ");
            if config.unknown_action == UnknownAction::Block {
                for (family, name) in [(GeoFamily::Ipv4, "ipv4"), (GeoFamily::Ipv6, "ipv6")] {
                    if !databases.iter().any(|d| d.summary.family == family) {
                        output.push_str(&format!("    {device} {{ {devices} }} meta nfproto {name} counter drop comment \"geo:{}:unknown:{name}:uncovered\"\n",scope.id));
                    }
                }
            }
            for (protocol, blocked, known, family) in &families {
                let suffix = if families.len() == 1 {
                    String::new()
                } else {
                    format!(":{family}")
                };
                output.push_str(&format!("    {device} {{ {devices} }} {protocol} {address} @{blocked} counter drop comment \"geo:{}:blocked{suffix}\"\n",scope.id));
                if config.unknown_action == UnknownAction::Block {
                    output.push_str(&format!("    {device} {{ {devices} }} {protocol} {address} != @{known} counter drop comment \"geo:{}:unknown{suffix}\"\n",scope.id));
                }
            }
        }
        output.push_str("  }\n");
    }
    output.push_str("}\n");
    ensure!(
        output.len() <= MAX_COMPILED_BYTES,
        "compiled Geo policy exceeds limit"
    );
    Ok(output)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompiledReceipt {
    version: u32,
    config_digest: String,
    nft_sha256: String,
    nft: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledGeo {
    pub nft: String,
    pub recovered: bool,
    pub database_error: Option<String>,
}

fn fingerprint(
    config: &GeoConfig,
    interfaces: &[String],
    management: Option<&Management>,
) -> Result<String> {
    let mut names = interfaces.to_vec();
    names.sort();
    if let Some(management) = management {
        return Ok(storage::digest(&serde_json::to_vec(&(
            FORMAT_VERSION,
            "protected-management-v1",
            config,
            names,
            management,
        ))?));
    }
    Ok(storage::digest(&serde_json::to_vec(&(
        FORMAT_VERSION,
        config,
        names,
    ))?))
}

fn receipt_path(dir: &Path, digest: &str) -> Result<PathBuf> {
    let root = dir.join("geo");
    storage::private_dir(&root)?;
    let compiled = root.join("compiled");
    storage::private_dir(&compiled)?;
    Ok(compiled.join(format!("{digest}.json")))
}

/// Call only after successful native application (or explicit lab commit).
/// Recovery is bound to this exact complete configuration and interface set.
pub fn remember_compiled(
    dir: &Path,
    config: &GeoConfig,
    interfaces: &[String],
    nft: &str,
) -> Result<()> {
    remember_context(dir, config, interfaces, nft, None)
}

pub fn remember_policy_compiled(dir: &Path, policy: &Policy, nft: &str) -> Result<()> {
    remember_context(
        dir,
        &policy.geo,
        &policy_interfaces(policy),
        nft,
        Some(&policy.management),
    )
}

/// Serialized controller callers pass the active and rollback policies. Their
/// exact recovery identities are never evicted; two additional recent receipts
/// support short operational history without unbounded compiled-set copies.
pub fn prune_policy_compiled(dir: &Path, protected: &[&Policy]) -> Result<serde_json::Value> {
    ensure!(
        protected.len() <= 8,
        "too many protected Geo recovery policies"
    );
    let mut pinned = BTreeSet::new();
    for policy in protected {
        let names = policy_interfaces(policy);
        validate(&policy.geo, &names)?;
        validate_management(&policy.management, &names)?;
        pinned.insert(fingerprint(&policy.geo, &names, Some(&policy.management))?);
    }
    let probe = receipt_path(dir, &"0".repeat(64))?;
    let root = probe
        .parent()
        .context("Geo compiled directory is unavailable")?;
    let mut entries = Vec::new();
    let mut scanned = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        scanned += 1;
        ensure!(
            scanned <= 256,
            "Geo recovery directory exceeds its bounded retention scan"
        );
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(digest) = name.strip_suffix(".json").filter(|s| valid_digest(s)) else {
            continue;
        };
        ensure!(
            entry.file_type()?.is_file(),
            "Geo recovery receipt is not an ordinary file"
        );
        let metadata = entry.metadata()?;
        let bytes =
            storage::read_bounded(&entry.path(), (MAX_COMPILED_BYTES + 1024 * 1024) as u64)?;
        let receipt: CompiledReceipt =
            serde_json::from_slice(&bytes).context("Geo recovery receipt is malformed")?;
        ensure!(
            receipt.version == FORMAT_VERSION
                && receipt.config_digest == digest
                && receipt.nft_sha256 == storage::digest(receipt.nft.as_bytes()),
            "Geo recovery receipt integrity is invalid"
        );
        let bound = receipt
            .nft
            .lines()
            .nth(1)
            .is_some_and(|s| s.starts_with("# management-sha256 "));
        validate_artifact(&receipt.nft, digest, bound)?;
        entries.push((
            metadata.modified()?,
            digest.to_string(),
            metadata.len(),
            entry.path(),
        ));
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut extras = 0;
    let (mut kept_count, mut kept_bytes, mut removed_count, mut removed_bytes) =
        (0usize, 0u64, 0usize, 0u64);
    for (_, digest, size, path) in entries {
        if pinned.contains(&digest) || extras < 2 {
            if !pinned.contains(&digest) {
                extras += 1;
            }
            kept_count += 1;
            kept_bytes += size;
        } else {
            fs::remove_file(path)?;
            removed_count += 1;
            removed_bytes += size;
        }
    }
    fs::File::open(root)?.sync_all()?;
    Ok(
        serde_json::json!({"kept_count":kept_count,"kept_bytes":kept_bytes,"removed_count":removed_count,"removed_bytes":removed_bytes,"protected_count":pinned.len(),"recent_extra_limit":2}),
    )
}

fn validate_artifact(nft: &str, digest: &str, protected: bool) -> Result<()> {
    ensure!(
        nft.len() <= MAX_COMPILED_BYTES && nft.starts_with("# AEGIS Geo policy v1\n"),
        "invalid compiled Geo artifact"
    );
    let marker = format!("# management-sha256 {digest}");
    ensure!(
        if protected {
            nft.lines().nth(1) == Some(marker.as_str())
        } else {
            !nft.lines()
                .nth(1)
                .is_some_and(|s| s.starts_with("# management-sha256 "))
        },
        "compiled Geo artifact management binding is invalid"
    );
    Ok(())
}

fn remember_context(
    dir: &Path,
    config: &GeoConfig,
    interfaces: &[String],
    nft: &str,
    management: Option<&Management>,
) -> Result<()> {
    validate(config, interfaces)?;
    if let Some(management) = management {
        validate_management(management, interfaces)?;
    }
    let config_digest = fingerprint(config, interfaces, management)?;
    validate_artifact(nft, &config_digest, management.is_some())?;
    let receipt = CompiledReceipt {
        version: FORMAT_VERSION,
        config_digest: config_digest.clone(),
        nft_sha256: storage::digest(nft.as_bytes()),
        nft: nft.into(),
    };
    storage::atomic_bytes(
        &receipt_path(dir, &config_digest)?,
        &serde_json::to_vec(&receipt)?,
    )
}

pub fn compile_or_recover(
    dir: &Path,
    config: &GeoConfig,
    interfaces: &[String],
) -> Result<CompiledGeo> {
    compile_or_recover_context(dir, config, interfaces, None)
}

pub fn compile_policy_or_recover(dir: &Path, policy: &Policy) -> Result<CompiledGeo> {
    compile_or_recover_context(
        dir,
        &policy.geo,
        &policy_interfaces(policy),
        Some(&policy.management),
    )
}

fn compile_or_recover_context(
    dir: &Path,
    config: &GeoConfig,
    interfaces: &[String],
    management: Option<&Management>,
) -> Result<CompiledGeo> {
    validate(config, interfaces)?;
    if let Some(management) = management {
        validate_management(management, interfaces)?;
    }
    if !config.enabled {
        return Ok(CompiledGeo {
            nft: compile_databases(config, &[], interfaces, management)?,
            recovered: false,
            database_error: None,
        });
    }
    let attempt = (|| {
        let bundle = load_bundle(dir, config)?;
        compile_bundle_context(config, &bundle, interfaces, management)
    })();
    match attempt {
        Ok(nft) => Ok(CompiledGeo {
            nft,
            recovered: false,
            database_error: None,
        }),
        Err(error) => {
            let digest = fingerprint(config, interfaces, management)?;
            let bytes = storage::read_bounded(
                &receipt_path(dir, &digest)?,
                (MAX_COMPILED_BYTES + 1024 * 1024) as u64,
            )
            .with_context(|| {
                format!(
                    "Geo database unavailable and no matching committed recovery exists: {error}"
                )
            })?;
            let receipt: CompiledReceipt =
                serde_json::from_slice(&bytes).context("Geo recovery artifact is malformed")?;
            ensure!(
                receipt.version == FORMAT_VERSION
                    && receipt.config_digest == digest
                    && receipt.nft_sha256 == storage::digest(receipt.nft.as_bytes())
                    && receipt.nft.len() <= MAX_COMPILED_BYTES
                    && receipt.nft.starts_with("# AEGIS Geo policy v1\n"),
                "Geo recovery artifact integrity or policy binding failed"
            );
            validate_artifact(&receipt.nft, &digest, management.is_some())?;
            Ok(CompiledGeo {
                nft: receipt.nft,
                recovered: true,
                database_error: Some(error.to_string()),
            })
        }
    }
}
