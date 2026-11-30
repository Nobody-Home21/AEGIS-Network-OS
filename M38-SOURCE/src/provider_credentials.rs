//! Privileged, write-only provider credential custody. Configuration contains
//! references only; no credential value is included in status or audit output.
use crate::{ai::ProviderConfig, runtime::Snapshot, storage, updates};
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::{de::MapAccess, Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::Path,
    time::{Duration, Instant},
};

pub const MAX_CONFIGURED_REFERENCES: usize = 8;
pub const MAX_HISTORICAL_REFERENCES: usize = 128;
pub const MAX_VALUE_BYTES: usize = 4096;
pub const MAX_STORE_BYTES: u64 = 65_536;
const MAX_INTENT_BYTES: u64 = 196_608;
const STORE: &str = "provider-secrets.json";
const INTENT: &str = "provider-credentials-pending.json";

// Deliberately no Debug implementation for any type that can hold a value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Entry {
    Stored { value: String },
    Removed,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
struct Entries(BTreeMap<String, Entry>);
impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Entries;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a bounded credential-reference object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Entries, A::Error> {
                let mut map = BTreeMap::new();
                while let Some((name, value)) = a.next_entry::<String, Entry>()? {
                    if map.len() >= MAX_HISTORICAL_REFERENCES || map.insert(name, value).is_some() {
                        return Err(serde::de::Error::custom(
                            "invalid credential reference inventory",
                        ));
                    }
                }
                Ok(Entries(map))
            }
        }
        d.deserialize_map(Visitor)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Store {
    schema_version: u32,
    pub revision: u64,
    entries: Entries,
}
impl Default for Store {
    fn default() -> Self {
        Self {
            schema_version: 1,
            revision: 0,
            entries: Entries(BTreeMap::new()),
        }
    }
}

struct Legacy(BTreeMap<String, String>);
impl<'de> Deserialize<'de> for Legacy {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Legacy;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a legacy credential-reference object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Legacy, A::Error> {
                let mut map = BTreeMap::new();
                while let Some((name, value)) = a.next_entry::<String, String>()? {
                    if map.len() >= MAX_CONFIGURED_REFERENCES || map.insert(name, value).is_some() {
                        return Err(serde::de::Error::custom(
                            "invalid legacy credential inventory",
                        ));
                    }
                }
                Ok(Legacy(map))
            }
        }
        d.deserialize_map(Visitor)
    }
}

pub fn validate_value(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_VALUE_BYTES
        || value.trim().is_empty()
        || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        bail!("provider credential must contain 1-4096 printable ASCII bytes without control characters");
    }
    Ok(())
}

pub fn references(providers: &[ProviderConfig]) -> Result<BTreeSet<String>> {
    let mut result = BTreeSet::new();
    for provider in providers {
        provider.validate().map_err(anyhow::Error::msg)?;
        if let Some(name) = &provider.api_key_env {
            result.insert(name.clone());
        }
    }
    if result.len() > MAX_CONFIGURED_REFERENCES {
        bail!("at most eight configured credential references");
    }
    Ok(result)
}

impl Store {
    fn validate(&self) -> Result<()> {
        if self.schema_version != 1
            || self.entries.0.len() > MAX_HISTORICAL_REFERENCES
            || self
                .entries
                .0
                .values()
                .filter(|v| matches!(v, Entry::Stored { .. }))
                .count()
                > MAX_CONFIGURED_REFERENCES
        {
            bail!("invalid provider credential registry");
        }
        for (name, entry) in &self.entries.0 {
            crate::ai::validate_credential_reference(name)
                .map_err(|_| anyhow::anyhow!("invalid provider credential reference"))?;
            if let Entry::Stored { value } = entry {
                validate_value(value)?;
            }
        }
        Ok(())
    }
    fn validate_reference_capacity(&self, names: &BTreeSet<String>) -> Result<()> {
        let reserved_count = self
            .entries
            .0
            .keys()
            .chain(names.iter())
            .collect::<BTreeSet<_>>()
            .len();
        if reserved_count > MAX_HISTORICAL_REFERENCES {
            bail!("provider credential history cannot reserve all configured references; reuse an existing reference; removed-reference safeguards are never silently discarded");
        }
        Ok(())
    }
    fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let data = serde_json::to_vec(self)
            .map_err(|_| anyhow::anyhow!("cannot encode provider credential registry"))?;
        if data.len() as u64 > MAX_STORE_BYTES {
            bail!("provider credential registry exceeds its byte limit");
        }
        Ok(data)
    }
    pub(crate) fn decode(data: &[u8]) -> Result<Self> {
        if data.len() as u64 > MAX_STORE_BYTES {
            bail!("provider credential registry exceeds its byte limit");
        }
        // The legacy decoder only accepts string values, so it cannot reinterpret
        // a malformed versioned envelope as an older registry.
        let store = if let Ok(value) = serde_json::from_slice::<Store>(data) {
            value
        } else if let Ok(Legacy(map)) = serde_json::from_slice::<Legacy>(data) {
            Self {
                entries: Entries(
                    map.into_iter()
                        .map(|(k, value)| (k, Entry::Stored { value }))
                        .collect(),
                ),
                ..Self::default()
            }
        } else {
            bail!("provider credential registry is malformed");
        };
        store.validate()?;
        Ok(store)
    }
    fn bump(&mut self) -> Result<()> {
        self.revision = self
            .revision
            .checked_add(1)
            .context("provider credential revision exhausted")?;
        Ok(())
    }
    pub(crate) fn change(&self, name: &str, value: Option<&str>) -> Result<Self> {
        crate::ai::validate_credential_reference(name).map_err(anyhow::Error::msg)?;
        if let Some(value) = value {
            validate_value(value)?;
        }
        let mut next = self.clone();
        if !next.entries.0.contains_key(name) && next.entries.0.len() == MAX_HISTORICAL_REFERENCES {
            bail!("provider credential history is full; reuse an existing reference; removed-reference safeguards are never silently discarded");
        }
        next.entries.0.insert(
            name.to_owned(),
            match value {
                Some(value) => Entry::Stored {
                    value: value.to_owned(),
                },
                None => Entry::Removed,
            },
        );
        next.bump()?;
        next.encode()?;
        Ok(next)
    }
    fn source(&self, name: &str) -> &'static str {
        match self.entries.0.get(name) {
            Some(Entry::Stored { .. }) => "stored",
            Some(Entry::Removed) => "removed",
            None if std::env::var_os(name).is_some() => "environment",
            None => "missing",
        }
    }
    fn value(&self, name: &str) -> Result<String> {
        let value = match self.entries.0.get(name) {
            Some(Entry::Stored { value }) => value.clone(),
            Some(Entry::Removed) => {
                bail!("provider credential has been removed; provision a new value")
            }
            None => std::env::var(name)
                .map_err(|_| anyhow::anyhow!("provider credential is unavailable"))?,
        };
        validate_value(&value).map_err(|_| anyhow::anyhow!("provider credential is invalid"))?;
        Ok(value)
    }
    pub(crate) fn status(&self, providers: &[ProviderConfig], generation: u64) -> Result<Value> {
        let mut statuses = Vec::new();
        for reference in references(providers)? {
            let source = self.source(&reference);
            statuses.push(json!({"reference":reference,"provider_ids":providers.iter().filter(|p|p.api_key_env.as_deref()==Some(reference.as_str())).map(|p|p.id.clone()).collect::<Vec<_>>(),"source":source,"present":matches!(source,"stored"|"environment") && self.value(&reference).is_ok()}));
        }
        Ok(
            json!({"generation":generation,"credential_revision":self.revision,"credentials":statuses,"historical_references":self.entries.0.len(),"limits":{"configured_references":MAX_CONFIGURED_REFERENCES,"historical_references":MAX_HISTORICAL_REFERENCES,"value_bytes":MAX_VALUE_BYTES},"values_write_only":true,"rotation_applies_to_all_shared_references":true}),
        )
    }
}

fn read_private(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = updates::open_file(path, false, false)
        .map_err(|_| anyhow::anyhow!("provider credential file is unavailable or unsafe"))?;
    #[cfg(unix)]
    if file.metadata()?.mode() & 0o077 != 0 {
        bail!("provider credential file permissions must be 0600 or more restrictive");
    }
    if file.metadata()?.len() > limit {
        bail!("provider credential file exceeds its byte limit");
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow::anyhow!("cannot read provider credential file"))?;
    if bytes.len() as u64 > limit {
        bail!("provider credential file exceeds its byte limit");
    }
    Ok(bytes)
}
fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => bail!("cannot inspect provider credential storage"),
    }
}
pub(crate) fn lock(dir: &Path) -> Result<storage::ExclusiveLock> {
    updates::check_dir(dir)?;
    let file = updates::open_file(&dir.join("provider-credentials.lock"), true, false)?;
    #[cfg(unix)]
    if file.metadata()?.mode() & 0o077 != 0 {
        bail!("provider credential lock permissions are unsafe");
    }
    // A short exclusive lock conflict must not make concurrent credential
    // administration fail spuriously under host load. The deadline is monotonic
    // and never allows an unguarded operation: every successful caller still
    // holds exactly the same kernel lock through its full transaction.
    const WAIT: Duration = Duration::from_secs(2);
    const INTERVAL: Duration = Duration::from_millis(15);
    let started = Instant::now();
    loop {
        match file.try_lock_exclusive() {
            Ok(()) => return Ok(storage::ExclusiveLock::from_locked(file)),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::Interrupted =>
            {
                if started.elapsed() >= WAIT {
                    return Err(err).context(
                        "provider credentials are busy; retry after the current operation",
                    );
                }
                std::thread::sleep(INTERVAL.min(WAIT.saturating_sub(started.elapsed())));
            }
            Err(err) => return Err(err).context("cannot acquire provider credential lock"),
        }
    }
}
fn load_optional(dir: &Path) -> Result<Option<Store>> {
    let path = dir.join(STORE);
    if !exists(&path)? {
        return Ok(None);
    }
    Ok(Some(Store::decode(&read_private(&path, MAX_STORE_BYTES)?)?))
}
pub(crate) fn load(dir: &Path) -> Result<Store> {
    if exists(&dir.join(INTENT))? {
        bail!("provider credential recovery is pending");
    }
    Ok(load_optional(dir)?.unwrap_or_default())
}
fn write_private(dir: &Path, name: &str, bytes: &[u8], bound: u64) -> Result<()> {
    updates::check_dir(dir)?;
    let path = dir.join(name);
    if bytes.len() as u64 > bound {
        bail!("provider credential file exceeds its byte limit");
    }
    if exists(&path)? {
        read_private(&path, bound)?;
    }
    storage::atomic_bytes(&path, bytes)
        .map_err(|_| anyhow::anyhow!("cannot persist provider credentials"))?;
    #[cfg(test)]
    test_after_write(dir, name)?;
    Ok(())
}
pub(crate) fn save(dir: &Path, store: &Store) -> Result<()> {
    write_private(dir, STORE, &store.encode()?, MAX_STORE_BYTES)
}
/// Readback is an observation, not proof of parent-directory fsync completion.
/// Only these fixed labels may leave the private credential module.
pub(crate) fn write_readback(dir: &Path, previous: &Store, requested: &Store) -> &'static str {
    match load(dir) {
        Ok(actual) if actual == *requested => "requested",
        Ok(actual) if actual == *previous => "previous",
        _ => "unknown",
    }
}

pub(crate) fn recovery_pending(dir: &Path) -> Result<bool> {
    exists(&dir.join(INTENT))
}

pub struct ResolvedCredential {
    pub value: Option<String>,
    pub revision: u64,
}
/// Resolve once from one immutable registry snapshot. A removed or unavailable
/// configured reference returns an error, never None that could revive env.
pub fn resolve(dir: &Path, provider: &ProviderConfig) -> Result<ResolvedCredential> {
    provider.validate().map_err(anyhow::Error::msg)?;
    let Some(name) = &provider.api_key_env else {
        return Ok(ResolvedCredential {
            value: None,
            revision: 0,
        });
    };
    let store = load(dir)?;
    Ok(ResolvedCredential {
        value: Some(store.value(name)?),
        revision: store.revision,
    })
}
pub fn revision_for(dir: &Path, provider: &ProviderConfig) -> Result<u64> {
    if provider.api_key_env.is_none() {
        return Ok(0);
    }
    Ok(load(dir)?.revision)
}

/// Only configured values enter encrypted backup. Historical removal markers
/// remain so a restore cannot resurrect a previously removed environment key.
pub(crate) fn export_bytes(dir: &Path, providers: &[ProviderConfig]) -> Result<Option<Vec<u8>>> {
    let mut store = load(dir)?;
    let allowed = references(providers)?;
    for (name, entry) in &mut store.entries.0 {
        if !allowed.contains(name) && matches!(entry, Entry::Stored { .. }) {
            *entry = Entry::Removed;
        }
    }
    for name in &allowed {
        if !store.entries.0.contains_key(name) {
            if let Some(value) = std::env::var_os(name) {
                let value = value
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("provider credential is invalid"))?;
                validate_value(&value)
                    .map_err(|_| anyhow::anyhow!("provider credential is invalid"))?;
                store
                    .entries
                    .0
                    .insert(name.clone(), Entry::Stored { value });
            }
        }
    }
    if store.entries.0.is_empty() {
        return Ok(None);
    }
    Ok(Some(store.encode()?))
}
pub(crate) fn validate_backup(data: &[u8], providers: &[ProviderConfig]) -> Result<()> {
    let store = Store::decode(data)?;
    let allowed = references(providers)?;
    // Restore is a separate configuration ingress: a correctly authenticated
    // older archive must not reintroduce references that cannot be retired.
    store.validate_reference_capacity(&allowed)?;
    if store
        .entries
        .0
        .iter()
        .any(|(n, v)| matches!(v, Entry::Stored { .. }) && !allowed.contains(n))
    {
        bail!("backup contains an unconfigured provider secret");
    }
    Ok(())
}
/// Compatibility reader for callers that explicitly need stored values only.
/// Production inference uses resolve(), which also honors removal markers.
pub(crate) fn stored_values(
    dir: &Path,
    providers: &[ProviderConfig],
) -> Result<BTreeMap<String, String>> {
    let store = load(dir)?;
    let allowed = references(providers)?;
    let mut values = BTreeMap::new();
    for (name, entry) in store.entries.0 {
        if let Entry::Stored { value } = entry {
            if !allowed.contains(&name) {
                bail!("unconfigured provider secret");
            }
            values.insert(name, value);
        }
    }
    Ok(values)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema_version: u32,
    token: String,
    before_state: String,
    after_state: String,
    previous: Option<Store>,
    next: Store,
}
pub(crate) struct ConfigTransaction {
    token: String,
}
fn state_identity(snapshot: &Snapshot) -> Result<String> {
    Ok(storage::digest(&serde_json::to_vec(snapshot)?))
}
fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn decode_intent(dir: &Path) -> Result<Intent> {
    let intent: Intent =
        serde_json::from_slice(&read_private(&dir.join(INTENT), MAX_INTENT_BYTES)?)
            .map_err(|_| anyhow::anyhow!("provider credential recovery record is malformed"))?;
    if intent.schema_version != 1
        || intent.token.len() != 32
        || !intent.token.bytes().all(|b| b.is_ascii_hexdigit())
        || !digest(&intent.before_state)
        || !digest(&intent.after_state)
        || intent.before_state == intent.after_state
    {
        bail!("provider credential recovery record is invalid");
    }
    if let Some(previous) = &intent.previous {
        previous.validate()?;
    }
    intent.next.validate()?;
    Ok(intent)
}
pub(crate) fn begin_config_change(
    dir: &Path,
    before: &Snapshot,
    after: &Snapshot,
) -> Result<Option<ConfigTransaction>> {
    if exists(&dir.join(INTENT))? {
        bail!("provider credential recovery is pending");
    }
    let old_names = references(&before.providers)?;
    let names = references(&after.providers)?;
    let previous = load_optional(dir)?;
    let mut next = previous.clone().unwrap_or_default();
    let mut changed = false;
    for name in old_names.difference(&names) {
        if !matches!(next.entries.0.get(name), Some(Entry::Removed)) {
            next.entries.0.insert(name.clone(), Entry::Removed);
            changed = true;
        }
    }
    for (name, entry) in &mut next.entries.0 {
        if !names.contains(name) && matches!(entry, Entry::Stored { .. }) {
            *entry = Entry::Removed;
            changed = true;
        }
    }
    // An unset or environment-backed configured reference still needs a slot
    // for a future value/removal marker. Reserve that capacity before accepting
    // even an add-only configuration change; otherwise a full history could
    // admit a provider whose credential and final reference cannot be removed.
    // Include just-retired names above, and count shared references only once.
    next.validate_reference_capacity(&names)?;
    if !changed {
        return Ok(None);
    }
    next.bump()?;
    next.encode()?;
    let token = hex::encode(rand::random::<[u8; 16]>());
    let intent = Intent {
        schema_version: 1,
        token: token.clone(),
        before_state: state_identity(before)?,
        after_state: state_identity(after)?,
        previous,
        next,
    };
    let bytes = serde_json::to_vec(&intent)
        .map_err(|_| anyhow::anyhow!("cannot encode provider credential recovery record"))?;
    write_private(dir, INTENT, &bytes, MAX_INTENT_BYTES)?;
    if let Err(error) = save(dir, &intent.next) {
        recover_locked(dir, before, Some(&token))
            .context("provider credential rollback could not complete")?;
        return Err(error);
    }
    Ok(Some(ConfigTransaction { token }))
}
fn recover_locked(dir: &Path, snapshot: &Snapshot, expected: Option<&str>) -> Result<bool> {
    if !exists(&dir.join(INTENT))? {
        return Ok(false);
    }
    let intent = decode_intent(dir)?;
    if expected.is_some_and(|v| v != intent.token) {
        bail!("provider credential transaction identity changed");
    }
    let actual = state_identity(snapshot)?;
    if actual == intent.after_state {
        save(dir, &intent.next)?;
    } else if actual == intent.before_state {
        if let Some(previous) = &intent.previous {
            save(dir, previous)?;
        } else if exists(&dir.join(STORE))? {
            read_private(&dir.join(STORE), MAX_STORE_BYTES)?;
            fs::remove_file(dir.join(STORE))?;
        }
    } else {
        bail!("provider credential recovery does not match the committed state; preserve the journal for recovery");
    }
    fs::remove_file(dir.join(INTENT))?;
    File::open(dir)?.sync_all()?;
    Ok(true)
}
pub(crate) fn finish_config_change(dir: &Path, transaction: &ConfigTransaction) -> Result<()> {
    let snapshot: Snapshot = serde_json::from_slice(&updates::read_regular(
        &dir.join("state.json"),
        storage::MAX_STATE,
    )?)
    .map_err(|_| anyhow::anyhow!("committed provider configuration is unreadable"))?;
    if !recover_locked(dir, &snapshot, Some(&transaction.token))? {
        bail!("provider credential transaction record disappeared before completion");
    }
    Ok(())
}
/// Called before startup modifies pending policy, generations or expiring state.
pub(crate) fn recover_and_reconcile(dir: &Path, snapshot: &Snapshot) -> Result<bool> {
    let _lock = lock(dir)?;
    let mut changed = recover_locked(dir, snapshot, None)?;
    let allowed = references(&snapshot.providers)?;
    let Some(mut store) = load_optional(dir)? else {
        return Ok(changed);
    };
    let mut pruned = false;
    for (name, entry) in &mut store.entries.0 {
        if !allowed.contains(name) && matches!(entry, Entry::Stored { .. }) {
            *entry = Entry::Removed;
            pruned = true;
        }
    }
    if pruned {
        store.bump()?;
        save(dir, &store)?;
        changed = true;
    }
    Ok(changed)
}

// Faults exist only in the unit-test build, are consumed once on the calling
// thread, and match one exact temporary path. Production has no failpoint API.
#[cfg(test)]
#[derive(Clone, Copy)]
enum WriteFault {
    LateError,
    BreakAudit,
}
#[cfg(test)]
thread_local! {
    static WRITE_FAULT: std::cell::RefCell<Option<(std::path::PathBuf, &'static str, WriteFault)>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
fn test_after_write(dir: &Path, name: &str) -> Result<()> {
    let fault = WRITE_FAULT.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot
            .as_ref()
            .is_some_and(|(path, file, _)| path == dir && *file == name)
        {
            slot.take().map(|(_, _, fault)| fault)
        } else {
            None
        }
    });
    match fault {
        Some(WriteFault::LateError) => bail!("test-only late credential persistence failure"),
        Some(WriteFault::BreakAudit) => {
            fs::rename(
                dir.join("audit.jsonl"),
                dir.join("test-audit-before-fault.jsonl"),
            )?;
            fs::create_dir(dir.join("audit.jsonl"))?;
            Ok(())
        }
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{policy::Policy, runtime::Runtime};
    use std::os::unix::fs::PermissionsExt;

    const REF: &str = "AEGIS_SYNTHETIC_CREDENTIAL_UNIT";
    const FIRST: &str = "disposable-unit-value-first";
    const SECOND: &str = "disposable-unit-value-second";

    #[test]
    fn credential_lock_waits_for_a_short_owner_and_rejects_a_persistent_owner() {
        use std::thread;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider-credentials.lock");
        let held = crate::updates::open_file(&path, true, false).unwrap();
        held.try_lock_exclusive().unwrap();
        let shared = dir.path().to_owned();
        let (done, received) = std::sync::mpsc::channel();
        let waiter = thread::spawn(move || {
            let acquired = lock(&shared).expect("transient credential lock should be retried");
            done.send(()).unwrap();
            acquired
        });
        assert!(
            received.recv_timeout(Duration::from_millis(80)).is_err(),
            "a separate writer acquired a credential lock while it was owned",
        );
        fs2::FileExt::unlock(&held).unwrap();
        drop(held);
        received.recv_timeout(Duration::from_secs(3)).unwrap();
        drop(waiter.join().unwrap());

        let held = crate::updates::open_file(&path, true, false).unwrap();
        held.try_lock_exclusive().unwrap();
        let started = Instant::now();
        let error = lock(dir.path()).unwrap_err().to_string();
        assert!(error.contains("provider credentials are busy"), "{error}");
        assert!(started.elapsed() >= Duration::from_secs(2));
        fs2::FileExt::unlock(&held).unwrap();
        drop(held);
        assert!(lock(dir.path()).is_ok(), "the lock remains reusable after timeout");
    }

    #[test]
    #[cfg(unix)]
    fn credential_lock_rejects_a_symlink_without_retrying() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("target"), b"unrelated").unwrap();
        symlink("target", dir.path().join("provider-credentials.lock")).unwrap();
        let started = Instant::now();
        assert!(lock(dir.path()).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(std::fs::read(dir.path().join("target")).unwrap(), b"unrelated");
    }

    fn provider(reference: &str) -> ProviderConfig {
        let mut provider = ProviderConfig::example();
        provider.api_key_env = Some(reference.into());
        provider
    }
    fn snapshots() -> (Snapshot, Snapshot) {
        let mut before = Snapshot::new(Policy::example());
        before.providers = vec![provider(REF)];
        let mut after = before.clone();
        after.providers.clear();
        after.generation += 1;
        (before, after)
    }
    fn directory() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        storage::private_dir(directory.path()).unwrap();
        directory
    }
    fn configured_runtime() -> (tempfile::TempDir, Runtime) {
        let directory = directory();
        let runtime = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
        let generation = runtime.snapshot().unwrap().generation;
        runtime
            .set_providers(vec![provider(REF)], generation)
            .unwrap();
        (directory, runtime)
    }
    fn revision(runtime: &Runtime) -> (u64, u64) {
        let value = runtime.provider_credentials_status().unwrap();
        (
            value["generation"].as_u64().unwrap(),
            value["credential_revision"].as_u64().unwrap(),
        )
    }
    fn change(runtime: &Runtime, value: Option<&str>) -> Result<Value> {
        let (generation, revision) = revision(runtime);
        runtime.set_provider_credential(REF, value, generation, revision)
    }
    fn fault(directory: &tempfile::TempDir, name: &'static str, fault: WriteFault) {
        let path = directory.path().canonicalize().unwrap();
        assert_eq!(path, directory.path());
        assert!(path.starts_with(std::env::temp_dir()));
        WRITE_FAULT.with(|slot| {
            assert!(slot.borrow().is_none());
            *slot.borrow_mut() = Some((path, name, fault));
        });
    }
    fn assert_not_disclosed(directory: &Path, additional: &str) {
        assert!(!additional.contains(FIRST) && !additional.contains(SECOND));
        for name in ["state.json", "audit.jsonl", "test-audit-before-fault.jsonl"] {
            if let Ok(bytes) = fs::read(directory.join(name)) {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    !text.contains(FIRST) && !text.contains(SECOND),
                    "secret appeared in {name}"
                );
            }
        }
    }

    #[test]
    fn legacy_and_versioned_stores_reject_duplicates_unknown_fields_and_bad_values() {
        let legacy = Store::decode(format!("{{\"{REF}\":\"{FIRST}\"}}").as_bytes()).unwrap();
        assert_eq!(legacy.value(REF).unwrap(), FIRST);
        assert!(Store::decode(
            format!("{{\"{REF}\":\"{FIRST}\",\"{REF}\":\"{SECOND}\"}}").as_bytes()
        )
        .is_err());
        let encoded = legacy.encode().unwrap();
        assert!(Store::decode(&encoded).unwrap() == legacy);
        for data in [
            format!("{{\"schema_version\":1,\"revision\":0,\"entries\":{{\"{REF}\":{{\"state\":\"removed\"}},\"{REF}\":{{\"state\":\"removed\"}}}}}}"),
            "{\"schema_version\":1,\"revision\":0,\"entries\":{},\"unexpected\":true}".into(),
            "{\"schema_version\":2,\"revision\":0,\"entries\":{}}".into(),
            format!("{{\"{REF}\":\"{FIRST}\\n\"}}"),
            "{\"PATH\":\"not-a-provider-reference\"}".into(),
        ] {
            let error = Store::decode(data.as_bytes()).err().unwrap().to_string();
            assert!(!error.contains(FIRST));
        }
        for invalid in ["", " ", "line\nvalue", "nul\0value", "nonascii\u{e9}"] {
            assert!(validate_value(invalid).is_err());
        }
        assert!(validate_value(&"x".repeat(MAX_VALUE_BYTES)).is_ok());
        assert!(validate_value(&"x".repeat(MAX_VALUE_BYTES + 1)).is_err());
    }

    #[test]
    fn history_is_bounded_without_eviction_or_environment_resurrection() {
        let mut store = Store::default();
        for index in 0..MAX_HISTORICAL_REFERENCES {
            store = store
                .change(&format!("AEGIS_RETIRED_{index}"), None)
                .unwrap();
        }
        let encoded = store.encode().unwrap();
        assert!(store.change("AEGIS_NEW_REFERENCE", Some(FIRST)).is_err());
        assert_eq!(encoded, store.encode().unwrap());
        assert!(matches!(
            store.entries.0.get("AEGIS_RETIRED_0"),
            Some(Entry::Removed)
        ));
        let reused = store.change("AEGIS_RETIRED_0", Some(FIRST)).unwrap();
        assert_eq!(reused.entries.0.len(), MAX_HISTORICAL_REFERENCES);
        assert_eq!(reused.value("AEGIS_RETIRED_0").unwrap(), FIRST);
        let mut maximum = Store {
            revision: u64::MAX,
            ..Store::default()
        };
        assert!(maximum.bump().is_err());
    }

    #[test]
    fn reference_replacement_reserves_retired_and_unstored_names_before_writing() {
        let directory = directory();
        let mut store = Store::default();
        for index in 0..MAX_HISTORICAL_REFERENCES - 1 {
            store = store
                .change(&format!("AEGIS_RETIRED_{index}"), None)
                .unwrap();
        }
        save(directory.path(), &store).unwrap();
        let before_bytes = fs::read(directory.path().join(STORE)).unwrap();
        let (before, mut after) = snapshots();
        after.providers = vec![provider("AEGIS_NEW_REFERENCE")];
        let error = begin_config_change(directory.path(), &before, &after)
            .err()
            .unwrap();
        assert!(error
            .to_string()
            .contains("cannot reserve all configured references"));
        assert_eq!(
            fs::read(directory.path().join(STORE)).unwrap(),
            before_bytes
        );
        assert!(!directory.path().join(INTENT).exists());

        // Removing the existing unset reference fits its reserved final slot,
        // remains recoverable, and must leave its fallback suppression behind.
        after.providers.clear();
        let transaction = begin_config_change(directory.path(), &before, &after)
            .unwrap()
            .unwrap();
        storage::atomic_bytes(
            &directory.path().join("state.json"),
            &serde_json::to_vec(&after).unwrap(),
        )
        .unwrap();
        finish_config_change(directory.path(), &transaction).unwrap();
        let actual = load(directory.path()).unwrap();
        assert_eq!(actual.entries.0.len(), MAX_HISTORICAL_REFERENCES);
        assert!(matches!(actual.entries.0.get(REF), Some(Entry::Removed)));
        for index in 0..MAX_HISTORICAL_REFERENCES - 1 {
            assert!(matches!(
                actual.entries.0.get(&format!("AEGIS_RETIRED_{index}")),
                Some(Entry::Removed)
            ));
        }
        assert!(!directory.path().join(INTENT).exists());
    }

    #[test]
    fn stored_first_resolution_and_export_share_persistent_revocation() {
        let directory = directory();
        let reference = "AEGIS_SYNTHETIC_UNIT_RESOLUTION_ONLY";
        let provider = provider(reference);
        // This unique test-only variable is not shared by any other test.
        std::env::set_var(reference, "disposable-environment-value");
        struct Reset(&'static str);
        impl Drop for Reset {
            fn drop(&mut self) {
                std::env::remove_var(self.0);
            }
        }
        let _reset = Reset(reference);
        assert_eq!(
            resolve(directory.path(), &provider)
                .unwrap()
                .value
                .as_deref(),
            Some("disposable-environment-value")
        );
        let store = Store::default().change(reference, Some(FIRST)).unwrap();
        save(directory.path(), &store).unwrap();
        assert_eq!(
            resolve(directory.path(), &provider)
                .unwrap()
                .value
                .as_deref(),
            Some(FIRST)
        );
        let bytes = export_bytes(directory.path(), std::slice::from_ref(&provider))
            .unwrap()
            .unwrap();
        assert_eq!(
            Store::decode(&bytes).unwrap().value(reference).unwrap(),
            FIRST
        );
        let removed = store.change(reference, None).unwrap();
        save(directory.path(), &removed).unwrap();
        assert!(resolve(directory.path(), &provider).is_err());
        let bytes = export_bytes(directory.path(), std::slice::from_ref(&provider))
            .unwrap()
            .unwrap();
        assert!(matches!(
            Store::decode(&bytes).unwrap().entries.0.get(reference),
            Some(Entry::Removed)
        ));
        assert!(validate_backup(&bytes, &[provider]).is_ok());
        assert!(!String::from_utf8_lossy(&bytes).contains(FIRST));
        assert!(!String::from_utf8_lossy(&bytes).contains("disposable-environment-value"));
    }

    #[test]
    fn unsafe_permissions_links_corruption_and_pending_intents_fail_closed() {
        let directory = directory();
        let path = directory.path().join(STORE);
        let store = Store::default().change(REF, Some(FIRST)).unwrap();
        save(directory.path(), &store).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(resolve(directory.path(), &provider(REF)).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let other = directory.path().join("other");
        fs::hard_link(&path, &other).unwrap();
        assert!(load(directory.path()).is_err());
        fs::remove_file(&other).unwrap();
        fs::rename(&path, &other).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(load(directory.path()).is_err());
        assert!(save(directory.path(), &store).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing-private-target", &path).unwrap();
        assert!(load(directory.path()).is_err());
        fs::remove_file(&path).unwrap();
        storage::atomic_bytes(&path, b"invalid registry").unwrap();
        assert!(load(directory.path()).is_err());
        save(directory.path(), &store).unwrap();
        storage::atomic_bytes(&directory.path().join(INTENT), b"{}").unwrap();
        assert!(resolve(directory.path(), &provider(REF)).is_err());
        let before = fs::read(&path).unwrap();
        assert!(recover_and_reconcile(directory.path(), &snapshots().0).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn interrupted_pruning_recovers_both_sides_of_committed_snapshot() {
        for committed in [false, true] {
            let directory = directory();
            let (before, after) = snapshots();
            save(
                directory.path(),
                &Store::default().change(REF, Some(FIRST)).unwrap(),
            )
            .unwrap();
            storage::atomic_json(&directory.path().join("state.json"), &before).unwrap();
            let transaction = begin_config_change(directory.path(), &before, &after)
                .unwrap()
                .unwrap();
            assert!(load(directory.path()).is_err());
            assert!(matches!(
                load_optional(directory.path())
                    .unwrap()
                    .unwrap()
                    .entries
                    .0
                    .get(REF),
                Some(Entry::Removed)
            ));
            let actual = if committed { &after } else { &before };
            storage::atomic_json(&directory.path().join("state.json"), actual).unwrap();
            // Simulate process interruption: recovery uses only durable state,
            // not the in-memory transaction token.
            drop(transaction);
            assert!(recover_and_reconcile(directory.path(), actual).unwrap());
            assert!(!directory.path().join(INTENT).exists());
            let store = load(directory.path()).unwrap();
            if committed {
                assert!(matches!(store.entries.0.get(REF), Some(Entry::Removed)));
            } else {
                assert_eq!(store.value(REF).unwrap(), FIRST);
            }
        }
    }

    #[test]
    fn intent_before_candidate_write_and_absent_legacy_store_recover() {
        let directory = directory();
        let (before, after) = snapshots();
        let next = Store::default().change(REF, None).unwrap();
        let intent = Intent {
            schema_version: 1,
            token: "ab".repeat(16),
            before_state: state_identity(&before).unwrap(),
            after_state: state_identity(&after).unwrap(),
            previous: None,
            next,
        };
        write_private(
            directory.path(),
            INTENT,
            &serde_json::to_vec(&intent).unwrap(),
            MAX_INTENT_BYTES,
        )
        .unwrap();
        assert!(recover_and_reconcile(directory.path(), &before).unwrap());
        assert!(!directory.path().join(STORE).exists());
        write_private(
            directory.path(),
            INTENT,
            &serde_json::to_vec(&intent).unwrap(),
            MAX_INTENT_BYTES,
        )
        .unwrap();
        assert!(recover_and_reconcile(directory.path(), &after).unwrap());
        assert!(matches!(
            load(directory.path()).unwrap().entries.0.get(REF),
            Some(Entry::Removed)
        ));
    }

    #[test]
    fn foreign_state_token_or_missing_journal_never_adopts_or_erases_private_state() {
        let directory = directory();
        let (before, after) = snapshots();
        save(
            directory.path(),
            &Store::default().change(REF, Some(FIRST)).unwrap(),
        )
        .unwrap();
        let transaction = begin_config_change(directory.path(), &before, &after)
            .unwrap()
            .unwrap();
        let bytes = fs::read(directory.path().join(INTENT)).unwrap();
        let store = fs::read(directory.path().join(STORE)).unwrap();
        let mut unrelated = before.clone();
        unrelated.generation += 3;
        assert!(recover_and_reconcile(directory.path(), &unrelated).is_err());
        assert!(recover_locked(directory.path(), &after, Some("different-token")).is_err());
        assert_eq!(fs::read(directory.path().join(INTENT)).unwrap(), bytes);
        assert_eq!(fs::read(directory.path().join(STORE)).unwrap(), store);
        storage::atomic_json(&directory.path().join("state.json"), &after).unwrap();
        fs::remove_file(directory.path().join(INTENT)).unwrap();
        assert!(finish_config_change(directory.path(), &transaction).is_err());
    }

    #[test]
    fn startup_prunes_orphan_values_into_retained_removal_markers() {
        let directory = directory();
        let (_, after) = snapshots();
        save(
            directory.path(),
            &Store::default().change(REF, Some(FIRST)).unwrap(),
        )
        .unwrap();
        assert!(recover_and_reconcile(directory.path(), &after).unwrap());
        let store = load(directory.path()).unwrap();
        assert_eq!(store.revision, 2);
        assert!(matches!(store.entries.0.get(REF), Some(Entry::Removed)));
        assert!(!recover_and_reconcile(directory.path(), &after).unwrap());
    }

    #[test]
    fn audit_request_failure_prevents_change_and_blocks_later_mutations() {
        let (directory, runtime) = configured_runtime();
        change(&runtime, Some(FIRST)).unwrap();
        let before = fs::read(directory.path().join(STORE)).unwrap();
        fs::rename(
            directory.path().join("audit.jsonl"),
            directory.path().join("test-audit-before-fault.jsonl"),
        )
        .unwrap();
        fs::create_dir(directory.path().join("audit.jsonl")).unwrap();
        assert!(change(&runtime, Some(SECOND)).is_err());
        assert_eq!(fs::read(directory.path().join(STORE)).unwrap(), before);
        assert_eq!(runtime.status().unwrap()["mutation_blocked"], true);
        assert!(change(&runtime, None).is_err());
        assert_not_disclosed(
            directory.path(),
            &runtime.provider_credentials_status().unwrap().to_string(),
        );
    }

    #[test]
    fn completion_audit_failure_reports_committed_removal_without_reviving_value() {
        let (directory, runtime) = configured_runtime();
        change(&runtime, Some(FIRST)).unwrap();
        fault(&directory, STORE, WriteFault::BreakAudit);
        let result = change(&runtime, None).unwrap();
        assert_eq!(result["applied"], true);
        assert_eq!(result["audit_recorded"], false);
        assert_eq!(result["credentials"][0]["source"], "removed");
        assert_eq!(runtime.status().unwrap()["mutation_blocked"], true);
        assert!(resolve(directory.path(), &provider(REF)).is_err());
        assert!(change(&runtime, Some(SECOND)).is_err());
        assert_not_disclosed(directory.path(), &result.to_string());
        fs::remove_dir(directory.path().join("audit.jsonl")).unwrap();
        fs::rename(
            directory.path().join("test-audit-before-fault.jsonl"),
            directory.path().join("audit.jsonl"),
        )
        .unwrap();
        drop(runtime);
        let restarted = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
        assert_eq!(
            restarted.provider_credentials_status().unwrap()["credentials"][0]["source"],
            "removed"
        );
    }

    #[test]
    fn late_write_error_observes_removal_and_blocks_mutation_until_restart() {
        let (directory, runtime) = configured_runtime();
        change(&runtime, Some(FIRST)).unwrap();
        fault(&directory, STORE, WriteFault::LateError);
        let error = change(&runtime, None).unwrap_err().to_string();
        assert!(error.contains("readback is requested") && error.contains("uncertain"));
        assert_eq!(
            runtime.provider_credentials_status().unwrap()["credential_revision"],
            2
        );
        assert_eq!(
            runtime.provider_credentials_status().unwrap()["credentials"][0]["source"],
            "removed"
        );
        assert_eq!(runtime.status().unwrap()["mutation_blocked"], true);
        assert!(change(&runtime, Some(SECOND)).is_err());
        assert_not_disclosed(directory.path(), &error);
        drop(runtime);
        let restarted = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
        assert!(resolve(directory.path(), &provider(REF)).is_err());
        assert_eq!(
            restarted.provider_credentials_status().unwrap()["credential_revision"],
            2
        );
    }

    #[test]
    fn late_intent_write_error_preserves_recoverable_configuration_identity() {
        let (directory, runtime) = configured_runtime();
        change(&runtime, Some(FIRST)).unwrap();
        fault(&directory, INTENT, WriteFault::LateError);
        let generation = runtime.snapshot().unwrap().generation;
        assert!(runtime.set_providers(vec![], generation).is_err());
        assert_eq!(runtime.status().unwrap()["mutation_blocked"], true);
        assert!(runtime.provider_credentials_status().is_err());
        assert!(directory.path().join(INTENT).is_file());
        drop(runtime);
        let restarted = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
        assert_eq!(restarted.snapshot().unwrap().providers.len(), 1);
        assert_eq!(
            resolve(directory.path(), &provider(REF))
                .unwrap()
                .value
                .as_deref(),
            Some(FIRST)
        );
        assert!(!directory.path().join(INTENT).exists());
    }
}
