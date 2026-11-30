//! Bounded Suricata EVE input. Evidence timestamps remain source timestamps.
use crate::{policy::Evidence, storage};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
#[cfg(any(test, not(unix)))]
use std::fs;
use std::{
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom},
    net::IpAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const STATS_STALE_AFTER_SECONDS: u64 = 35;
pub const STATS_MAX_FUTURE_SKEW_SECONDS: u64 = 5;
const MAX_LINE_BYTES: usize = 65536;
const MAX_POLL_BYTES: u64 = 128 * 1024;
const CURSOR_ANCHOR_BYTES: usize = 64;

fn document(line: &[u8]) -> Result<Value> {
    if line.len() > MAX_LINE_BYTES {
        bail!("EVE line exceeds 64 KiB");
    }
    // Bound nesting before building a Value, including for ignored event types.
    let (mut depth, mut quoted, mut escaped) = (0u32, false, false);
    for &byte in line {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else if byte == b'"' {
            quoted = true;
        } else if byte == b'{' || byte == b'[' {
            depth += 1;
            if depth > 32 {
                bail!("EVE nesting exceeds 32 levels");
            }
        } else if byte == b'}' || byte == b']' {
            depth = depth.saturating_sub(1);
        }
    }
    let v: Value = serde_json::from_slice(line)?;
    if !v.is_object() {
        bail!("EVE record must be an object");
    }
    Ok(v)
}

fn source_time(v: &Value) -> Result<chrono::DateTime<chrono::FixedOffset>> {
    let raw_time = v["timestamp"]
        .as_str()
        .context("EVE timestamp is missing")?;
    let parsed = chrono::DateTime::parse_from_rfc3339(raw_time)
        .or_else(|_| chrono::DateTime::parse_from_str(raw_time, "%Y-%m-%dT%H:%M:%S%.f%z"))?;
    if parsed.timestamp() < 0 {
        bail!("negative event timestamp");
    }
    Ok(parsed)
}

pub fn parse_eve(line: &[u8]) -> Result<Option<Evidence>> {
    evidence_from_value(&document(line)?, line)
}

fn evidence_from_value(v: &Value, line: &[u8]) -> Result<Option<Evidence>> {
    let kind = v["event_type"]
        .as_str()
        .context("EVE event_type is missing")?;
    if !["alert", "dns", "flow", "tls", "anomaly"].contains(&kind) {
        return Ok(None);
    }
    let parsed = source_time(v)?;
    let timestamp = u64::try_from(parsed.timestamp()).context("negative event timestamp")?;
    let src = v["src_ip"].as_str().unwrap_or_default();
    let dst = v["dest_ip"].as_str().unwrap_or_default();
    if !src.is_empty() {
        src.parse::<IpAddr>()?;
    }
    if !dst.is_empty() {
        dst.parse::<IpAddr>()?;
    }
    let severity = if kind == "alert" {
        match v["alert"]["severity"].as_u64().unwrap_or(3) {
            1 => 9,
            2 => 7,
            _ => 4,
        }
    } else if kind == "anomaly" {
        5
    } else {
        1
    };
    let summary = match kind {
        "alert" => format!(
            "Suricata signature {}: {}. Action: {}",
            v["alert"]["signature_id"],
            v["alert"]["signature"].as_str().unwrap_or("unknown"),
            v["alert"]["action"].as_str().unwrap_or("unknown")
        ),
        "dns" => format!(
            "DNS {} {}",
            v["dns"]["rrname"].as_str().unwrap_or("record"),
            v["dns"]["rrtype"].as_str().unwrap_or("unknown")
        ),
        "tls" => format!(
            "TLS server name: {}",
            v["tls"]["sni"].as_str().unwrap_or("not observable")
        ),
        "flow" => format!(
            "Flow {} to {} bytes to server={} client={}",
            v["proto"].as_str().unwrap_or("unknown"),
            dst,
            v["flow"]["bytes_toserver"],
            v["flow"]["bytes_toclient"]
        ),
        _ => "Suricata protocol anomaly".to_string(),
    };
    let e = Evidence {
        id: format!("eve-{}", &storage::digest(line)[..32]),
        timestamp,
        source: "suricata".into(),
        kind: kind.into(),
        src_ip: src.into(),
        dst_ip: dst.into(),
        severity,
        summary: summary.chars().take(768).collect(),
    };
    e.validate().map_err(anyhow::Error::msg)?;
    Ok(Some(e))
}

/// Optional aggregate counters. A missing counter is never converted to zero.
/// The meaning of kernel_packets varies by capture mode; no loss rate is inferred.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SensorCounters {
    pub capture_kernel_packets: Option<u64>,
    pub capture_kernel_drops: Option<u64>,
    pub capture_kernel_ifdrops: Option<u64>,
    pub capture_errors: Option<u64>,
    pub decoder_packets: Option<u64>,
    pub decoder_bytes: Option<u64>,
    pub tcp_reassembly_gaps: Option<u64>,
    pub ips_nfq_errors: Option<u64>,
}

impl SensorCounters {
    fn values(self) -> [Option<u64>; 8] {
        [
            self.capture_kernel_packets,
            self.capture_kernel_drops,
            self.capture_kernel_ifdrops,
            self.capture_errors,
            self.decoder_packets,
            self.decoder_bytes,
            self.tcp_reassembly_gaps,
            self.ips_nfq_errors,
        ]
    }

    fn from_values(v: [Option<u64>; 8]) -> Self {
        Self {
            capture_kernel_packets: v[0],
            capture_kernel_drops: v[1],
            capture_kernel_ifdrops: v[2],
            capture_errors: v[3],
            decoder_packets: v[4],
            decoder_bytes: v[5],
            tcp_reassembly_gaps: v[6],
            ips_nfq_errors: v[7],
        }
    }

    fn delta(self, previous: Self) -> Self {
        let old = previous.values();
        Self::from_values(std::array::from_fn(|i| {
            self.values()[i]
                .zip(old[i])
                .and_then(|(a, b)| a.checked_sub(b))
        }))
    }

    fn regressed(self, previous: Self) -> bool {
        self.values()
            .into_iter()
            .zip(previous.values())
            .any(|(a, b)| a.zip(b).is_some_and(|(a, b)| a < b))
    }

    fn loss_counters(self) -> [Option<u64>; 3] {
        [
            self.capture_kernel_drops,
            self.capture_kernel_ifdrops,
            self.ips_nfq_errors,
        ]
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorAssessment {
    #[default]
    Unknown,
    Baseline,
    Fresh,
    Degraded,
    Stale,
    Unavailable,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LossObservation {
    #[default]
    Unknown,
    Historical,
    Detected,
    NoneInWindow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceResetReason {
    FirstOpen,
    FileMissing,
    FileReopened,
    FileReplaced,
    FileTruncated,
    CursorChanged,
    EngineRestartOrClockChange,
    CounterRegression,
    ReaderClockRegression,
}

/// Transient observations, not proof of inspection coverage or trusted evidence.
/// Call refresh(now) when returning a retained snapshot so a stopped reader cannot
/// leave its last observation looking fresh indefinitely.
#[derive(Debug, Clone, Serialize)]
pub struct SensorHealthSnapshot {
    pub assessment: SensorAssessment,
    pub loss_observation: LossObservation,
    pub source_epoch: u64,
    pub epoch_started_at: Option<u64>,
    pub last_reset_reason: Option<SourceResetReason>,
    pub file_present: bool,
    pub backlog_bytes: u64,
    pub partial_line_bytes: usize,
    pub discarding_oversized_line: bool,
    pub last_poll_at: Option<u64>,
    pub last_stats_received_at: Option<u64>,
    pub last_stats_source_at: Option<u64>,
    pub source_age_seconds: Option<u64>,
    pub receive_age_seconds: Option<u64>,
    pub stale_after_seconds: u64,
    pub clock_anomaly: bool,
    pub sensor_uptime_seconds: Option<u64>,
    pub valid_samples_in_epoch: u64,
    pub interval_seconds: Option<u64>,
    pub totals: SensorCounters,
    pub deltas: SensorCounters,
    pub sample_sha256: Option<String>,
    pub rejected_records_total: u64,
    pub stats_records_rejected_total: u64,
    pub stats_out_of_order_total: u64,
    pub stats_duplicate_records_total: u64,
    pub evidence_limited_total: u64,
    pub last_reader_error: Option<String>,
    pub last_stats_problem: Option<String>,
    pub rejections_since_valid_stats: u64,
}

impl Default for SensorHealthSnapshot {
    fn default() -> Self {
        Self {
            assessment: SensorAssessment::Unknown,
            loss_observation: LossObservation::Unknown,
            source_epoch: 0,
            epoch_started_at: None,
            last_reset_reason: None,
            file_present: false,
            backlog_bytes: 0,
            partial_line_bytes: 0,
            discarding_oversized_line: false,
            last_poll_at: None,
            last_stats_received_at: None,
            last_stats_source_at: None,
            source_age_seconds: None,
            receive_age_seconds: None,
            stale_after_seconds: STATS_STALE_AFTER_SECONDS,
            clock_anomaly: false,
            sensor_uptime_seconds: None,
            valid_samples_in_epoch: 0,
            interval_seconds: None,
            totals: SensorCounters::default(),
            deltas: SensorCounters::default(),
            sample_sha256: None,
            rejected_records_total: 0,
            stats_records_rejected_total: 0,
            stats_out_of_order_total: 0,
            stats_duplicate_records_total: 0,
            evidence_limited_total: 0,
            last_reader_error: None,
            last_stats_problem: None,
            rejections_since_valid_stats: 0,
        }
    }
}

impl SensorHealthSnapshot {
    pub fn refresh(&mut self, now: u64) {
        self.source_age_seconds = self.last_stats_source_at.map(|t| now.saturating_sub(t));
        self.receive_age_seconds = self.last_stats_received_at.map(|t| now.saturating_sub(t));
        self.clock_anomaly = self.last_poll_at.is_some_and(|t| t > now)
            || self.last_stats_received_at.is_some_and(|t| t > now)
            || self
                .last_stats_source_at
                .is_some_and(|t| t > now.saturating_add(STATS_MAX_FUTURE_SKEW_SECONDS));
        self.loss_observation = if self
            .deltas
            .loss_counters()
            .iter()
            .any(|v| v.is_some_and(|n| n > 0))
        {
            LossObservation::Detected
        } else if self
            .totals
            .loss_counters()
            .into_iter()
            .zip(self.deltas.loss_counters())
            .any(|(total, delta)| total.is_some_and(|n| n > 0) && delta.is_none())
        {
            LossObservation::Historical
        } else if self.deltas.loss_counters().iter().any(Option::is_some) {
            LossObservation::NoneInWindow
        } else {
            LossObservation::Unknown
        };
        self.assessment = if !self.file_present || self.last_reader_error.is_some() {
            SensorAssessment::Unavailable
        } else if self.clock_anomaly {
            SensorAssessment::Degraded
        } else if self.last_stats_source_at.is_none() {
            SensorAssessment::Unknown
        } else if self
            .source_age_seconds
            .is_some_and(|age| age > STATS_STALE_AFTER_SECONDS)
            || self
                .receive_age_seconds
                .is_some_and(|age| age > STATS_STALE_AFTER_SECONDS)
            || self
                .last_poll_at
                .is_none_or(|t| now.saturating_sub(t) > STATS_STALE_AFTER_SECONDS)
        {
            SensorAssessment::Stale
        } else if self.last_stats_problem.is_some()
            || self.rejections_since_valid_stats > 0
            || self.backlog_bytes > 0
            || self.loss_observation == LossObservation::Detected
            || self.deltas.capture_errors.is_some_and(|n| n > 0)
            || self.deltas.tcp_reassembly_gaps.is_some_and(|n| n > 0)
        {
            SensorAssessment::Degraded
        } else if self.valid_samples_in_epoch < 2 {
            SensorAssessment::Baseline
        } else {
            SensorAssessment::Fresh
        };
    }
}

#[derive(Clone)]
struct StatsSample {
    timestamp_millis: u64,
    uptime: u64,
    counters: SensorCounters,
}

fn counter(v: &Value, path: &[&str]) -> Result<Option<u64>> {
    let mut item = v;
    for name in path {
        let object = item
            .as_object()
            .context("stats counter parent must be an object")?;
        let Some(next) = object.get(*name) else {
            return Ok(None);
        };
        item = next;
    }
    Ok(Some(
        item.as_u64()
            .context("stats counter must be an unsigned integer")?,
    ))
}

fn stats_from_value(v: &Value) -> Result<StatsSample> {
    let timestamp_millis = u64::try_from(source_time(v)?.timestamp_millis())?;
    let stats = v.get("stats").context("stats object is missing")?;
    let uptime = counter(stats, &["uptime"])?.context("aggregate stats uptime is missing")?;
    let counters = SensorCounters {
        capture_kernel_packets: counter(stats, &["capture", "kernel_packets"])?,
        capture_kernel_drops: counter(stats, &["capture", "kernel_drops"])?,
        capture_kernel_ifdrops: counter(stats, &["capture", "kernel_ifdrops"])?,
        capture_errors: counter(stats, &["capture", "errors"])?,
        decoder_packets: counter(stats, &["decoder", "pkts"])?,
        decoder_bytes: counter(stats, &["decoder", "bytes"])?,
        tcp_reassembly_gaps: counter(stats, &["tcp", "reassembly_gap"])?,
        ips_nfq_errors: counter(stats, &["ips", "drop_reason", "nfq_error"])?,
    };
    if counters.decoder_packets.is_none() {
        bail!("aggregate decoder packet counter is missing");
    }
    if uptime > timestamp_millis / 1000 {
        bail!("stats uptime exceeds source epoch time");
    }
    Ok(StatsSample {
        timestamp_millis,
        uptime,
        counters,
    })
}

pub struct EveTail {
    path: PathBuf,
    offset: u64,
    identity: Option<(u64, u64)>,
    anchor: Vec<u8>,
    pending: Vec<u8>,
    discard_line: bool,
    backlog: u64,
    sample_recent: bool,
    pub skipped_bytes: u64,
    present: bool,
    health: SensorHealthSnapshot,
    previous_stats: Option<StatsSample>,
}
impl EveTail {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            identity: None,
            anchor: vec![],
            pending: vec![],
            discard_line: false,
            backlog: 0,
            sample_recent: false,
            skipped_bytes: 0,
            present: false,
            health: SensorHealthSnapshot::default(),
            previous_stats: None,
        }
    }
    pub fn flow_sample(path: PathBuf) -> Self {
        Self { sample_recent: true, ..Self::new(path) }
    }

    pub fn backlog_bytes(&self) -> u64 {
        self.backlog
    }
    pub fn file_present(&self) -> bool {
        self.present
    }

    pub fn health(&self, now: u64) -> SensorHealthSnapshot {
        let mut snapshot = self.health.clone();
        snapshot.file_present = self.present;
        snapshot.backlog_bytes = self.backlog;
        snapshot.partial_line_bytes = self.pending.len();
        snapshot.discarding_oversized_line = self.discard_line;
        snapshot.refresh(now);
        snapshot
    }

    fn reset_source(&mut self, reason: SourceResetReason, now: u64) {
        self.health.source_epoch = self.health.source_epoch.saturating_add(1);
        self.health.epoch_started_at = Some(now);
        self.health.last_reset_reason = Some(reason);
        self.health.last_stats_received_at = None;
        self.health.last_stats_source_at = None;
        self.health.sensor_uptime_seconds = None;
        self.health.valid_samples_in_epoch = 0;
        self.health.interval_seconds = None;
        self.health.totals = SensorCounters::default();
        self.health.deltas = SensorCounters::default();
        self.health.sample_sha256 = None;
        self.health.last_stats_problem = None;
        self.health.rejections_since_valid_stats = 0;
        self.previous_stats = None;
    }

    fn reset_cursor(&mut self, reason: SourceResetReason, now: u64) {
        self.offset = 0;
        self.anchor.clear();
        self.pending.clear();
        self.discard_line = false;
        self.reset_source(reason, now);
    }

    fn reject(&mut self, stats: bool, problem: &'static str) {
        self.health.rejected_records_total = self.health.rejected_records_total.saturating_add(1);
        self.health.rejections_since_valid_stats =
            self.health.rejections_since_valid_stats.saturating_add(1);
        if stats {
            self.health.stats_records_rejected_total =
                self.health.stats_records_rejected_total.saturating_add(1);
            self.health.last_stats_problem = Some(problem.into());
        }
    }

    fn observe_stats(&mut self, sample: StatsSample, line: &[u8], now: u64) -> Result<()> {
        if sample.timestamp_millis / 1000 > now.saturating_add(STATS_MAX_FUTURE_SKEW_SECONDS) {
            self.reject(true, "future_stats_timestamp");
            bail!("stats timestamp is in the future");
        }
        if let Some(previous) = &self.previous_stats {
            if sample.timestamp_millis < previous.timestamp_millis {
                self.health.stats_out_of_order_total =
                    self.health.stats_out_of_order_total.saturating_add(1);
                self.reject(true, "out_of_order_stats");
                bail!("stats timestamp regressed");
            }
            if sample.timestamp_millis == previous.timestamp_millis {
                if sample.uptime == previous.uptime && sample.counters == previous.counters {
                    self.health.stats_duplicate_records_total =
                        self.health.stats_duplicate_records_total.saturating_add(1);
                    // A duplicate must not refresh the receive time or erase a loss interval.
                    return Ok(());
                }
                self.reject(true, "conflicting_stats_timestamp");
                bail!("conflicting stats at the same source time");
            }
            let start = sample.timestamp_millis / 1000 - sample.uptime;
            let old_start = previous.timestamp_millis / 1000 - previous.uptime;
            if sample.uptime < previous.uptime
                || start.abs_diff(old_start) > STATS_MAX_FUTURE_SKEW_SECONDS
            {
                self.reset_source(SourceResetReason::EngineRestartOrClockChange, now);
            } else if sample.counters.regressed(previous.counters) {
                self.reset_source(SourceResetReason::CounterRegression, now);
            }
        }
        self.health.interval_seconds = self
            .previous_stats
            .as_ref()
            .map(|old| (sample.timestamp_millis - old.timestamp_millis) / 1000);
        self.health.deltas = self
            .previous_stats
            .as_ref()
            .map(|old| sample.counters.delta(old.counters))
            .unwrap_or_default();
        self.health.valid_samples_in_epoch = self.health.valid_samples_in_epoch.saturating_add(1);
        self.health.last_stats_received_at = Some(now);
        self.health.last_stats_source_at = Some(sample.timestamp_millis / 1000);
        self.health.sensor_uptime_seconds = Some(sample.uptime);
        self.health.totals = sample.counters;
        self.health.sample_sha256 = Some(storage::digest(line));
        self.health.last_stats_problem = None;
        self.health.rejections_since_valid_stats = 0;
        self.previous_stats = Some(sample);
        Ok(())
    }

    pub fn poll(&mut self) -> Result<(Vec<Evidence>, usize)> {
        self.poll_at(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        )
    }

    pub fn poll_at(&mut self, now: u64) -> Result<(Vec<Evidence>, usize)> {
        if self.health.last_poll_at.is_some_and(|old| now < old) {
            self.reset_source(SourceResetReason::ReaderClockRegression, now);
        }
        self.health.last_poll_at = Some(now);
        let result = self.poll_inner(now);
        self.health.last_reader_error = result
            .as_ref()
            .err()
            .map(|_| "EVE input could not be read safely".into());
        result
    }

    fn poll_inner(&mut self, now: u64) -> Result<(Vec<Evidence>, usize)> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Avoid the metadata/open symlink race and never block on a FIFO.
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        let mut f = match options.open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if self.identity.is_some() {
                    self.reset_cursor(SourceResetReason::FileMissing, now);
                }
                self.identity = None;
                self.present = false;
                self.backlog = 0;
                return Ok((vec![], 0));
            }
            Err(e) => {
                self.present = false;
                return Err(e.into());
            }
        };
        let meta = f.metadata()?;
        if !meta.is_file() {
            self.present = false;
            bail!("EVE input must be a regular file");
        }
        #[cfg(not(unix))]
        if fs::symlink_metadata(&self.path)?.file_type().is_symlink() {
            self.present = false;
            bail!("EVE input cannot be a symlink");
        }
        self.present = true;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let identity = (0, 0);
        if Some(identity) != self.identity {
            let reason = if self.identity.is_some() {
                SourceResetReason::FileReplaced
            } else if self.health.source_epoch == 0 {
                SourceResetReason::FirstOpen
            } else {
                SourceResetReason::FileReopened
            };
            self.reset_cursor(reason, now);
            self.identity = Some(identity);
        } else if meta.len() < self.offset {
            self.reset_cursor(SourceResetReason::FileTruncated, now);
        } else if !self.anchor.is_empty() {
            f.seek(SeekFrom::Start(self.offset - self.anchor.len() as u64))?;
            let mut observed = vec![0; self.anchor.len()];
            if f.read_exact(&mut observed).is_err() || observed != self.anchor {
                // A copy-truncate can regrow past the old offset between polls.
                self.reset_cursor(SourceResetReason::CursorChanged, now);
            }
        }
        if self.sample_recent && meta.len().saturating_sub(self.offset) > MAX_POLL_BYTES {
            let start = meta.len() - MAX_POLL_BYTES;
            self.skipped_bytes = self.skipped_bytes.saturating_add(start - self.offset);
            self.offset = start;
            self.pending.clear();
            self.anchor.clear();
            self.discard_line = true;
        }
        f.seek(SeekFrom::Start(self.offset))?;
        let mut data = vec![];
        let count = (&mut f).take(MAX_POLL_BYTES).read_to_end(&mut data)?;
        self.offset += count as u64;
        let size_after = f.metadata()?.len();
        if size_after < self.offset {
            self.reset_cursor(SourceResetReason::FileTruncated, now);
            self.backlog = size_after;
            return Ok((vec![], 0));
        }
        self.backlog = size_after.saturating_sub(self.offset);
        self.anchor
            .extend_from_slice(&data[data.len().saturating_sub(CURSOR_ANCHOR_BYTES)..]);
        if self.anchor.len() > CURSOR_ANCHOR_BYTES {
            self.anchor.drain(..self.anchor.len() - CURSOR_ANCHOR_BYTES);
        }
        let mut events = vec![];
        let mut rejected = 0;
        for byte in data {
            if byte == b'\n' {
                if !self.discard_line && !self.pending.is_empty() {
                    // Move the complete bounded line so stats may update reader
                    // state without retaining caller-controlled JSON values.
                    let line = std::mem::take(&mut self.pending);
                    let parsed = match document(&line) {
                        Ok(v) if v["event_type"] == "stats" => {
                            match stats_from_value(&v) {
                                Ok(sample) => {
                                    if self.observe_stats(sample, &line, now).is_err() {
                                        rejected += 1;
                                    }
                                }
                                Err(_) => {
                                    self.reject(true, "invalid_aggregate_stats");
                                    rejected += 1;
                                }
                            }
                            Ok(None)
                        }
                        Ok(v) => evidence_from_value(&v, &line),
                        Err(e) => Err(e),
                    };
                    match parsed {
                        Ok(Some(e)) if events.len() < 64 => events.push(e),
                        Ok(Some(e)) => {
                            // Prefer a severe alert over routine flow telemetry when
                            // this bounded batch is saturated. Count every eviction.
                            if let Some((idx, low)) = events
                                .iter()
                                .enumerate()
                                .min_by_key(|(_, v)| (v.severity, v.timestamp))
                            {
                                if (e.severity, e.timestamp) > (low.severity, low.timestamp) {
                                    events[idx] = e;
                                }
                            }
                            self.health.evidence_limited_total =
                                self.health.evidence_limited_total.saturating_add(1);
                            self.reject(false, "evidence_batch_limit");
                            rejected += 1;
                        }
                        Ok(None) => (),
                        Err(_) => {
                            self.reject(false, "invalid_record");
                            rejected += 1;
                        }
                    }
                }
                self.pending.clear();
                self.discard_line = false;
            } else if !self.discard_line {
                if self.pending.len() >= MAX_LINE_BYTES {
                    self.pending.clear();
                    self.discard_line = true;
                    self.reject(false, "oversized_record");
                    rejected += 1;
                } else {
                    self.pending.push(byte);
                }
            }
        }
        Ok((events, rejected))
    }
}

pub fn ingest_file(path: &Path) -> Result<Vec<Evidence>> {
    let data = storage::read_bounded(path, 4 * 1024 * 1024)?;
    let mut out = vec![];
    for line in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        if let Some(e) = parse_eve(line)? {
            out.push(e);
        }
        if out.len() > 512 {
            bail!("import exceeds 512 evidence events");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_source_time_and_priority() {
        let line=br#"{"timestamp":"2026-11-24T10:00:00.000000+0000","event_type":"alert","src_ip":"192.168.50.10","dest_ip":"203.0.113.9","alert":{"severity":1,"signature_id":123,"signature":"test"}}"#;
        let e = parse_eve(line).unwrap().unwrap();
        assert_eq!(e.severity, 9);
        assert_eq!(e.timestamp, 1795514400);
        assert_eq!(e.source, "suricata");
    }
    #[test]
    fn no_timestamp_is_not_fresh_evidence() {
        assert!(parse_eve(br#"{"event_type":"alert","src_ip":"192.168.50.10"}"#).is_err());
    }
    #[test]
    fn bounded_oversize_and_unsupported() {
        assert!(parse_eve(&vec![b'a'; 65537]).is_err());
        assert!(parse_eve(br#"{"event_type":"stats"}"#).unwrap().is_none());
    }
    #[test]
    fn detects_rotation_and_partial_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("eve.json");
        let mut tail = EveTail::new(p.clone());
        fs::write(&p, b"{\"event_type\":").unwrap();
        assert!(tail.poll().unwrap().0.is_empty());
        fs::write(&p, b"{\"event_type\":\"stats\"}\n").unwrap();
        let _ = tail.poll().unwrap();
        fs::remove_file(&p).unwrap();
        fs::write(&p, b"{\"event_type\":\"stats\"}\n").unwrap();
        assert!(tail.poll().unwrap().0.is_empty());
    }
    #[test]
    fn saturated_batch_keeps_severe_alert_and_counts_eviction() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("eve.json");
        let mut lines = String::new();
        for i in 0..70 {
            lines.push_str(&serde_json::json!({"timestamp":"2026-11-24T10:00:00Z","event_type":"flow","src_ip":"192.168.50.10","dest_ip":"203.0.113.9","flow":{"bytes_toserver":i}}).to_string());
            lines.push('\n');
        }
        lines.push_str("{\"timestamp\":\"2026-11-24T10:00:00Z\",\"event_type\":\"alert\",\"src_ip\":\"192.168.50.10\",\"dest_ip\":\"203.0.113.9\",\"alert\":{\"severity\":1,\"signature_id\":1,\"signature\":\"test\"}}\n");
        fs::write(&p, lines).unwrap();
        let mut tail = EveTail::new(p);
        let (events, dropped) = tail.poll().unwrap();
        assert_eq!(events.len(), 64);
        assert_eq!(dropped, 7);
        assert!(events.iter().any(|e| e.kind == "alert" && e.severity == 9));
        assert!(tail.file_present());
        assert_eq!(tail.backlog_bytes(), 0);
    }
    #[test]
    fn reader_reports_bounded_backlog_and_missing_input() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("eve.json");
        let mut tail = EveTail::new(p.clone());
        assert_eq!(tail.poll().unwrap(), (vec![], 0));
        assert!(!tail.file_present());
        fs::write(&p, vec![b' '; 200_000]).unwrap();
        let (_, dropped) = tail.poll().unwrap();
        assert_eq!(tail.backlog_bytes(), 200_000 - 131_072);
        assert!(dropped > 0);
        assert!(tail.file_present());
    }
}
