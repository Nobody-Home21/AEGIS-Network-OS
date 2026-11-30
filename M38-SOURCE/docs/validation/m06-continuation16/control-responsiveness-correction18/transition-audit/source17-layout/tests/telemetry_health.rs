use aegis::telemetry::{
    EveTail, LossObservation, SensorAssessment, SourceResetReason, STATS_STALE_AFTER_SECONDS,
};
use serde_json::{json, Value};
use std::{fs, io::Write, path::Path};

const START: u64 = 1_795_514_400;

fn sample(time: u64, uptime: u64, packets: u64, drops: Option<u64>) -> Value {
    let mut v = json!({
        "timestamp": chrono::DateTime::from_timestamp(time as i64, 0).unwrap().to_rfc3339(),
        "event_type": "stats",
        "stats": {"uptime": uptime, "decoder": {"pkts": packets, "bytes": packets * 100},
                  "capture": {"kernel_packets": packets}}
    });
    if let Some(drops) = drops {
        v["stats"]["capture"]["kernel_drops"] = json!(drops);
    }
    v
}

fn append(path: &Path, value: &Value) {
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(f, "{value}").unwrap();
}

#[test]
fn aggregate_stats_are_separate_from_evidence_and_need_a_baseline() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(0)));
    assert_eq!(tail.poll_at(START).unwrap(), (vec![], 0));
    let first = tail.health(START);
    assert_eq!(first.assessment, SensorAssessment::Baseline);
    assert_eq!(first.totals.decoder_packets, Some(100));
    assert_eq!(first.deltas.decoder_packets, None);
    assert_eq!(first.loss_observation, LossObservation::Unknown);
    assert_eq!(first.sample_sha256.as_ref().unwrap().len(), 64);
    append(&p, &sample(START + 10, 110, 120, Some(0)));
    assert_eq!(tail.poll_at(START + 10).unwrap(), (vec![], 0));
    let second = tail.health(START + 10);
    assert_eq!(second.assessment, SensorAssessment::Fresh);
    assert_eq!(second.deltas.decoder_packets, Some(20));
    assert_eq!(second.deltas.capture_kernel_drops, Some(0));
    assert_eq!(second.loss_observation, LossObservation::NoneInWindow);
    assert_eq!(second.interval_seconds, Some(10));
    assert_eq!(first.source_epoch, second.source_epoch);
}

#[test]
fn historical_drops_and_observed_interval_loss_are_not_conflated() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(4)));
    tail.poll_at(START).unwrap();
    assert_eq!(
        tail.health(START).loss_observation,
        LossObservation::Historical
    );
    append(&p, &sample(START + 10, 110, 110, Some(6)));
    tail.poll_at(START + 10).unwrap();
    let loss = tail.health(START + 10);
    assert_eq!(loss.deltas.capture_kernel_drops, Some(2));
    assert_eq!(loss.assessment, SensorAssessment::Degraded);
    assert_eq!(loss.loss_observation, LossObservation::Detected);
    append(&p, &sample(START + 20, 120, 120, Some(6)));
    tail.poll_at(START + 20).unwrap();
    let next = tail.health(START + 20);
    assert_eq!(next.totals.capture_kernel_drops, Some(6));
    assert_eq!(next.deltas.capture_kernel_drops, Some(0));
    assert_eq!(next.assessment, SensorAssessment::Fresh);
    assert_eq!(next.loss_observation, LossObservation::NoneInWindow);
}

#[test]
fn unsupported_counters_stay_unknown_instead_of_becoming_zero() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, None));
    append(&p, &sample(START + 10, 110, 101, None));
    tail.poll_at(START + 10).unwrap();
    let h = tail.health(START + 10);
    assert_eq!(h.assessment, SensorAssessment::Fresh);
    assert_eq!(h.loss_observation, LossObservation::Unknown);
    assert_eq!(h.totals.capture_kernel_drops, None);
    assert_eq!(h.deltas.capture_kernel_drops, None);
    let value = serde_json::to_value(h).unwrap();
    assert!(value["totals"]["capture_kernel_drops"].is_null());
    assert_eq!(value["loss_observation"], "unknown");
}

#[test]
fn a_new_nonzero_loss_counter_is_not_hidden_by_another_zero_delta() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(0)));
    tail.poll_at(START).unwrap();
    let mut b = sample(START + 10, 110, 110, Some(0));
    b["stats"]["capture"]["kernel_ifdrops"] = json!(8);
    append(&p, &b);
    tail.poll_at(START + 10).unwrap();
    let h = tail.health(START + 10);
    assert_eq!(h.deltas.capture_kernel_drops, Some(0));
    assert_eq!(h.deltas.capture_kernel_ifdrops, None);
    assert_eq!(h.loss_observation, LossObservation::Historical);
}

#[test]
fn source_and_receive_freshness_are_independent_and_expire_without_polling() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(0)));
    tail.poll_at(START + 100).unwrap();
    let old = tail.health(START + 100);
    assert_eq!(old.receive_age_seconds, Some(0));
    assert_eq!(old.source_age_seconds, Some(100));
    assert_eq!(old.assessment, SensorAssessment::Stale);
    append(&p, &sample(START + 100, 200, 120, Some(0)));
    tail.poll_at(START + 100).unwrap();
    let mut snapshot = tail.health(START + 100);
    assert_eq!(snapshot.assessment, SensorAssessment::Fresh);
    snapshot.refresh(START + 100 + STATS_STALE_AFTER_SECONDS + 1);
    assert_eq!(snapshot.assessment, SensorAssessment::Stale);
    // Polling an unchanged file is not a new sensor heartbeat.
    tail.poll_at(START + 200).unwrap();
    assert_eq!(tail.health(START + 200).assessment, SensorAssessment::Stale);
}

#[test]
fn duplicate_stats_do_not_refresh_receive_time_or_erase_loss() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(0)));
    append(&p, &sample(START + 10, 110, 110, Some(2)));
    tail.poll_at(START + 10).unwrap();
    append(&p, &sample(START + 10, 110, 110, Some(2)));
    assert_eq!(tail.poll_at(START + 50).unwrap().1, 0);
    let h = tail.health(START + 50);
    assert_eq!(h.last_stats_received_at, Some(START + 10));
    assert_eq!(h.stats_duplicate_records_total, 1);
    assert_eq!(h.deltas.capture_kernel_drops, Some(2));
    assert_eq!(h.assessment, SensorAssessment::Stale);
}

#[test]
fn out_of_order_future_and_conflicting_stats_do_not_replace_valid_samples() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(0)));
    tail.poll_at(START).unwrap();
    append(&p, &sample(START - 1, 99, 99, Some(0)));
    append(&p, &sample(START + 100, 200, 200, Some(0)));
    append(&p, &sample(START, 100, 101, Some(0)));
    assert_eq!(tail.poll_at(START + 1).unwrap().1, 3);
    let h = tail.health(START + 1);
    assert_eq!(h.stats_records_rejected_total, 3);
    assert_eq!(h.stats_out_of_order_total, 1);
    assert_eq!(h.last_stats_received_at, Some(START));
    assert_eq!(h.totals.decoder_packets, Some(100));
    assert_eq!(h.assessment, SensorAssessment::Degraded);
}

#[test]
fn counter_regression_starts_a_new_epoch_without_saturating_to_zero_loss() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(8)));
    tail.poll_at(START).unwrap();
    let epoch = tail.health(START).source_epoch;
    append(&p, &sample(START + 10, 110, 110, Some(0)));
    tail.poll_at(START + 10).unwrap();
    let h = tail.health(START + 10);
    assert_eq!(h.source_epoch, epoch + 1);
    assert_eq!(
        h.last_reset_reason,
        Some(SourceResetReason::CounterRegression)
    );
    assert_eq!(h.deltas.capture_kernel_drops, None);
    assert_eq!(h.valid_samples_in_epoch, 1);
    assert_eq!(h.assessment, SensorAssessment::Baseline);
}

#[test]
fn sensor_restart_and_changed_start_estimate_invalidate_the_interval() {
    for (later_time, later_uptime) in [(START + 10, 1), (START + 200, 101)] {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("eve.json");
        let mut tail = EveTail::new(p.clone());
        append(&p, &sample(START, 100, 100, Some(0)));
        tail.poll_at(START).unwrap();
        let epoch = tail.health(START).source_epoch;
        append(&p, &sample(later_time, later_uptime, 200, Some(0)));
        tail.poll_at(later_time).unwrap();
        let h = tail.health(later_time);
        assert_eq!(h.source_epoch, epoch + 1);
        assert_eq!(
            h.last_reset_reason,
            Some(SourceResetReason::EngineRestartOrClockChange)
        );
        assert_eq!(h.interval_seconds, None);
        assert_eq!(h.assessment, SensorAssessment::Baseline);
    }
}

#[test]
fn rotation_discards_partial_lines_and_starts_a_new_counter_epoch() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(0)));
    fs::OpenOptions::new()
        .append(true)
        .open(&p)
        .unwrap()
        .write_all(b"{\"event_type\":")
        .unwrap();
    tail.poll_at(START).unwrap();
    let before = tail.health(START);
    assert!(before.partial_line_bytes > 0);
    fs::rename(&p, d.path().join("eve.old")).unwrap();
    append(&p, &sample(START + 10, 110, 110, Some(0)));
    assert_eq!(tail.poll_at(START + 10).unwrap().1, 0);
    let after = tail.health(START + 10);
    assert_eq!(after.source_epoch, before.source_epoch + 1);
    assert_eq!(
        after.last_reset_reason,
        Some(SourceResetReason::FileReplaced)
    );
    assert_eq!(after.partial_line_bytes, 0);
    assert_eq!(after.deltas.decoder_packets, None);
}

#[test]
fn copy_truncate_regrowth_beyond_old_offset_does_not_skip_new_stats() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(0)));
    tail.poll_at(START).unwrap();
    let before = tail.health(START);
    let mut newer = sample(START + 10, 2, 200, Some(0));
    newer["padding"] = json!("Extra bytes make the new file longer than the consumed old file");
    fs::write(&p, format!("{newer}\n")).unwrap();
    assert_eq!(tail.poll_at(START + 10).unwrap().1, 0);
    let after = tail.health(START + 10);
    assert_eq!(after.source_epoch, before.source_epoch + 1);
    assert_eq!(
        after.last_reset_reason,
        Some(SourceResetReason::CursorChanged)
    );
    assert_eq!(after.totals.decoder_packets, Some(200));
    assert_eq!(after.deltas.decoder_packets, None);
}

#[test]
fn missing_file_invalidates_samples_and_partial_data_before_reopening() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(0)));
    tail.poll_at(START).unwrap();
    fs::remove_file(&p).unwrap();
    tail.poll_at(START + 1).unwrap();
    let absent = tail.health(START + 1);
    assert_eq!(absent.assessment, SensorAssessment::Unavailable);
    assert_eq!(absent.last_stats_source_at, None);
    assert_eq!(absent.totals.decoder_packets, None);
    append(&p, &sample(START + 10, 110, 110, Some(0)));
    tail.poll_at(START + 10).unwrap();
    let reopened = tail.health(START + 10);
    assert_eq!(
        reopened.last_reset_reason,
        Some(SourceResetReason::FileReopened)
    );
    assert_eq!(reopened.assessment, SensorAssessment::Baseline);
}

#[test]
fn invalid_counter_types_and_incomplete_aggregate_stats_are_rejected() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    for invalid in [
        json!(-1),
        json!(1.5),
        json!(null),
        json!("0"),
        json!({"nested":0}),
        json!([0]),
    ] {
        let mut v = sample(START, 100, 100, Some(0));
        v["stats"]["capture"]["kernel_drops"] = invalid;
        append(&p, &v);
    }
    append(
        &p,
        &json!({"event_type":"stats", "timestamp":"2026-11-24T10:00:00Z", "stats":{"uptime":1}}),
    );
    append(
        &p,
        &json!({"event_type":"stats", "timestamp":"2026-11-24T10:00:00Z", "stats":{"decoder":{"pkts":1}}}),
    );
    let (_, rejected) = tail.poll_at(START).unwrap();
    let h = tail.health(START);
    assert_eq!(rejected, 8);
    assert_eq!(h.stats_records_rejected_total, 8);
    assert_eq!(h.assessment, SensorAssessment::Unknown);
    assert_eq!(h.valid_samples_in_epoch, 0);
}

#[test]
fn excessive_nesting_and_oversized_lines_are_bounded_and_reader_recovers() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let deep = format!(
        "{{\"event_type\":\"stats\",\"x\":{}0{}}}\n",
        "[".repeat(40),
        "]".repeat(40)
    );
    let mut data = deep.into_bytes();
    data.extend(vec![b'x'; 200_000]);
    data.push(b'\n');
    data.extend(format!("{}\n", sample(START, 100, 100, Some(0))).as_bytes());
    fs::write(&p, &data).unwrap();
    let mut tail = EveTail::new(p.clone());
    let first = tail.poll_at(START).unwrap();
    assert_eq!(first.1, 2);
    assert_eq!(tail.backlog_bytes(), data.len() as u64 - 131_072);
    assert!(tail.health(START).discarding_oversized_line);
    assert_eq!(tail.health(START).partial_line_bytes, 0);
    assert_eq!(tail.poll_at(START + 1).unwrap().1, 0);
    let h = tail.health(START + 1);
    assert_eq!(h.totals.decoder_packets, Some(100));
    assert_eq!(h.rejected_records_total, 2);
    assert_eq!(h.backlog_bytes, 0);
    assert!(!h.discarding_oversized_line);
}

#[test]
fn capture_errors_and_stream_gaps_are_degradation_indicators_not_summed_packet_loss() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    let mut a = sample(START, 100, 100, Some(0));
    a["stats"]["capture"]["errors"] = json!(0);
    a["stats"]["tcp"] = json!({"reassembly_gap":0});
    append(&p, &a);
    tail.poll_at(START).unwrap();
    let mut b = sample(START + 10, 110, 110, Some(0));
    b["stats"]["capture"]["errors"] = json!(1);
    b["stats"]["tcp"] = json!({"reassembly_gap":3});
    append(&p, &b);
    tail.poll_at(START + 10).unwrap();
    let h = tail.health(START + 10);
    assert_eq!(h.deltas.capture_errors, Some(1));
    assert_eq!(h.deltas.tcp_reassembly_gaps, Some(3));
    assert_eq!(h.assessment, SensorAssessment::Degraded);
    assert_eq!(h.loss_observation, LossObservation::NoneInWindow);
}

#[test]
fn clock_regression_invalidates_retained_freshness_and_counter_interval() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("eve.json");
    let mut tail = EveTail::new(p.clone());
    append(&p, &sample(START, 100, 100, Some(0)));
    tail.poll_at(START).unwrap();
    let mut retained = tail.health(START);
    retained.refresh(START - 10);
    assert!(retained.clock_anomaly);
    assert_eq!(retained.assessment, SensorAssessment::Degraded);
    tail.poll_at(START - 10).unwrap();
    let h = tail.health(START - 10);
    assert_eq!(
        h.last_reset_reason,
        Some(SourceResetReason::ReaderClockRegression)
    );
    assert_eq!(h.totals.decoder_packets, None);
    assert_eq!(h.assessment, SensorAssessment::Unknown);
}

#[cfg(unix)]
#[test]
fn symlinks_and_fifos_are_rejected_without_reading_or_waiting() {
    use std::os::unix::fs::symlink;
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("real.json");
    append(&real, &sample(START, 100, 100, Some(0)));
    let link = d.path().join("eve.json");
    symlink(&real, &link).unwrap();
    let mut tail = EveTail::new(link);
    assert!(tail.poll_at(START).is_err());
    assert_eq!(tail.health(START).assessment, SensorAssessment::Unavailable);
    let fifo = d.path().join("fifo");
    let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let mut tail = EveTail::new(fifo);
    assert!(tail.poll_at(START).is_err());
    assert_eq!(tail.health(START).assessment, SensorAssessment::Unavailable);
}
