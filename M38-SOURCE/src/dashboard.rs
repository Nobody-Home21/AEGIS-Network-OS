//! Bounded, read-only host telemetry. Rates require two coherent observations;
//! absent counters and counter resets are reported as unknown rather than zero.
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs::File, io::Read, path::Path, sync::Mutex, time::Instant};

#[derive(Default)]
pub struct Monitor {
    previous: Mutex<Option<Sample>>,
}
struct Sample {
    at: Instant,
    cpu: Option<Cpu>,
    links: BTreeMap<String, Counters>,
    cached: Value,
}
#[derive(Clone, Copy)]
struct Cpu {
    total: u64,
    idle: u64,
}
#[derive(Clone, Copy)]
struct Counters {
    index: u64,
    rx: u64,
    tx: u64,
    rx_packets: u64,
    tx_packets: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_drops: u64,
    tx_drops: u64,
}

fn read(path: &Path, maximum: u64) -> Option<String> {
    let mut value = String::new();
    File::open(path)
        .ok()?
        .take(maximum + 1)
        .read_to_string(&mut value)
        .ok()?;
    (value.len() as u64 <= maximum).then_some(value)
}
fn number(path: &Path) -> Option<u64> {
    read(path, 128)?.trim().parse().ok()
}
fn cpu(text: &str) -> Option<Cpu> {
    let line = text.lines().find(|line| line.starts_with("cpu "))?;
    let values = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if values.len() < 4 {
        return None;
    }
    Some(Cpu {
        total: values.iter().try_fold(0u64, |a, b| a.checked_add(*b))?,
        idle: values[3].checked_add(*values.get(4).unwrap_or(&0))?,
    })
}
fn cpu_percent(old: Option<Cpu>, now: Option<Cpu>) -> Option<f64> {
    let (old, now) = (old?, now?);
    let total = now.total.checked_sub(old.total)?;
    let idle = now.idle.checked_sub(old.idle)?;
    if total == 0 || idle > total {
        return None;
    }
    Some((total - idle) as f64 * 100.0 / total as f64)
}
fn rate(old: u64, now: u64, seconds: f64, multiplier: f64) -> Option<f64> {
    if !seconds.is_finite() || seconds < 0.25 {
        return None;
    }
    let value = now.checked_sub(old)? as f64 * multiplier / seconds;
    value.is_finite().then_some(value)
}
fn memory(text: &str) -> Value {
    let values: BTreeMap<_, _> = text
        .lines()
        .filter_map(|line| {
            let (key, rest) = line.split_once(':')?;
            let mut fields = rest.split_whitespace();
            let count = fields.next()?.parse::<u64>().ok()?;
            if fields.next()? != "kB" {
                return None;
            }
            Some((key, count.checked_mul(1024)?))
        })
        .collect();
    let total = values.get("MemTotal").copied();
    let available = values.get("MemAvailable").copied();
    let used = total.zip(available).and_then(|(t, a)| t.checked_sub(a));
    let percent = total
        .zip(used)
        .and_then(|(t, u)| (t > 0).then_some(u as f64 * 100.0 / t as f64));
    json!({"total_bytes":total,"available_bytes":available,"used_bytes":used,"used_percent":percent,
        "swap_total_bytes":values.get("SwapTotal"),"swap_free_bytes":values.get("SwapFree")})
}
fn disk(path: &Path) -> Value {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let Some(name) = CString::new(path.as_os_str().as_bytes()).ok() else {
        return Value::Null;
    };
    let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // The kernel writes the complete statvfs structure; no caller-selected command is run.
    if unsafe { libc::statvfs(name.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Value::Null;
    }
    let info = unsafe { info.assume_init() };
    let unit = info.f_frsize as u64;
    let total = (info.f_blocks as u64).checked_mul(unit);
    let free = (info.f_bavail as u64).checked_mul(unit);
    json!({"total_bytes":total,"available_bytes":free,"read_only":info.f_flag & libc::ST_RDONLY as libc::c_ulong != 0})
}
fn interfaces() -> (BTreeMap<String, Counters>, Vec<Value>) {
    let mut counters = BTreeMap::new();
    let mut rows = Vec::new();
    let text = read(Path::new("/proc/net/dev"), 65536).unwrap_or_default();
    for line in text.lines().skip(2).take(128) {
        let Some((name, values)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty()
            || name.len() > 15
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            continue;
        }
        let Ok(v) = values
            .split_whitespace()
            .take(16)
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
        else {
            continue;
        };
        if v.len() != 16 {
            continue;
        }
        let base = Path::new("/sys/class/net").join(name);
        let Some(index) = number(&base.join("ifindex")) else {
            continue;
        };
        let c = Counters {
            index,
            rx: v[0],
            rx_packets: v[1],
            rx_errors: v[2],
            rx_drops: v[3],
            tx: v[8],
            tx_packets: v[9],
            tx_errors: v[10],
            tx_drops: v[11],
        };
        counters.insert(name.to_owned(), c);
        let text = |field| read(&base.join(field), 256).map(|v| v.trim().to_owned());
        rows.push(json!({"name":name,"ifindex":index,"operstate":text("operstate"),"carrier":number(&base.join("carrier")).map(|v|v==1),
            "mac":text("address"),"mtu":number(&base.join("mtu")),"speed_mbps":number(&base.join("speed")).filter(|v|*v<10000000),"duplex":text("duplex"),
            "rx_bytes":c.rx,"tx_bytes":c.tx,"rx_packets":c.rx_packets,"tx_packets":c.tx_packets,"rx_errors":c.rx_errors,"tx_errors":c.tx_errors,
            "rx_drops":c.rx_drops,"tx_drops":c.tx_drops,"rx_bps":null,"tx_bps":null,"rx_pps":null,"tx_pps":null,"rate_state":"awaiting_second_sample"}));
    }
    (counters, rows)
}
impl Monitor {
    pub fn snapshot(&self, state_directory: &Path, live: bool) -> Value {
        let Ok(mut previous) = self.previous.lock() else {
            return json!({"available":false,"reason":"Telemetry sampler is unavailable"});
        };
        let at = Instant::now();
        // Share one coherent sample across simultaneous management clients.
        if let Some(last) = previous.as_ref() {
            let age = at.duration_since(last.at);
            if age.as_millis() < 250 {
                let mut shared = last.cached.clone();
                // Before the first rate observation, preserve the API's elapsed
                // warm-up interval without advancing its counter baseline.
                if shared["interval_seconds"].is_null() {
                    shared["interval_seconds"] = json!(age.as_secs_f64());
                }
                return shared;
            }
        }
        let now_cpu = read(Path::new("/proc/stat"), 65536).and_then(|v| cpu(&v));
        let (links, mut rows) = interfaces();
        let interval = previous
            .as_ref()
            .map(|p| at.duration_since(p.at).as_secs_f64());
        for row in &mut rows {
            let name = row["name"].as_str().unwrap_or_default();
            if let (Some(old), Some(now), Some(seconds)) = (
                previous.as_ref().and_then(|p| p.links.get(name)),
                links.get(name),
                interval,
            ) {
                if old.index != now.index
                    || now.rx < old.rx
                    || now.tx < old.tx
                    || now.rx_packets < old.rx_packets
                    || now.tx_packets < old.tx_packets
                {
                    row["rate_state"] = json!("counter_reset");
                    continue;
                }
                row["rx_bps"] = json!(rate(old.rx, now.rx, seconds, 8.0));
                row["tx_bps"] = json!(rate(old.tx, now.tx, seconds, 8.0));
                row["rx_pps"] = json!(rate(old.rx_packets, now.rx_packets, seconds, 1.0));
                row["tx_pps"] = json!(rate(old.tx_packets, now.tx_packets, seconds, 1.0));
                row["rate_state"] = json!(if seconds >= 0.25 {
                    "measured"
                } else {
                    "interval_too_short"
                });
            }
        }
        let utilization = interval
            .filter(|seconds| *seconds >= 0.25)
            .and_then(|_| cpu_percent(previous.as_ref().and_then(|v| v.cpu), now_cpu));
        let uptime = read(Path::new("/proc/uptime"), 128)
            .and_then(|v| v.split_whitespace().next()?.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0);
        let load = read(Path::new("/proc/loadavg"), 256)
            .map(|v| {
                v.split_whitespace()
                    .take(3)
                    .filter_map(|n| n.parse::<f64>().ok())
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let result = json!({"available":now_cpu.is_some(),"sample_id":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().map(|v|v.as_micros().to_string()),"sampled_at":crate::runtime::now(),"scope":if live{"appliance"}else{"controller_host_lab"},"interval_seconds":interval,
            "cpu":{"usage_percent":utilization,"logical_processors":std::thread::available_parallelism().map(|v|v.get()).ok(),"load_average":load},
            "memory":memory(&read(Path::new("/proc/meminfo"),32768).unwrap_or_default()),"uptime_seconds":uptime,
            "kernel_release":read(Path::new("/proc/sys/kernel/osrelease"),256).map(|v|v.trim().to_owned()),"state_storage":disk(state_directory),
            "connections":{"count":number(Path::new("/proc/sys/net/netfilter/nf_conntrack_count")),"limit":number(Path::new("/proc/sys/net/netfilter/nf_conntrack_max"))},"interfaces":rows});
        // Rapid requests must not continually reset the measurement interval.
        if interval.map_or(true, |seconds| seconds >= 0.25) {
            *previous = Some(Sample {
                at,
                cpu: now_cpu,
                links,
                cached:result.clone(),
            });
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rapid_readers_share_one_measurement() {
        let dir = tempfile::tempdir().unwrap();
        let monitor=Monitor::default();
        let first=monitor.snapshot(dir.path(),false);
        // Set the first sampling instant just before the next request, independent of host I/O time.
        monitor.previous.lock().unwrap().as_mut().unwrap().at=Instant::now();
        let second=monitor.snapshot(dir.path(),false);
        assert_eq!(first["sample_id"],second["sample_id"]);
        assert_eq!(first["interfaces"],second["interfaces"]);
        assert!(second["interval_seconds"].as_f64().is_some());
    }
    #[test]
    fn cpu_ignores_guest_double_counting_and_detects_resets() {
        let a = cpu("cpu 10 0 10 70 10 0 0 0 99 0\n").unwrap();
        assert_eq!(a.total, 100);
        assert_eq!(a.idle, 80);
        assert_eq!(
            cpu_percent(Some(a), cpu("cpu 20 0 20 140 20 0 0 0 999 0\n")),
            Some(20.0)
        );
        assert_eq!(cpu_percent(Some(a), cpu("cpu 1 0 1 1 1 0 0 0\n")), None);
        assert_eq!(cpu_percent(None, Some(a)), None);
    }
    #[test]
    fn rates_preserve_missing_and_reset_observations() {
        assert_eq!(rate(100, 350, 2.0, 8.0), Some(1000.0));
        assert_eq!(rate(100, 100, 2.0, 8.0), Some(0.0));
        for seconds in [0.0, 0.1, f64::NAN, f64::INFINITY] {
            assert_eq!(rate(0, 100, seconds, 8.0), None);
        }
        assert_eq!(rate(100, 10, 2.0, 8.0), None);
    }
    #[test]
    fn memory_requires_real_available_bytes() {
        let m = memory("MemTotal: 100 kB\nMemAvailable: 40 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n");
        assert_eq!(m["used_bytes"], 61440);
        assert_eq!(m["used_percent"], 60.0);
        assert!(memory("MemTotal: 100 kB\n")["used_percent"].is_null());
        assert!(memory("MemTotal: 1 kB\nMemAvailable: 2 kB\n")["used_bytes"].is_null());
    }
}
