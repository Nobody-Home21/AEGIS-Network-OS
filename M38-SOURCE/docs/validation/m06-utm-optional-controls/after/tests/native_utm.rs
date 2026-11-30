//! Explicit native TLS/ICAP/ClamAV/Redis qualification. This runner refuses
//! unmarked hosts. Packet tests use a child namespace; the separately selected
//! product-supervisor gate requires an explicit disposable-guest acknowledgement.
use aegis::{
    content_scan, geo,
    policy::{ActiveAction, Proposal},
    qos,
    utm::{self, UtmConfig, UtmPaths},
};
use anyhow::{ensure, Context, Result};
use axum::{
    body::{Body, Bytes},
    http::{Response, Uri},
    routing::get,
    Router,
};
use base64::Engine;
use flate2::{write::GzEncoder, Compression};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const CLEAN: &[u8] = b"AEGIS native TLS inspection: harmless complete download.\n";
const GEO_ORIGIN: &str = "192.0.2.44";
// Generated harmless ZIP fixtures: a password-protected text file (password
// "aegis-qa"), and 128 KiB of repeated 'A' bytes to exceed the scan expansion
// budget. They contain no malware and require no network or archive utilities
// in the appliance guest.
const ENCRYPTED_ZIP: &str = "UEsDBAoACQAAAAAMeV0BCU/ZOQAAAC0AAAAMABwAaGFybWxlc3MudHh0VVQJAAPggAZr4IAGa3V4CwABBOgDAAAE6AMAAF/puHAHFqrBXS3abhImT4PTiU20RhJUTaUhcyC4oZ1RCinqz74GFld57hJnzuo/n8hnA1pzLFLVP1BLBwgBCU/ZOQAAAC0AAABQSwECHgMKAAkAAAAADHldAQlP2TkAAAAtAAAADAAYAAAAAAABAAAApIEAAAAAaGFybWxlc3MudHh0VVQFAAPggAZrdXgLAAEE6AMAAAToAwAAUEsFBgAAAAABAAEAUgAAAI8AAAAAAA==";
const EXPANSION_ZIP: &str = "UEsDBBQAAAAIAAAAIVx2qsMPkQAAAAAAAgASAAAAbGFyZ2UtaGFybWxlc3MudHh07cExAQAAAMKgbOtfysMaQAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADcAFBLAQIUAxQAAAAIAAAAIVx2qsMPkQAAAAAAAgASAAAAAAAAAAAAAACAAQAAAABsYXJnZS1oYXJtbGVzcy50eHRQSwUGAAAAAAEAAQBAAAAAwQAAAAAA";
const ZIP_CLEAN: &str = "UEsDBBQAAAAIAAAAIVwjCcV0OwAAADkAAAAMAAAAaGFybWxlc3MudHh0c3R19wxWyEssySxLVQjxCVbIzCsuSE0uyczPs1LISCzKzUktLlZIzs8tyEktSVVIyS/Py8lPTNHjAgBQSwECFAMUAAAACAAAACFcIwnFdDsAAAA5AAAADAAAAAAAAAAAAAAAgAEAAAAAaGFybWxlc3MudHh0UEsFBgAAAAABAAEAOgAAAGUAAAAAAA==";
const ZIP_EICAR: &str = "UEsDBBQAAAAIAAAAIVw8z1FoRgAAAEQAAAAJAAAAZWljYXIudHh0izD1VwxQdXAMiDaJCYiKMDXRCIjTNHd21jSvVXH1dHYM0g0OcfRzcQxy0XX0C/EM8wwKDdYNcQ0O0XXz9HFVVPHQ9tACAFBLAQIUAxQAAAAIAAAAIVw8z1FoRgAAAEQAAAAJAAAAAAAAAAAAAACAAQAAAABlaWNhci50eHRQSwUGAAAAAAEAAQA3AAAAbQAAAAAA";
const NESTED_EXPANSION_ZIP: &str = "UEsDBBQAAAAAAAAAIVxjbWFNFwEAABcBAAAKAAAAbmVzdGVkLnppcFBLAwQUAAAACAAAACFcdqrDD5EAAAAAAAIAEgAAAGxhcmdlLWhhcm1sZXNzLnR4dO3BMQEAAADCoGzrX8rDGkABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA3ABQSwECFAMUAAAACAAAACFcdqrDD5EAAAAAAAIAEgAAAAAAAAAAAAAAgAEAAAAAbGFyZ2UtaGFybWxlc3MudHh0UEsFBgAAAAABAAEAQAAAAMEAAAAAAFBLAQIUAxQAAAAAAAAAIVxjbWFNFwEAABcBAAAKAAAAAAAAAAAAAACAAQAAAABuZXN0ZWQuemlwUEsFBgAAAAABAAEAOAAAAD8BAAAAAA==";

fn native(binary: &str, args: &[&str]) -> Result<Vec<u8>> {
    utm::run_native(
        Path::new(binary),
        &args.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
        20,
    )
}
// Linux creates these down, unconfigured fallback devices in a fresh network
// namespace when the corresponding built-in tunnel modules initialize. They
// are not a physical or externally attached test network.
fn pristine_links(links: &[Value]) -> Result<()> {
    ensure!(!links.is_empty(), "empty child namespace inventory");
    for link in links {
        let name = link["ifname"].as_str().context("missing link name")?;
        let kind = match name {
            "lo" => None,
            "tunl0" => Some("ipip"),
            "sit0" => Some("sit"),
            "gre0" => Some("gre"),
            "gretap0" => Some("gretap"),
            "erspan0" => Some("erspan"),
            "ip6tnl0" => Some("ip6tnl"),
            "ip6gre0" => Some("ip6gre"),
            "ip6gretap0" => Some("ip6gretap"),
            "ip6erspan0" => Some("ip6erspan"),
            _ => anyhow::bail!("unexpected interface in child namespace: {name}"),
        };
        ensure!(
            !link["flags"]
                .as_array()
                .is_some_and(|v| v.iter().any(|f| f == "UP"))
                && !link["ifalias"].as_str().is_some_and(|v| !v.is_empty())
                && kind.map_or(link["link_type"] == "loopback", |expected| link["linkinfo"]
                    ["info_kind"]
                    == expected),
            "child namespace interface is configured or has an unexpected kind: {name}"
        );
    }
    ensure!(
        links.iter().any(|v| v["ifname"] == "lo"),
        "child namespace has no loopback"
    );
    Ok(())
}
#[test]
fn child_namespace_guard_rejects_unknown_or_configured_links() {
    let loopback = json!({"ifname":"lo","link_type":"loopback","flags":["LOOPBACK"]});
    let fallback = json!({"ifname":"gre0","flags":["NOARP"],"linkinfo":{"info_kind":"gre"}});
    pristine_links(&[loopback.clone(), fallback.clone()]).unwrap();
    for invalid in [
        json!({"ifname":"eth0","flags":[]}),
        json!({"ifname":"gre0","flags":[],"linkinfo":{"info_kind":"veth"}}),
        json!({"ifname":"gre0","flags":["UP"],"linkinfo":{"info_kind":"gre"}}),
        json!({"ifname":"gre0","ifalias":"owned-elsewhere","flags":[],"linkinfo":{"info_kind":"gre"}}),
    ] {
        assert!(pristine_links(&[loopback.clone(), invalid]).is_err());
    }
}
fn preflight_diagnostics(paths: &UtmPaths) -> Result<()> {
    use std::os::unix::{fs::OpenOptionsExt, process::CommandExt};
    let log = paths.run.join(format!(
        "preflight-diagnostic-{:016x}.log",
        rand::random::<u64>()
    ));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&log)?;
    let mut command = std::process::Command::new("/usr/sbin/squid");
    command
        .args(["-k", "parse", "-f"])
        .arg(paths.run.join("squid.conf"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(file.try_clone()?))
        .stderr(std::process::Stdio::from(file))
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 65536,
                rlim_max: 65536,
            };
            let core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0
                || libc::setrlimit(libc::RLIMIT_CORE, &core) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let started = std::time::Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if started.elapsed() > Duration::from_secs(15) {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let bytes = utm::read_regular(&log, 65536)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut private_block = false;
    let mut safe = Vec::new();
    for line in text.lines() {
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
            private_block = true;
        }
        if private_block {
            if line.contains("-----END") && line.contains("PRIVATE KEY") {
                private_block = false;
            }
            continue;
        }
        if line.to_ascii_lowercase().contains("x-aegis-auth") {
            safe.push("[REDACTED ICAP authentication directive]");
        } else {
            safe.push(line);
        }
    }
    // Redact complete lines before bounding the displayed tail: a byte slice
    // beginning in the middle of an authentication line would not be safe.
    let safe = safe.join("\n");
    let mut start = safe.len().saturating_sub(8192);
    while !safe.is_char_boundary(start) {
        start += 1;
    }
    eprintln!(
        "Bounded native Squid preflight diagnostic:\n{}",
        &safe[start..]
    );
    for filename in [
        "/usr/lib/squid/unlinkd",
        "/usr/lib/squid/pinger",
        "/usr/libexec/squid/security_file_certgen",
        "/usr/share/squid/mime.conf",
    ] {
        eprintln!(
            "Native support asset present={}: {filename}",
            Path::new(filename).is_file()
        );
    }
    fs::remove_file(log)?;
    Ok(())
}
fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn owner(p: &Path, uid: u32) -> Result<()> {
    let name = std::ffi::CString::new(p.as_os_str().as_encoded_bytes())?;
    if unsafe { libc::chown(name.as_ptr(), uid, uid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}
fn make_origin_certificate(
    root: &Path,
    ca: &UtmPaths,
    trusted: bool,
) -> Result<(PathBuf, PathBuf)> {
    fs::create_dir_all(root)?;
    let key = root.join("origin.key");
    let cert = root.join("origin.pem");
    if trusted {
        let csr = root.join("origin.csr");
        let ext = root.join("extensions.cnf");
        fs::write(&ext,format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,IP:{GEO_ORIGIN}\n"))?;
        native(
            "/usr/bin/openssl",
            &[
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-keyout",
                path(&key),
                "-out",
                path(&csr),
            ],
        )?;
        native(
            "/usr/bin/openssl",
            &[
                "x509",
                "-req",
                "-in",
                path(&csr),
                "-CA",
                path(&ca.ca_cert()),
                "-CAkey",
                path(&ca.ca_key()),
                "-set_serial",
                "101",
                "-days",
                "2",
                "-sha256",
                "-extfile",
                path(&ext),
                "-out",
                path(&cert),
            ],
        )?;
    } else {
        native(
            "/usr/bin/openssl",
            &[
                "req",
                "-new",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-days",
                "2",
                "-keyout",
                path(&key),
                "-out",
                path(&cert),
            ],
        )?;
    }
    Ok((cert, key))
}

struct SlowRequest {
    route: &'static str,
    release: tokio::sync::oneshot::Sender<()>,
}

fn slow_origin_body(
    payload: &'static [u8],
    route: &'static str,
    started: tokio::sync::mpsc::Sender<SlowRequest>,
    release_timeout: Duration,
) -> Body {
    let body = http_body_util::Full::new(Bytes::from_static(payload))
        .map_err(|never: std::convert::Infallible| -> std::io::Error { match never {} })
        .with_trailers(async move {
            let wait = async move {
                // Each request owns one consumable release. A previous request
                // cannot leave a reusable permit for a later slow response.
                let (release, receive) = tokio::sync::oneshot::channel();
                started
                    .send(SlowRequest { route, release })
                    .await
                    .map_err(|_| std::io::Error::other("slow origin controller closed"))?;
                receive
                    .await
                    .map_err(|_| std::io::Error::other("slow origin release cancelled"))
            };
            match tokio::time::timeout(release_timeout, wait).await {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(Err(error)),
                Err(_) => Some(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "slow origin release timed out",
                ))),
            }
        });
    // Full.with_trailers retains an exact size hint. Passing it directly to
    // Axum adds Content-Length alongside explicit chunked framing, which Hyper
    // rejects before polling the body. The stream intentionally has no exact
    // size and waits for this request's release before the terminal chunk.
    Body::from_stream(body.into_data_stream())
}

struct Origin {
    port: u16,
    handle: axum_server::Handle,
    slow_started: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<SlowRequest>>,
    cache_requests: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    certificate_alerts: Arc<AtomicUsize>,
    last_tls_failure: Arc<std::sync::Mutex<&'static str>>,
}

fn origin_tls_failure(error: &std::io::Error) -> (&'static str, bool) {
    use rustls::{AlertDescription, Error};
    match error.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        Some(Error::AlertReceived(AlertDescription::BadCertificate)) => ("bad_certificate", true),
        Some(Error::AlertReceived(AlertDescription::UnsupportedCertificate)) => {
            ("unsupported_certificate", true)
        }
        Some(Error::AlertReceived(AlertDescription::CertificateRevoked)) => {
            ("certificate_revoked", true)
        }
        Some(Error::AlertReceived(AlertDescription::CertificateExpired)) => {
            ("certificate_expired", true)
        }
        Some(Error::AlertReceived(AlertDescription::CertificateUnknown)) => {
            ("certificate_unknown", true)
        }
        Some(Error::AlertReceived(AlertDescription::UnknownCA)) => ("unknown_ca", true),
        Some(Error::AlertReceived(_)) => ("other_tls_alert", false),
        Some(_) => ("other_tls_error", false),
        None => ("io_error_or_timeout", false),
    }
}

// Observe only the diagnostic origin's normal TLS accept result. This does not
// alter its certificate, client verification, TLS configuration or handshake.
#[derive(Clone)]
struct ObservedOriginAcceptor {
    inner: axum_server::tls_rustls::RustlsAcceptor,
    certificate_alerts: Arc<AtomicUsize>,
    last_tls_failure: Arc<std::sync::Mutex<&'static str>>,
}
impl<S: Send + 'static> axum_server::accept::Accept<tokio::net::TcpStream, S>
    for ObservedOriginAcceptor
{
    type Stream = <axum_server::tls_rustls::RustlsAcceptor as axum_server::accept::Accept<
        tokio::net::TcpStream,
        S,
    >>::Stream;
    type Service = S;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<(Self::Stream, S)>> + Send>,
    >;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        let future = axum_server::accept::Accept::accept(&self.inner, stream, service);
        let alerts = self.certificate_alerts.clone();
        let last = self.last_tls_failure.clone();
        Box::pin(async move {
            let result = future.await;
            if let Err(error) = &result {
                let (kind, certificate) = origin_tls_failure(error);
                *last.lock().unwrap() = kind;
                if certificate {
                    alerts.fetch_add(1, Ordering::SeqCst);
                }
            }
            result
        })
    }
}

#[test]
fn origin_tls_observation_requires_an_actual_certificate_alert() {
    for alert in [
        rustls::AlertDescription::BadCertificate,
        rustls::AlertDescription::CertificateUnknown,
        rustls::AlertDescription::UnknownCA,
    ] {
        let error = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(alert),
        );
        assert!(origin_tls_failure(&error).1);
    }
    for error in [
        std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "inert EOF"),
        std::io::Error::new(std::io::ErrorKind::TimedOut, "inert timeout"),
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
        ),
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::InternalError),
        ),
    ] {
        assert!(!origin_tls_failure(&error).1);
    }
}

async fn wait_slow_origin(
    origin: &Origin,
    route: &str,
    pending: &mut tokio::task::JoinHandle<std::result::Result<reqwest::Response, reqwest::Error>>,
) -> Result<tokio::sync::oneshot::Sender<()>> {
    let observed = tokio::time::timeout(Duration::from_secs(15), async {
        origin.slow_started.lock().await.recv().await
    })
    .await;
    if let Ok(Some(request)) = observed {
        ensure!(request.route == route, "unexpected slow origin request");
        println!(
            "OBS slow origin ready {}",
            json!({"route":route,"origin_requests":origin.requests.load(Ordering::SeqCst),"proxy_response_finished":pending.is_finished()})
        );
        return Ok(request.release);
    }
    let mut diagnostic = json!({"route":route,"origin_requests":origin.requests.load(Ordering::SeqCst),"proxy_response_finished":pending.is_finished()});
    if pending.is_finished() {
        diagnostic["proxy_result"] = match (&mut *pending).await {
            Ok(Ok(response)) => json!({"http_status":response.status().as_u16()}),
            Ok(Err(error)) => {
                json!({"transport_error":error.to_string().chars().take(1024).collect::<String>()})
            }
            Err(error) => {
                json!({"task_error":error.to_string().chars().take(1024).collect::<String>()})
            }
        };
    } else {
        pending.abort();
    }
    println!("OBS slow origin failure {diagnostic}");
    anyhow::bail!("origin did not start slow fixture within 15 seconds")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_origin_wire_holds_its_terminal_chunk_and_bounds_cancelled_requests() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (started, mut ready) = tokio::sync::mpsc::channel(1);
    let app = Router::new().route(
        "/slow",
        get(move || {
            let started = started.clone();
            async move {
                Response::builder()
                    .status(200)
                    .header("transfer-encoding", "chunked")
                    .body(slow_origin_body(
                        CLEAN,
                        "wire-control",
                        started,
                        Duration::from_millis(1500),
                    ))
                    .unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    for mode in ["release", "cancel", "timeout"] {
        let mut client = tokio::net::TcpStream::connect(address).await?;
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n")
            .await?;
        let request = tokio::time::timeout(Duration::from_secs(3), ready.recv())
            .await?
            .context("missing request-specific release")?;
        ensure!(request.route == "wire-control");
        let mut expected = format!("{:X}\r\n", CLEAN.len()).into_bytes();
        expected.extend_from_slice(CLEAN);
        expected.extend_from_slice(b"\r\n");
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !wire.ends_with(&expected) {
                let mut buffer = [0u8; 4096];
                let count = client.read(&mut buffer).await?;
                ensure!(
                    count != 0 && wire.len() + count <= 16_384,
                    "missing bounded initial data chunk"
                );
                wire.extend_from_slice(&buffer[..count]);
            }
            Ok::<(), anyhow::Error>(())
        })
        .await??;
        let header_end = wire
            .windows(4)
            .position(|v| v == b"\r\n\r\n")
            .context("missing HTTP/1 response headers")?
            + 4;
        let headers = std::str::from_utf8(&wire[..header_end])?.to_ascii_lowercase();
        ensure!(headers.starts_with("http/1.1 200 "));
        ensure!(headers.contains("transfer-encoding: chunked\r\n"));
        ensure!(!headers.contains("content-length:"));
        ensure!(wire[header_end..] == expected);
        let mut one = [0u8; 1];
        ensure!(
            tokio::time::timeout(Duration::from_millis(250), client.read(&mut one))
                .await
                .is_err(),
            "origin completed before its request-specific release"
        );
        let mut retained = None;
        match mode {
            "release" => request
                .release
                .send(())
                .map_err(|_| anyhow::anyhow!("release receiver ended early"))?,
            "cancel" => drop(request.release),
            "timeout" => retained = Some(request.release),
            _ => unreachable!(),
        }
        let mut tail = Vec::new();
        let completed = tokio::time::timeout(
            Duration::from_secs(3),
            client.take(16_384).read_to_end(&mut tail),
        )
        .await?;
        if mode == "release" {
            ensure!(completed.is_ok() && tail == b"0\r\n\r\n");
        } else {
            ensure!(!tail.windows(5).any(|v| v == b"0\r\n\r\n"));
        }
        if let Some(release) = retained {
            ensure!(release.send(()).is_err(), "expired release remained usable");
        }
        println!(
            "PASS slow-origin wire {}",
            json!({"mode":mode,"initial_bytes":CLEAN.len(),"chunked_only":true,"held_250ms":true,"terminal_chunk":mode=="release"})
        );
    }
    server.abort();
    Ok(())
}

async fn origin(cert: &Path, key: &Path) -> Result<Origin> {
    origin_at(cert, key, "127.0.0.1").await
}
async fn origin_at(cert: &Path, key: &Path, address: &str) -> Result<Origin> {
    origin_at_mode(cert, key, address, false).await
}
async fn identity_origin_at(cert: &Path, key: &Path, address: &str) -> Result<Origin> {
    origin_at_mode(cert, key, address, true).await
}
async fn origin_at_mode(
    cert: &Path,
    key: &Path,
    address: &str,
    close_response: bool,
) -> Result<Origin> {
    let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
    let listener = std::net::TcpListener::bind((address, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let handle = axum_server::Handle::new();
    let shutdown = handle.clone();
    let (slow, slow_started) = tokio::sync::mpsc::channel(1);
    let cache_requests = Arc::new(AtomicUsize::new(0));
    let requests = cache_requests.clone();
    let total_requests = Arc::new(AtomicUsize::new(0));
    let total = total_requests.clone();
    let certificate_alerts = Arc::new(AtomicUsize::new(0));
    let last_tls_failure = Arc::new(std::sync::Mutex::new("none"));
    let acceptor = ObservedOriginAcceptor {
        inner: axum_server::tls_rustls::RustlsAcceptor::new(config),
        certificate_alerts: certificate_alerts.clone(),
        last_tls_failure: last_tls_failure.clone(),
    };
    let app = Router::new().route(
        "/{*path}",
        get(move |uri: Uri| {
            let slow = slow.clone();
            let requests = requests.clone();
            let total = total.clone();
            async move {
                total.fetch_add(1, Ordering::SeqCst);
                let mut response = Response::builder()
                    .status(200)
                    .header("content-type", "application/octet-stream");
                if close_response {
                    // Only the short identity selector requests this origin
                    // behavior. Product Squid persistence remains untouched.
                    response = response.header("connection", "close");
                }
                let bytes = match uri.path() {
                    "/clean" => CLEAN.to_vec(),
                    "/eicar" => EICAR.to_vec(),
                    "/zip-clean" => base64::engine::general_purpose::STANDARD
                        .decode(ZIP_CLEAN)
                        .unwrap(),
                    "/zip-eicar" => base64::engine::general_purpose::STANDARD
                        .decode(ZIP_EICAR)
                        .unwrap(),
                    "/encrypted-zip" => base64::engine::general_purpose::STANDARD
                        .decode(ENCRYPTED_ZIP)
                        .unwrap(),
                    "/expanded-zip" => base64::engine::general_purpose::STANDARD
                        .decode(EXPANSION_ZIP)
                        .unwrap(),
                    "/nested-expanded-zip" => base64::engine::general_purpose::STANDARD
                        .decode(NESTED_EXPANSION_ZIP)
                        .unwrap(),
                    "/forged-zip" => {
                        let mut zip = base64::engine::general_purpose::STANDARD
                            .decode(EXPANSION_ZIP)
                            .unwrap();
                        let central = zip.windows(4).position(|v| v == b"PK\x01\x02").unwrap();
                        zip[22..26].copy_from_slice(&1u32.to_le_bytes());
                        zip[central + 24..central + 28].copy_from_slice(&1u32.to_le_bytes());
                        zip
                    }
                    "/truncated-zip" => {
                        let mut zip = base64::engine::general_purpose::STANDARD
                            .decode(ZIP_CLEAN)
                            .unwrap();
                        zip.truncate(zip.len() - 4);
                        zip
                    }
                    "/unsupported-archive" => {
                        b"7z\xbc\xaf\x27\x1cAEGIS harmless unsupported archive".to_vec()
                    }
                    "/geo-clean" => {
                        response = response.header("connection", "close");
                        CLEAN.to_vec()
                    }
                    "/gzip-clean" => {
                        response = response.header("content-encoding", "gzip");
                        gzip(CLEAN)
                    }
                    "/gzip-eicar" => {
                        response = response.header("content-encoding", "gzip");
                        gzip(EICAR)
                    }
                    "/unsupported" => {
                        response = response.header("content-encoding", "br");
                        CLEAN.to_vec()
                    }
                    "/partial" => {
                        response = response
                            .status(206)
                            .header("content-range", "bytes 0-15/68");
                        EICAR[..16].to_vec()
                    }
                    "/oversize" => b"AEGIS-OVERSIZE-ORIGINAL-".repeat(2000),
                    "/cache" => {
                        requests.fetch_add(1, Ordering::SeqCst);
                        response = response.header("cache-control", "public, max-age=3600");
                        CLEAN.to_vec()
                    }
                    "/slow-eicar" | "/slow-clean" => {
                        let (payload, route) = if uri.path() == "/slow-clean" {
                            (CLEAN, "slow-clean")
                        } else {
                            (EICAR, "slow-eicar")
                        };
                        return response
                            .header("transfer-encoding", "chunked")
                            .body(slow_origin_body(
                                payload,
                                route,
                                slow,
                                Duration::from_secs(20),
                            ))
                            .unwrap();
                    }
                    _ => {
                        response = response.status(404);
                        b"not found".to_vec()
                    }
                };
                response
                    .header("content-length", bytes.len())
                    .body(Body::from(bytes))
                    .unwrap()
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum_server::from_tcp(listener)
            .acceptor(acceptor)
            .handle(shutdown)
            .serve(app.into_make_service())
            .await;
    });
    Ok(Origin {
        port,
        handle,
        slow_started: tokio::sync::Mutex::new(slow_started),
        cache_requests,
        requests: total_requests,
        certificate_alerts,
        last_tls_failure,
    })
}
fn proxy_client(config: &UtmConfig, paths: &UtmPaths) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .tls_info(true)
        .proxy(reqwest::Proxy::all(format!(
            "http://{}",
            std::net::SocketAddr::new(config.proxy.listen_address.parse()?, config.proxy.port)
        ))?)
        .add_root_certificate(reqwest::Certificate::from_pem(&fs::read(paths.ca_cert())?)?)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(45))
        .build()?)
}

fn named_origin_certificate(
    root: &Path,
    authority: &UtmPaths,
    common_name: &str,
    names: &str,
    serial: u32,
) -> Result<(PathBuf, PathBuf)> {
    fs::create_dir_all(root)?;
    let key = root.join("origin.key");
    let request = root.join("origin.csr");
    let certificate = root.join("origin.pem");
    let extensions = root.join("extensions.cnf");
    fs::write(&extensions, format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName={names}\n"))?;
    native(
        "/usr/bin/openssl",
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={common_name}"),
            "-keyout",
            path(&key),
            "-out",
            path(&request),
        ],
    )?;
    native(
        "/usr/bin/openssl",
        &[
            "x509",
            "-req",
            "-in",
            path(&request),
            "-CA",
            path(&authority.ca_cert()),
            "-CAkey",
            path(&authority.ca_key()),
            "-set_serial",
            &serial.to_string(),
            "-days",
            "2",
            "-sha256",
            "-extfile",
            path(&extensions),
            "-out",
            path(&certificate),
        ],
    )?;
    Ok((certificate, key))
}

fn report_tls_leaf(root: &Path, label: &str, response: &reqwest::Response) -> Result<String> {
    let der = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate())
        .context("verified native TLS peer certificate unavailable")?;
    report_tls_der(root, label, der)
}

fn report_tls_der(root: &Path, label: &str, der: &[u8]) -> Result<String> {
    ensure!(
        label
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || v == b'-'),
        "fixed TLS diagnostic label required"
    );
    let file = root.join(format!("{label}-peer.der"));
    fs::write(&file, der)?;
    let details = String::from_utf8(native(
        "/usr/bin/openssl",
        &[
            "x509",
            "-inform",
            "DER",
            "-in",
            path(&file),
            "-noout",
            "-subject",
            "-issuer",
            "-serial",
            "-ext",
            "subjectAltName",
        ],
    )?)?;
    println!(
        "TLS_IDENTITY {}",
        json!({"label":label,"peer_der_sha256":aegis::storage::digest(der),"verified_by_client":true,"public_certificate":details})
    );
    Ok(details)
}

fn first_public_leaf(bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let Some(start) = bytes.windows(BEGIN.len()).position(|v| v == BEGIN) else {
        return Ok(None);
    };
    let Some(end) = bytes[start..].windows(END.len()).position(|v| v == END) else {
        return Ok(None);
    };
    let end = start + end + END.len();
    ensure!(
        end - start <= 32768,
        "native leaf certificate exceeds bound"
    );
    let leaf = rustls_pemfile::certs(&mut &bytes[start..end])
        .next()
        .transpose()?
        .context("complete native certificate frame did not decode")?;
    Ok(Some(leaf.to_vec()))
}

#[test]
fn pinned_reqwest_connect_ipv6_server_name_reproduction() -> Result<()> {
    // Mirror the pinned reqwest 0.12.28 CONNECT path: dst.host() is handed
    // directly to Rustls, whereas an IPv6 URI host still includes brackets.
    let uri = "https://[2001:db8::44]:18443/clean".parse::<axum::http::Uri>()?;
    let host = uri.host().context("IPv6 URI host missing")?;
    ensure!(host == "[2001:db8::44]");
    ensure!(rustls::pki_types::ServerName::try_from(host.to_owned()).is_err());
    // Native curl performs the correctly typed IP-identity verification in
    // the guest; the proxy product and its certificate checks are unchanged.
    Ok(())
}

fn native_ipv6_http_control(
    root: &Path,
    label: &str,
    config: &UtmConfig,
    paths: &UtmPaths,
    host: &str,
    port: u16,
) -> Result<()> {
    ensure!(host.starts_with('[') && host.ends_with(']'));
    host[1..host.len() - 1].parse::<std::net::Ipv6Addr>()?;
    ensure!(label
        .bytes()
        .all(|v| v.is_ascii_alphanumeric() || v == b'-'));
    let body = root.join(format!("{label}-curl.body"));
    let empty_ca_path = root.join("empty-native-ca-path");
    aegis::storage::private_dir(&empty_ca_path)?;
    ensure!(fs::read_dir(&empty_ca_path)?.next().is_none());
    drop(aegis::storage::private_file(&body, true)?);
    let proxy = format!(
        "http://{}",
        std::net::SocketAddr::new(config.proxy.listen_address.parse()?, config.proxy.port)
    );
    let url = format!("https://{host}:{port}/clean");
    let code = native(
        "/usr/bin/curl",
        &[
            "--silent",
            "--show-error",
            "--http1.1",
            "--proto",
            "=https",
            "--connect-timeout",
            "5",
            "--max-time",
            "15",
            "--max-filesize",
            "131072",
            "--proxy",
            &proxy,
            "--noproxy",
            "",
            "--cacert",
            path(&paths.ca_cert()),
            "--capath",
            path(&empty_ca_path),
            "--output",
            path(&body),
            "--write-out",
            "%{http_code}",
            &url,
        ],
    )?;
    let bytes = utm::read_regular(&body, 131072)?;
    println!(
        "TLS_HTTP_CONTROL {}",
        json!({"label":label,"client":"native curl; strict numeric IPv6 identity; inspection CA only",
        "status":String::from_utf8_lossy(&code),"bytes":bytes.len(),"body_sha256":aegis::storage::digest(&bytes),"native_exit":0})
    );
    ensure!(
        code == b"200" && bytes == CLEAN,
        "native IPv6 proxy did not deliver the exact clean object"
    );
    Ok(())
}

/// reqwest 0.12.28 deliberately sets `tls_info: false` for CONNECT tunnels.
/// Observe the public peer certificate with an independent native verifier;
/// the normal strict reqwest request separately proves exact HTTP delivery.
fn observe_bumped_leaf(
    root: &Path,
    label: &str,
    config: &UtmConfig,
    paths: &UtmPaths,
    host: &str,
    port: u16,
    original: &Path,
) -> Result<String> {
    use std::os::unix::process::CommandExt;
    ensure!(label
        .bytes()
        .all(|v| v.is_ascii_alphanumeric() || v == b'-'));
    let stdout_path = root.join(format!("{label}-openssl.stdout"));
    let stderr_path = root.join(format!("{label}-openssl.stderr"));
    let stdout = aegis::storage::private_file(&stdout_path, true)?;
    let stderr = aegis::storage::private_file(&stderr_path, true)?;
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    let numeric = unbracketed.parse::<std::net::IpAddr>().is_ok();
    let mut args = vec![
        "s_client".to_owned(),
        "-proxy".to_owned(),
        std::net::SocketAddr::new(config.proxy.listen_address.parse()?, config.proxy.port)
            .to_string(),
        "-connect".to_owned(),
        format!("{host}:{port}"),
        "-CAfile".to_owned(),
        path(&paths.ca_cert()).to_owned(),
        "-no-CApath".to_owned(),
        "-no-CAstore".to_owned(),
        "-verify_return_error".to_owned(),
        "-showcerts".to_owned(),
        "-no_ign_eof".to_owned(),
        if numeric {
            "-verify_ip"
        } else {
            "-verify_hostname"
        }
        .to_owned(),
        unbracketed.to_owned(),
    ];
    if numeric {
        args.push("-noservername".to_owned());
    } else {
        args.extend(["-servername".to_owned(), unbracketed.to_owned()]);
    }
    let mut command = std::process::Command::new("/usr/bin/openssl");
    command
        .args(&args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::from(stdout))
        .stderr(std::process::Stdio::from(stderr))
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    unsafe {
        command.pre_exec(|| {
            let file = libc::rlimit {
                rlim_cur: 65536,
                rlim_max: 65536,
            };
            let core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &file) != 0
                || libc::setrlimit(libc::RLIMIT_CORE, &core) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let mut native_status = None;
    let observed = (|| -> Result<(std::process::ExitStatus, Vec<u8>)> {
        let mut input = child.stdin.take();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let mut verified_leaf = None;
        loop {
            let output = utm::read_regular(&stdout_path, 65536)?;
            let verified = String::from_utf8_lossy(&output)
                .lines()
                .any(|line| line.trim() == "Verify return code: 0 (ok)");
            if input.is_some() && verified {
                if let Some(leaf) = first_public_leaf(&output)? {
                    verified_leaf = Some(leaf);
                    // EOF is sent only after native hostname/IP and chain
                    // verification and the complete public leaf were observed.
                    input.take();
                }
            }
            if let Some(status) = child.try_wait()? {
                native_status = Some(status);
                return Ok((
                    status,
                    verified_leaf
                        .context("native observer exited before verified complete certificate")?,
                ));
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "native verified CONNECT observer exceeded20-second bound"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    })();
    if observed.is_err() {
        let _ = child.kill();
        if let Ok(status) = child.wait() {
            native_status = Some(status);
        }
    }
    let stdout = utm::read_regular(&stdout_path, 65536)?;
    let stderr = utm::read_regular(&stderr_path, 65536)?;
    let safe_lines = String::from_utf8_lossy(&stdout)
        .lines()
        .filter(|line| {
            let line = line.trim();
            [
                "CONNECTED(",
                "New, ",
                "Verification:",
                "Verify return code:",
                "Protocol  :",
                "Cipher    :",
                "Server public key",
                "Peer signing",
            ]
            .iter()
            .any(|prefix| line.starts_with(prefix))
        })
        .take(24)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    println!(
        "TLS_NATIVE_OBSERVER {}",
        json!({"label":label,"arguments":args,
        "native_status":native_status.map(|status|status.to_string()),
        "status":observed.as_ref().map(|v|v.0.to_string()).unwrap_or_else(|e|format!("error: {e}")),
        "stdout_bytes":stdout.len(),"stdout_sha256":aegis::storage::digest(&stdout),"stdout_prefix_hex":hex::encode(&stdout[..stdout.len().min(64)]),
        "public_handshake_lines":safe_lines,"stderr_bytes":stderr.len(),"stderr":String::from_utf8_lossy(&stderr[..stderr.len().min(4096)]),
        "inspection_ca_sha256":aegis::storage::digest(&fs::read(paths.ca_cert())?),"system_ca_lookup_disabled":true})
    );
    let (status, leaf) = observed?;
    ensure!(
        status.success(),
        "native verified CONNECT observer failed: {status}"
    );
    let origin =
        first_public_leaf(&fs::read(original)?)?.context("original certificate frame missing")?;
    ensure!(
        leaf != origin,
        "observed certificate was the original origin leaf, not an inspection certificate"
    );
    report_tls_der(root, label, &leaf)
}

async fn reject_native_origin_name(
    config: &UtmConfig,
    paths: &UtmPaths,
    origin: &Origin,
    host: &str,
    label: &str,
) -> Result<()> {
    let before = origin.certificate_alerts.load(Ordering::SeqCst);
    let requests = origin.requests.load(Ordering::SeqCst);
    let client = proxy_client(config, paths)?;
    if let Ok(response) = client
        .get(format!("https://{host}:{}/clean", origin.port))
        .send()
        .await
    {
        ensure!(
            response.status().as_u16() >= 400 && response.bytes().await?.as_ref() != CLEAN,
            "native origin name mismatch delivered original content: {label}"
        );
    }
    ensure!(
        origin.requests.load(Ordering::SeqCst) == requests,
        "native origin name mismatch reached the HTTP application: {label}"
    );
    let observed = tokio::time::timeout(Duration::from_secs(3), async {
        while origin.certificate_alerts.load(Ordering::SeqCst) <= before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let after = origin.certificate_alerts.load(Ordering::SeqCst);
    println!(
        "TLS_ORIGIN_REJECTION {}",
        json!({"label":label,"certificate_alerts_before":before,"certificate_alerts_after":after,"last_failure":*origin.last_tls_failure.lock().unwrap(),"original_http_requests_before":requests,"original_http_requests_after":origin.requests.load(Ordering::SeqCst)})
    );
    ensure!(
        observed.is_ok() && after > before,
        "origin did not receive an actual certificate-related fatal TLS alert: {label}"
    );
    ensure!(origin.requests.load(Ordering::SeqCst) == requests,
        "native origin name mismatch reached the HTTP application during alert observation: {label}");
    println!("PASS native origin identity rejection: {label}; upstream certificate alert observed; no original HTTP request");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "dedicated appliance child namespace and exact source-built Squid SAN correction required"]
async fn guest_utm_tls_identity_gate() -> Result<()> {
    ensure!(
        std::env::var("AEGIS_NATIVE_GUEST").as_deref() == Ok("1"),
        "explicit native guest acknowledgement required"
    );
    aegis::maintenance::require_appliance()?;
    ensure!(
        fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        "initial appliance namespace forbidden"
    );
    ensure!(
        fs::read_link("/proc/self/ns/mnt")? != fs::read_link("/proc/1/ns/mnt")?,
        "TLS identity fixture requires private default-hosts mapping"
    );
    let links: Vec<Value> =
        serde_json::from_slice(&native("/usr/sbin/ip", &["-j", "-d", "link", "show"])?)?;
    pristine_links(&links)?;
    native("/usr/sbin/ip", &["link", "set", "lo", "up"])?;
    native(
        "/usr/sbin/ip",
        &["address", "add", &format!("{GEO_ORIGIN}/32"), "dev", "lo"],
    )?;
    native(
        "/usr/sbin/ip",
        &[
            "-6",
            "address",
            "add",
            "2001:db8::44/128",
            "dev",
            "lo",
            "nodad",
        ],
    )?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let root = PathBuf::from(format!(
        "/var/lib/aegis/utm-tls-identity-{}",
        std::process::id()
    ));
    ensure!(!root.exists(), "fresh TLS diagnostic directory required");
    fs::create_dir(&root)?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o711))?;
    }
    let paths = UtmPaths {
        data: root.join("data"),
        run: PathBuf::from(format!(
            "/run/aegis-utm-tls-identity-{}",
            std::process::id()
        )),
    };
    utm::generate_ca(&paths, 30)?;
    let authority = UtmPaths::new(&root.join("origin-authority"));
    utm::generate_ca(&authority, 30)?;
    let (valid_cert, valid_key) = named_origin_certificate(
        &root.join("valid"),
        &authority,
        "127.0.0.1",
        "IP:127.0.0.1,IP:192.0.2.44,IP:2001:db8::44,DNS:valid.utm.invalid,DNS:*.wild.utm.invalid",
        201,
    )?;
    let (bad_ip_cert, bad_ip_key) = named_origin_certificate(
        &root.join("bad-ip"),
        &authority,
        GEO_ORIGIN,
        "IP:127.0.0.1,DNS:192.0.2.44",
        202,
    )?;
    let (bad_dns_cert, bad_dns_key) = named_origin_certificate(
        &root.join("bad-dns"),
        &authority,
        "cn.utm.invalid",
        "DNS:other.utm.invalid",
        203,
    )?;
    let (partial_cert, partial_key) = named_origin_certificate(
        &root.join("partial-wildcard"),
        &authority,
        "unused.utm.invalid",
        "DNS:part*.utm.invalid",
        204,
    )?;
    let (untrusted_cert, untrusted_key) =
        make_origin_certificate(&root.join("untrusted"), &authority, false)?;
    let valid = identity_origin_at(&valid_cert, &valid_key, GEO_ORIGIN).await?;
    let valid6 = identity_origin_at(&valid_cert, &valid_key, "2001:db8::44").await?;
    let bad_ip = identity_origin_at(&bad_ip_cert, &bad_ip_key, GEO_ORIGIN).await?;
    let bad_dns = identity_origin_at(&bad_dns_cert, &bad_dns_key, GEO_ORIGIN).await?;
    let partial = identity_origin_at(&partial_cert, &partial_key, GEO_ORIGIN).await?;
    let untrusted = identity_origin_at(&untrusted_cert, &untrusted_key, "127.0.0.1").await?;
    let direct = reqwest::Client::builder()
        .no_proxy()
        .tls_info(true)
        .add_root_certificate(reqwest::Certificate::from_pem(&fs::read(
            authority.ca_cert(),
        )?)?)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()?;
    for (host, port, label) in [
        (GEO_ORIGIN, valid.port, "direct-secondary-ip4"),
        ("[2001:db8::44]", valid6.port, "direct-secondary-ip6"),
    ] {
        let response = direct
            .get(format!("https://{host}:{port}/clean"))
            .send()
            .await?;
        report_tls_leaf(&root, label, &response)?;
        ensure!(
            response.status() == 200 && response.bytes().await?.as_ref() == CLEAN,
            "direct trusted origin identity failed"
        );
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let proxy_port = listener.local_addr()?.port();
    drop(listener);
    let mut config = UtmConfig::default();
    config.enabled = true;
    config.antivirus.enabled = false;
    config.proxy.port = proxy_port;
    config.proxy.enforce_proxy = false;
    config.proxy.tls.enabled = true;
    config.proxy.tls.upstream_ca_certificates_pem = vec![fs::read_to_string(authority.ca_cert())?];
    config.proxy.connect_ports = vec![
        valid.port,
        valid6.port,
        bad_ip.port,
        bad_dns.port,
        partial.port,
        untrusted.port,
    ];
    config.proxy.connect_ports.sort_unstable();
    config.proxy.connect_ports.dedup();
    let _guard = RuntimeGuard {
        config: config.clone(),
        paths: paths.clone(),
    };
    if let Err(error) = utm::apply(&config, &paths) {
        let _ = preflight_diagnostics(&paths);
        return Err(error.context("native TLS identity service activation"));
    }
    // The wrapper supplies only a private default /etc/hosts before startup.
    // Native configuration stays byte-identical to the product compiler.
    ensure!(
        fs::read(paths.run.join("squid.conf"))? == utm::compile(&config, &paths)?.squid.as_bytes(),
        "TLS diagnostic changed the product-compiled configuration"
    );
    utm::sync_actions(&paths, &[], &[], aegis::runtime::now(), true)?;
    for (host, port, label, required_name) in [
        (
            GEO_ORIGIN,
            valid.port,
            "bumped-secondary-ip4",
            "IP Address:192.0.2.44",
        ),
        (
            "[2001:db8::44]",
            valid6.port,
            "bumped-secondary-ip6",
            "IP Address:2001:DB8:0:0:0:0:0:44",
        ),
        (
            "valid.utm.invalid",
            valid.port,
            "bumped-dns-san",
            "DNS:valid.utm.invalid",
        ),
        (
            "one.wild.utm.invalid",
            valid.port,
            "bumped-wildcard",
            "DNS:*.wild.utm.invalid",
        ),
    ] {
        if host.starts_with('[') {
            let observe_root = root.clone();
            let observe_config = config.clone();
            let observe_paths = paths.clone();
            tokio::task::spawn_blocking(move || {
                native_ipv6_http_control(
                    &observe_root,
                    label,
                    &observe_config,
                    &observe_paths,
                    host,
                    port,
                )
            })
            .await??;
        } else {
            let client = proxy_client(&config, &paths)?;
            let response = client
                .get(format!("https://{host}:{port}/clean"))
                .send()
                .await?;
            let status = response.status();
            let body = response.bytes().await?;
            println!(
                "TLS_HTTP_CONTROL {}",
                json!({"label":label,"status":status.as_u16(),"bytes":body.len(),"body_sha256":aegis::storage::digest(&body)})
            );
            ensure!(
                status == 200 && body.as_ref() == CLEAN,
                "valid native identity failed: {label}"
            );
        }
        let observe_root = root.clone();
        let observe_config = config.clone();
        let observe_paths = paths.clone();
        let original = valid_cert.clone();
        let names = tokio::task::spawn_blocking(move || {
            observe_bumped_leaf(
                &observe_root,
                label,
                &observe_config,
                &observe_paths,
                host,
                port,
                &original,
            )
        })
        .await??;
        ensure!(
            names
                .to_ascii_lowercase()
                .contains(&required_name.to_ascii_lowercase()),
            "bump did not preserve expected SAN: {label}"
        );
        println!("PASS native origin identity and copied SAN: {label}");
    }
    reject_native_origin_name(
        &config,
        &paths,
        &bad_ip,
        GEO_ORIGIN,
        "IP must not use matching CN or DNS SAN",
    )
    .await?;
    reject_native_origin_name(
        &config,
        &paths,
        &bad_dns,
        "cn.utm.invalid",
        "DNS SAN overrides matching CN",
    )
    .await?;
    reject_native_origin_name(
        &config,
        &paths,
        &valid,
        "two.one.wild.utm.invalid",
        "wildcard cannot cross two labels",
    )
    .await?;
    reject_native_origin_name(
        &config,
        &paths,
        &valid,
        "wild.utm.invalid",
        "wildcard does not match bare domain",
    )
    .await?;
    reject_native_origin_name(
        &config,
        &paths,
        &partial,
        "part1.utm.invalid",
        "partial wildcard is forbidden",
    )
    .await?;
    let client = proxy_client(&config, &paths)?;
    if let Ok(response) = client
        .get(format!("https://127.0.0.1:{}/clean", untrusted.port))
        .send()
        .await
    {
        ensure!(
            response.status().as_u16() >= 400 && response.bytes().await?.as_ref() != CLEAN,
            "untrusted chain accepted"
        );
    }
    ensure!(
        untrusted.requests.load(Ordering::SeqCst) == 0,
        "untrusted origin received HTTP application data"
    );
    println!("PASS untrusted origin chain still blocked");
    utm::stop(&paths)?;
    for origin in [valid, valid6, bad_ip, bad_dns, partial, untrusted] {
        origin.handle.shutdown();
    }
    println!(
        "NATIVE_UTM_TLS_IDENTITY {}",
        json!({"passed":true,"direct_secondary_ip_sans":2,"valid_bumped_identities":4,"native_identity_rejections":5,"untrusted_chain_rejection":true,"certificate_verification_disabled":false,"antivirus_scope":"separate full pipeline gate"})
    );
    Ok(())
}

async fn product_call(
    credential: &str,
    operation: aegis::control::Operation,
    body: Value,
) -> Result<Value> {
    let operation_name = format!("{operation:?}");
    let client = aegis::control::Client {
        socket: "/run/aegis-control/control.sock".into(),
        expected_uid: 0,
    };
    let response = client
        .request(aegis::control::ControlRequest {
            version: aegis::control::PROTOCOL_VERSION,
            credential: credential.into(),
            client_ip: "127.0.0.1".parse()?,
            operation,
            body,
        })
        .await
        .with_context(|| format!("protected product {operation_name} request failed"))?;
    ensure!(
        response.status == 200,
        "protected product {operation_name} returned HTTP {}",
        response.status
    );
    Ok(response.body)
}

fn proxy_activation(paths: &UtmPaths) -> Result<Value> {
    let receipt: Value = serde_json::from_slice(&aegis::storage::read_bounded(
        &paths.run.join("proxy-applied.json"),
        64 * 1024,
    )?)?;
    ensure!(
        receipt["version"] == 1
            && receipt["generation"].as_u64().is_some_and(|v| v > 0)
            && receipt["listener_inode"].as_u64().is_some_and(|v| v > 0),
        "missing acknowledged native proxy activation"
    );
    Ok(receipt)
}

async fn product_confirm(credential: &str, response: &Value) -> Result<()> {
    let id = response["commit_id"]
        .as_str()
        .context("UTM change did not return a confirmation identity")?;
    product_call(
        credential,
        aegis::control::Operation::ConfirmPolicy,
        json!({"id":id}),
    )
    .await?;
    Ok(())
}

fn protected_proxy_counter() -> Result<u64> {
    let observed: Value = serde_json::from_slice(&native(
        "/usr/sbin/nft",
        &["--json", "list", "table", "inet", "aegis"],
    )?)?;
    let rule = observed["nftables"]
        .as_array()
        .context("kernel policy JSON missing")?
        .iter()
        .find_map(|entry| {
            entry
                .get("rule")
                .filter(|rule| rule["comment"] == "protected:proxy-management-boundary")
        })
        .context("protected proxy-to-management rule is absent")?;
    rule["expr"]
        .as_array()
        .context("protected output expressions missing")?
        .iter()
        .find_map(|expr| expr["counter"]["packets"].as_u64())
        .context("protected output packet counter missing")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "dedicated ephemeral guest with isolated NICs, signed CVD diagnostic medium and actual product supervisor required"]
async fn guest_utm_product_supervisor_gate() -> Result<()> {
    use aegis::control::Operation;
    ensure!(
        std::env::var("AEGIS_NATIVE_GUEST").as_deref() == Ok("1")
            && std::env::var("AEGIS_UTM_PRODUCT_GATE").as_deref() == Ok("1"),
        "explicit disposable product-guest acknowledgements required"
    );
    aegis::maintenance::require_appliance()?;
    ensure!(
        fs::read_to_string("/proc/cmdline")?
            .split_whitespace()
            .any(|v| v == "aegis.ephemeral=1"),
        "product fixture is restricted to ephemeral media"
    );
    ensure!(
        fs::read_link("/proc/self/ns/net")? == fs::read_link("/proc/1/ns/net")?,
        "product supervisor gate requires the actual guest namespace"
    );
    let _ = rustls::crypto::ring::default_provider().install_default();
    let controller = Path::new("/var/lib/aegis/controller");
    let credential = aegis::runtime::read_token(controller)?;
    let snapshot: aegis::runtime::Snapshot =
        serde_json::from_value(product_call(&credential, Operation::Snapshot, json!({})).await?)?;
    ensure!(
        !snapshot.policy.utm.enabled && snapshot.pending_policy.is_none(),
        "fresh confirmed disabled-UTM policy required"
    );
    let links: Vec<Value> =
        serde_json::from_slice(&native("/usr/sbin/ip", &["-j", "address", "show"])?)?;
    let management = snapshot
        .policy
        .effective_interfaces()
        .into_iter()
        .find(|i| i.name == snapshot.policy.management.interface)
        .context("managed LAN interface is missing")?;
    let lan = management
        .addresses
        .iter()
        .filter_map(|n| n.parse::<ipnet::IpNet>().ok())
        .find(|network| {
            network.addr().is_ipv4()
                && links.iter().any(|link| {
                    link["ifname"] == management.name
                        && link["addr_info"].as_array().is_some_and(|addresses| {
                            addresses.iter().any(|a| {
                                a["local"].as_str() == Some(network.addr().to_string().as_str())
                            })
                        })
                })
        })
        .context("an actual observed IPv4 LAN address is required; use isolated NICs")?;
    let paths = UtmPaths::appliance();
    utm::prepare_paths(&paths)?;
    let signatures = PathBuf::from(std::env::var("AEGIS_UTM_SIGNATURES")?);
    ensure!(
        signatures.is_absolute(),
        "absolute diagnostic signature directory required"
    );
    for name in ["daily.cvd", "main.cvd", "bytecode.cvd"] {
        let from = signatures.join(name);
        let metadata = fs::symlink_metadata(&from)?;
        ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= 256 * 1024 * 1024,
            "invalid signed diagnostic database"
        );
        let to = paths.data.join("signatures").join(name);
        fs::copy(&from, &to)?;
        owner(&to, utm::SCANNER_UID)?;
    }
    println!("PASS signed diagnostic CVDs staged outside the controller bank; updater network access is a separate gate");
    let root = PathBuf::from(format!(
        "/var/lib/aegis/utm-supervisor-fixture-{}",
        std::process::id()
    ));
    ensure!(!root.exists(), "fresh product fixture directory required");
    let inspection = UtmPaths::new(&root.join("inspection"));
    utm::generate_ca(&inspection, 30)?;
    product_call(
        &credential,
        Operation::UtmCaImport,
        json!({
            "certificate_pem":fs::read_to_string(inspection.ca_cert())?,
            "private_key_pem":fs::read_to_string(inspection.ca_key())?
        }),
    )
    .await?;
    let origin_ca = UtmPaths::new(&root.join("origin-authority"));
    utm::generate_ca(&origin_ca, 30)?;
    let (cert, key) = make_origin_certificate(&root.join("origin"), &origin_ca, true)?;
    let trusted = origin(&cert, &key).await?;
    let temporary = std::net::TcpListener::bind((lan.addr(), 0))?;
    let proxy_port = temporary.local_addr()?.port();
    drop(temporary);
    let mut config = UtmConfig::default();
    config.enabled = true;
    config.proxy.listen_address = lan.addr().to_string();
    config.proxy.port = proxy_port;
    config.proxy.allowed_networks = vec![lan.trunc().to_string(), "127.0.0.1/32".into()];
    config.proxy.connect_ports = vec![trusted.port];
    config.proxy.tls.enabled = true;
    config.proxy.tls.upstream_ca_certificates_pem = vec![fs::read_to_string(origin_ca.ca_cert())?];
    config.redis.enabled = true;
    // This selector explicitly covers updater process restoration as well as
    // scanning; automatic update networking is otherwise disabled by default.
    config.antivirus.automatic_updates = true;
    let change = product_call(
        &credential,
        Operation::SetUtm,
        json!({"expected_revision":snapshot.policy.revision,"config":config}),
    )
    .await?;
    product_confirm(&credential, &change).await?;
    let before = fs::read_to_string("/run/aegis/controller.pid")?
        .trim()
        .parse::<u32>()?;
    let proxy = proxy_client(&config, &paths)?;
    let (status, body) = fetch(&proxy, trusted.port, "clean").await?;
    ensure!(
        status == 200 && body == CLEAN,
        "product API activation did not deliver a scanned clean response"
    );
    latest(&paths, "clean")?;
    ensure!(
        proxy_activation(&paths)?["generation"] == 1,
        "initial empty containment unexpectedly reloaded the product listener"
    );
    println!("PASS protected CA import, enabled UTM policy, explicit confirmation and real LAN proxy traffic");
    let started = std::time::Instant::now();
    let restart = tokio::task::spawn_blocking(|| {
        utm::run_native(Path::new("/etc/init.d/S40aegis"), &["restart".into()], 390)
    });
    let mut observed_guard = false;
    while !restart.is_finished() {
        let ready = fs::read_to_string("/run/aegis/controller-ready").ok();
        if ready
            .as_deref()
            .map(str::trim)
            .is_none_or(|v| v != before.to_string())
        {
            let forwarding = fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?
                .trim()
                .to_string();
            let guard = forwarding == "0"
                || native("/usr/sbin/nft", &["list", "table", "inet", "aegis_boot"]).is_ok()
                || native(
                    "/usr/sbin/nft",
                    &["list", "table", "inet", "aegis_controller_guard"],
                )
                .is_ok();
            // A new identity may already have completed initialization between
            // reading its ready file and observing the independent guard.
            if !guard {
                let pid = fs::read_to_string("/run/aegis/controller.pid")?
                    .trim()
                    .parse::<u32>()?;
                aegis::control::actuator_ready(Path::new("/run/aegis-control/control.sock"), pid)
                    .await?;
            } else {
                observed_guard = true;
            }
        }
        ensure!(
            started.elapsed() < Duration::from_secs(395),
            "product restart exceeded fixture bound"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    restart.await??;
    ensure!(
        observed_guard,
        "controlled restart did not expose an independently held initialization interval"
    );
    let after = fs::read_to_string("/run/aegis/controller.pid")?
        .trim()
        .parse::<u32>()?;
    ensure!(after != before, "product controller did not restart");
    native(
        "/usr/bin/aegis",
        &[
            "actuator-ready",
            "--socket",
            "/run/aegis-control/control.sock",
            "--expected-pid",
            &after.to_string(),
        ],
    )?;
    let wrong_started = std::time::Instant::now();
    ensure!(
        native(
            "/usr/bin/aegis",
            &[
                "actuator-ready",
                "--socket",
                "/run/aegis-control/control.sock",
                "--expected-pid",
                "1"
            ]
        )
        .is_err(),
        "readiness accepted a different live process"
    );
    ensure!(
        wrong_started.elapsed() < Duration::from_secs(6),
        "wrong-PID readiness was not bounded"
    );
    let state = product_call(&credential, Operation::Utm, json!({})).await?;
    let services = state["status"]["services"]
        .as_array()
        .context("product UTM service observation missing")?;
    for service in ["squid", "clamd", "freshclam", "icap", "redis"] {
        ensure!(
            services
                .iter()
                .any(|v| v["service"] == service && v["owned_running"] == true),
            "product supervisor lost owned {service}"
        );
    }
    ensure!(
        state["config"]["enabled"] == true,
        "confirmed UTM policy was not restored"
    );
    ensure!(
        state["status"]["proxy_readiness"]["ready"] == true,
        "product readiness did not acknowledge the exact owned proxy listener"
    );
    aegis::maintenance::probe_management_https(
        &controller.join("tls/server.crt"),
        snapshot.policy.management.https_port,
    )
    .await?;
    let proxy = proxy_client(&config, &paths)?;
    let (status, body) = fetch(&proxy, trusted.port, "clean").await?;
    ensure!(
        status == 200 && body == CLEAN,
        "clean TLS download failed after product restart"
    );
    latest(&paths, "clean")?;
    let (status, body) = fetch(&proxy, trusted.port, "eicar").await?;
    blocked(status, &body)?;
    latest(&paths, "malware")?;
    println!("PASS actual S40 restart, guarded initialization, exact-PID readiness, all five owned UTM engines and pinned HTTPS frontend");
    println!("PASS actual supervisor restored TLS clean delivery and blocked EICAR before original-byte release");
    let current: aegis::runtime::Snapshot =
        serde_json::from_value(product_call(&credential, Operation::Snapshot, json!({})).await?)?;
    let mut tunnel_config = config.clone();
    tunnel_config.proxy.tls.enabled = false;
    tunnel_config
        .proxy
        .connect_ports
        .push(snapshot.policy.management.https_port);
    tunnel_config.proxy.connect_ports.sort_unstable();
    tunnel_config.proxy.connect_ports.dedup();
    let change = product_call(
        &credential,
        Operation::SetUtm,
        json!({"expected_revision":current.policy.revision,"config":tunnel_config}),
    )
    .await?;
    product_confirm(&credential, &change).await?;
    aegis::maintenance::probe_management_https(
        &controller.join("tls/server.crt"),
        snapshot.policy.management.https_port,
    )
    .await?;
    let before_guard = protected_proxy_counter()?;
    let through_proxy = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!(
            "http://{}",
            std::net::SocketAddr::new(config.proxy.listen_address.parse()?, config.proxy.port)
        ))?)
        .add_root_certificate(reqwest::Certificate::from_pem(&fs::read(
            controller.join("tls/server.crt"),
        )?)?)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(20))
        .build()?;
    let response = through_proxy
        .get(format!(
            "https://127.0.0.1:{}/healthz",
            snapshot.policy.management.https_port
        ))
        .send()
        .await;
    if let Ok(response) = response {
        ensure!(
            !response.status().is_success(),
            "proxy CONNECT crossed the management boundary"
        );
    }
    ensure!(
        protected_proxy_counter()? > before_guard,
        "negative proxy test did not hit the protected kernel output rule"
    );
    println!("PASS explicit TLS-disabled CONNECT cannot bypass protected management; kernel drop counter increased and direct pinned frontend remains healthy");
    let final_snapshot: aegis::runtime::Snapshot =
        serde_json::from_value(product_call(&credential, Operation::Snapshot, json!({})).await?)?;
    let change = product_call(
        &credential,
        Operation::SetUtm,
        json!({"expected_revision":final_snapshot.policy.revision,"config":snapshot.policy.utm}),
    )
    .await?;
    product_confirm(&credential, &change).await?;
    trusted.handle.shutdown();
    println!(
        "NATIVE_UTM_PRODUCT_GATE {}",
        json!({"passed":true,"scope":"protected product API and actual S40 supervisor restart on isolated LAN NIC","signed_database_source":"read-only diagnostic fixture","wrong_live_pid_rejected":true,"initialization_guard_observed":true,"credentials_exported":false,"elapsed_seconds":started.elapsed().as_secs()})
    );
    Ok(())
}
async fn fetch(client: &reqwest::Client, port: u16, route: &str) -> Result<(u16, Vec<u8>)> {
    let response = client
        .get(format!("https://127.0.0.1:{port}/{route}"))
        .send()
        .await?;
    let status = response.status().as_u16();
    let bytes = response.bytes().await?;
    ensure!(
        bytes.len() <= 128 * 1024,
        "native response exceeded fixture bound"
    );
    Ok((status, bytes.to_vec()))
}
fn blocked(status: u16, body: &[u8]) -> Result<()> {
    ensure!(
        status >= 400,
        "blocked fixture unexpectedly succeeded ({status})"
    );
    ensure!(
        !body.windows(EICAR.len()).any(|w| w == EICAR),
        "EICAR original bytes escaped inspection"
    );
    ensure!(
        !body
            .windows(b"AEGIS-OVERSIZE-ORIGINAL-".len())
            .any(|w| w == b"AEGIS-OVERSIZE-ORIGINAL-"),
        "oversized original bytes escaped inspection"
    );
    Ok(())
}

#[test]
#[ignore = "dedicated appliance child namespace and actual nftables kernel required"]
fn guest_granular_mark_copy_gate() -> Result<()> {
    use aegis::granular_firewall::{
        self, Action, Family, MarkCopy, MarkCopyDirection, Protocol, Rule,
    };
    ensure!(
        std::env::var("AEGIS_NATIVE_GUEST").as_deref() == Ok("1"),
        "explicit guest acknowledgement required"
    );
    aegis::maintenance::require_appliance()?;
    ensure!(
        fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        "initial namespace forbidden for packet fixture"
    );
    native("/usr/sbin/ip", &["link", "set", "lo", "up"])?;
    ensure!(
        native(
            "/usr/sbin/nft",
            &["list", "table", "inet", "aegis_granular_mark_qa"]
        )
        .is_err(),
        "fixture table already exists"
    );
    let copies = [
        ("pc", MarkCopyDirection::PacketToConnection, 0xff),
        ("cp", MarkCopyDirection::ConnectionToPacket, 0xff00),
        ("full", MarkCopyDirection::ConnectionToPacket, u32::MAX),
    ];
    let rules = copies
        .into_iter()
        .map(|(id, direction, mask)| Rule {
            id: id.into(),
            family: Family::Ipv4,
            protocol: Protocol::Udp,
            action: Action::Continue,
            copy_mark: Some(MarkCopy { direction, mask }),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    let mut config = String::from("table inet aegis_granular_mark_qa {\n");
    config.push_str(&granular_firewall::emit_objects(
        &rules,
        &aegis::policy::Policy::example(),
    )?);
    config.push_str("chain output { type filter hook output priority 0; policy accept;\n\
        ip daddr 127.0.0.1 udp dport 19777 meta mark set 0x12340042 ct mark set 0xabcd0100 jump gf_action_pc\n\
        ip daddr 127.0.0.1 udp dport 19777 ct mark 0xabcd0142 meta mark 0x12340042 counter comment \"copy-pc-preserves-outside-mask\"\n\
        ip daddr 127.0.0.1 udp dport 19777 ct mark set 0xabcd8042 meta mark set 0x12340001 jump gf_action_cp\n\
        ip daddr 127.0.0.1 udp dport 19777 ct mark 0xabcd8042 meta mark 0x12348001 counter comment \"copy-cp-preserves-outside-mask\"\n\
        ip daddr 127.0.0.1 udp dport 19777 jump gf_action_full\n\
        ip daddr 127.0.0.1 udp dport 19777 ct mark 0xabcd8042 meta mark 0xabcd8042 counter comment \"copy-full-width\"\n}\n}\n");
    let filename = Path::new("/run/aegis-granular-mark-qa.nft");
    fs::write(filename, config)?;
    native("/usr/sbin/nft", &["--check", "--file", path(filename)])?;
    native("/usr/sbin/nft", &["--file", path(filename)])?;
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = native(
                "/usr/sbin/nft",
                &["delete", "table", "inet", "aegis_granular_mark_qa"],
            );
        }
    }
    let _cleanup = Cleanup;
    let listener = std::net::UdpSocket::bind("127.0.0.1:19777")?;
    listener.set_read_timeout(Some(Duration::from_secs(3)))?;
    let client = std::net::UdpSocket::bind("127.0.0.1:0")?;
    client.send_to(b"AEGIS harmless mark-copy proof", "127.0.0.1:19777")?;
    let mut bytes = [0u8; 64];
    ensure!(
        listener.recv(&mut bytes)? > 0,
        "fixture UDP packet was not delivered"
    );
    let readback: Value = serde_json::from_slice(&native(
        "/usr/sbin/nft",
        &["--json", "list", "table", "inet", "aegis_granular_mark_qa"],
    )?)?;
    for expected in [
        "copy-pc-preserves-outside-mask",
        "copy-cp-preserves-outside-mask",
        "copy-full-width",
    ] {
        let rule = readback["nftables"]
            .as_array()
            .context("nft JSON missing")?
            .iter()
            .find_map(|v| v.get("rule").filter(|rule| rule["comment"] == expected))
            .context("copy counter rule missing")?;
        ensure!(
            rule["expr"]
                .as_array()
                .context("nft expressions missing")?
                .iter()
                .any(|v| v["counter"]["packets"] == 1),
            "actual packet did not prove {expected}"
        );
        println!("PASS actual kernel packet {expected}");
    }
    Ok(())
}
fn latest(paths: &UtmPaths, expected: &str) -> Result<Value> {
    let events = content_scan::evidence_tail(paths, 1)?;
    let value = events
        .first()
        .context("missing native verdict evidence")?
        .clone();
    ensure!(
        value["verdict"]["verdict"] == expected,
        "native verdict was {}, expected {expected}",
        value["verdict"]["verdict"]
    );
    ensure!(
        value["malicious_bytes_released"] == false,
        "invalid native evidence release flag"
    );
    Ok(value)
}
struct RuntimeGuard {
    config: UtmConfig,
    paths: UtmPaths,
}
struct QosGuard {
    root: PathBuf,
    interfaces: Vec<String>,
}
impl Drop for QosGuard {
    fn drop(&mut self) {
        let _ = native("/usr/sbin/nft", &["delete", "table", "inet", "aegis_qos"]);
        if let Err(error) = qos::apply(&self.root, &qos::QosConfig::default(), &self.interfaces) {
            eprintln!("Native combined QoS cleanup failed: {error:#}");
        }
    }
}
fn proxy_origin_queues(origin_port: u16) -> qos::QosConfig {
    let classes = [(2, 4), (42, 1)]
        .into_iter()
        .map(|(id, priority)| qos::QosClass {
            id,
            parent: None,
            rate_kbit: 100_000,
            ceil_kbit: 1_000_000,
            priority,
            burst_bytes: 65536,
            quantum: 1514,
            fq_codel: qos::FqCodelConfig::default(),
            tx_queue: None,
        })
        .collect();
    let rules = [false, true]
        .into_iter()
        .map(|response| qos::QosRule {
            id: if response {
                "proxy-response"
            } else {
                "proxy-request"
            }
            .into(),
            enabled: true,
            interface: "lo".into(),
            direction: qos::Direction::Egress,
            family: qos::Family::Ipv4,
            source: if response {
                format!("{GEO_ORIGIN}/32")
            } else {
                String::new()
            },
            destination: if response {
                String::new()
            } else {
                format!("{GEO_ORIGIN}/32")
            },
            protocol: qos::Protocol::Tcp,
            source_port: response.then_some(origin_port),
            destination_port: (!response).then_some(origin_port),
            dscp_match: None,
            class_id: 42,
            set_dscp: None,
            set_priority: None,
            save_connection_mark: false,
        })
        .collect();
    qos::QosConfig {
        enabled: true,
        links: vec![qos::QosLink {
            interface: "lo".into(),
            direction: qos::Direction::Egress,
            bandwidth_kbit: 1_000_000,
            default_class: 2,
            classes,
        }],
        rules,
        vlan_priority_maps: vec![],
    }
}
fn proxy_queue_bytes() -> Result<u64> {
    let observed: Vec<Value> = serde_json::from_slice(&native(
        "/usr/sbin/tc",
        &["-s", "-j", "class", "show", "dev", "lo"],
    )?)?;
    let class = observed
        .iter()
        .find(|v| {
            v["classid"].as_str() == Some("ae61:2a") || v["handle"].as_str() == Some("ae61:2a")
        })
        .context("combined proxy HTB class42 is absent")?;
    class["bytes"]
        .as_u64()
        .or_else(|| class["stats"]["bytes"].as_u64())
        .context("native combined proxy HTB bytes unavailable")
}
fn proxy_queue_classification() -> Result<(u64, u64)> {
    let observed: Value = serde_json::from_slice(&native(
        "/usr/sbin/nft",
        &["--json", "list", "chain", "inet", "aegis_qos", "classify_0"],
    )?)?;
    let rules = observed["nftables"]
        .as_array()
        .context("combined QoS classifier list missing")?;
    let count = |comment: &str| -> Result<u64> {
        rules
            .iter()
            .find_map(|entry| entry.get("rule").filter(|rule| rule["comment"] == comment))
            .context("combined QoS origin rule missing")?["expr"]
            .as_array()
            .context("combined QoS expressions missing")?
            .iter()
            .find_map(|expr| expr["counter"]["packets"].as_u64())
            .context("combined QoS classifier packet counter missing")
    };
    Ok((count("qos:proxy-request")?, count("qos:proxy-response")?))
}
struct GeoGuard;
impl Drop for GeoGuard {
    fn drop(&mut self) {
        let _ = native("/usr/sbin/nft", &["delete", "table", "inet", "aegis_geo"]);
    }
}
fn apply_geo(root: &Path, config: &geo::GeoConfig) -> Result<()> {
    let text = geo::compile_or_recover(root, config, &["lo".into()])?.nft;
    let file = root.join("native-geo.nft");
    fs::write(&file, text)?;
    native("/usr/sbin/nft", &["--check", "--file", path(&file)])?;
    native("/usr/sbin/nft", &["--file", path(&file)])?;
    Ok(())
}
fn geo_origin_counter() -> Result<u64> {
    let observed: Value = serde_json::from_slice(&native(
        "/usr/sbin/nft",
        &["--json", "list", "chain", "inet", "aegis_geo", "output"],
    )?)?;
    let readback = serde_json::to_string(&observed)?;
    ensure!(
        readback.len() <= 16 * 1024,
        "combined Geo output readback exceeds diagnostic bound"
    );
    println!("NATIVE_GEO_OUTPUT {readback}");
    observed["nftables"]
        .as_array()
        .context("Geo kernel rule list missing")?
        .iter()
        .find_map(|entry| {
            entry
                .get("rule")
                // This fixture imports one IPv4 database. The compiler adds a
                // family suffix only when both database families are present.
                .filter(|r| r["comment"] == "geo:proxy-origin:blocked")
        })
        .context("Geo proxy-origin output rule missing")?["expr"]
        .as_array()
        .context("Geo output expressions missing")?
        .iter()
        .find_map(|expr| expr["counter"]["packets"].as_u64())
        .context("Geo output packet counter missing")
}
async fn combined_geo_proxy_gate(
    root: &Path,
    config: &UtmConfig,
    paths: &UtmPaths,
    origin: &Origin,
    control_port: u16,
) -> Result<()> {
    ensure!(
        config.enabled
            && config.proxy.tls.enabled
            && config.antivirus.enabled
            && config.redis.enabled,
        "combined gate requires live TLS, antivirus and Redis"
    );
    ensure!(
        native("/usr/sbin/nft", &["list", "table", "inet", "aegis_geo"]).is_err(),
        "combined gate cannot replace an existing Geo table"
    );
    ensure!(
        native("/usr/sbin/nft", &["list", "table", "inet", "aegis_qos"]).is_err(),
        "combined gate cannot replace an existing QoS table"
    );
    let interfaces = vec!["lo".into()];
    let queues = proxy_origin_queues(origin.port);
    let queue_file = root.join("native-qos.nft");
    fs::write(&queue_file, qos::compile_nft(&queues, &interfaces)?)?;
    native("/usr/sbin/nft", &["--check", "--file", path(&queue_file)])?;
    let _queues_guard = QosGuard {
        root: root.to_path_buf(),
        interfaces: interfaces.clone(),
    };
    native("/usr/sbin/nft", &["--file", path(&queue_file)])?;
    qos::apply(root, &queues, &interfaces)?;
    ensure!(
        qos::healthy(&queues, &interfaces)?,
        "combined proxy queue ownership did not verify"
    );
    let queued_before = proxy_queue_bytes()?;
    let origin_ip = u32::from(GEO_ORIGIN.parse::<std::net::Ipv4Addr>()?);
    let geo_root = root.join("geo");
    let database = geo::import_csv(
        &geo_root,
        format!("\"{origin_ip}\",\"{origin_ip}\",\"ZZ\",\"Fixture Land\"\n").as_bytes(),
        Some(geo::GeoFamily::Ipv4),
    )?;
    let mut policy = geo::GeoConfig {
        enabled: true,
        database_sha256: Some(database.sha256),
        ipv6_database_sha256: None,
        blocked_countries: vec![],
        scopes: vec![geo::GeoScope {
            id: "proxy-origin".into(),
            enabled: true,
            chain: geo::GeoChain::Output,
            direction: geo::GeoDirection::Outbound,
            interfaces: vec!["lo".into()],
        }],
        unknown_action: geo::UnknownAction::Allow,
    };
    let _guard = GeoGuard;
    apply_geo(&geo_root, &policy)?;
    let client = proxy_client(config, paths)?;
    let url = format!("https://{GEO_ORIGIN}:{}/geo-clean", origin.port);
    let response = client.get(&url).send().await?;
    ensure!(
        response.status() == 200 && response.bytes().await?.as_ref() == CLEAN,
        "combined gate allowed-origin control failed"
    );
    ensure!(
        latest(paths, "clean")?["dst_ip"] == GEO_ORIGIN,
        "combined gate did not authenticate the distinct origin IP"
    );
    let queued_clean = proxy_queue_bytes()?;
    ensure!(
        queued_clean > queued_before,
        "clean bumped response did not traverse the HTB origin class"
    );
    let classified = proxy_queue_classification()?;
    ensure!(
        classified.0 > 0 && classified.1 > 0,
        "both proxy-origin directions must match their actual nft queue selectors"
    );
    let response = client
        .get(format!("https://{GEO_ORIGIN}:{}/eicar", origin.port))
        .send()
        .await?;
    let status = response.status().as_u16();
    let body = response.bytes().await?;
    blocked(status, &body)?;
    latest(paths, "malware")?;
    ensure!(
        proxy_queue_bytes()? > queued_clean,
        "malicious origin response did not traverse the configured queue before inspection"
    );
    let requests_before = origin.requests.load(Ordering::SeqCst);
    ensure!(
        requests_before > 0,
        "combined origin did not receive the allowed request"
    );
    policy.blocked_countries = vec!["ZZ".into()];
    apply_geo(&geo_root, &policy)?;
    let counter_before = geo_origin_counter()?;
    let denied_client = proxy_client(config, paths)?;
    let denied = tokio::time::timeout(Duration::from_secs(20), async {
        let response = denied_client.get(&url).send().await?;
        Ok::<_, anyhow::Error>((response.status().as_u16(), response.bytes().await?))
    })
    .await;
    if let Ok(Ok((status, body))) = denied {
        ensure!(
            status >= 400 && body.as_ref() != CLEAN,
            "Geo denied proxy origin was delivered to the client"
        );
    }
    let denied_packets = geo_origin_counter()?.saturating_sub(counter_before);
    ensure!(
        denied_packets > 0,
        "actual proxy traffic did not increment the Geo output deny counter"
    );
    ensure!(
        origin.requests.load(Ordering::SeqCst) == requests_before,
        "Geo denial still allowed an HTTP request to reach the origin"
    );
    // The client and ICAP endpoints remain on 127.0.0.1, which is outside the
    // synthetic blocked range. A separate trusted origin control distinguishes
    // geographic output enforcement from a general proxy/scanner outage.
    let (status, control) = fetch(&client, control_port, "clean").await?;
    ensure!(
        status == 200 && control == CLEAN,
        "unblocked origin stopped working during geographic denial"
    );
    latest(paths, "clean")?;
    policy.blocked_countries.clear();
    apply_geo(&geo_root, &policy)?;
    let queued_denied = proxy_queue_bytes()?;
    let restored = proxy_client(config, paths)?;
    let response = restored.get(&url).send().await?;
    ensure!(
        response.status() == 200 && response.bytes().await?.as_ref() == CLEAN,
        "Geo reallow did not restore the inspected TLS response"
    );
    let event = latest(paths, "clean")?;
    ensure!(
        event["dst_ip"] == GEO_ORIGIN && event["verdict"]["cache_hit"] == true,
        "Geo reallow lost authenticated origin or versioned Redis metadata"
    );
    let queued_restored = proxy_queue_bytes()?;
    ensure!(
        queued_restored > queued_denied,
        "Geo reallow bypassed the HTB origin class"
    );
    ensure!(
        qos::healthy(&queues, &interfaces)?,
        "traffic changed native QoS ownership"
    );
    ensure!(
        qos::apply(root, &queues, &interfaces)?["changed"] == false,
        "unchanged combined QoS was unnecessarily rebuilt"
    );
    println!("PASS combined Geo output deny/reallow, actual bounded HTB/FQ-CoDel origin queue, TLS bump, ClamAV malware withholding and Redis metadata; denied_packets={denied_packets}; clean_class_bytes={}; restored_class_bytes={}", queued_clean - queued_before, queued_restored - queued_denied);
    Ok(())
}
impl Drop for RuntimeGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "Native UTM state: {}",
                utm::status(&self.config, &self.paths, true)
            );
        }
        let _ = utm::stop(&self.paths);
    }
}
struct HiddenSocket {
    original: PathBuf,
    hidden: PathBuf,
}
impl HiddenSocket {
    fn hide(original: PathBuf) -> Result<Self> {
        let hidden = original.with_extension("qa-unavailable");
        ensure!(!hidden.exists(), "fixture hidden socket exists");
        fs::rename(&original, &hidden)?;
        Ok(Self { original, hidden })
    }
}
impl Drop for HiddenSocket {
    fn drop(&mut self) {
        let _ = fs::rename(&self.hidden, &self.original);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "disposable appliance guest, complete signed CVD medium and isolated child namespace required"]
async fn guest_clamd_cold_load_profile() -> Result<()> {
    use std::os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::PermissionsExt, process::CommandExt},
    };
    ensure!(
        std::env::var("AEGIS_NATIVE_GUEST").as_deref() == Ok("1"),
        "explicit native guest acknowledgement required"
    );
    aegis::maintenance::require_appliance()?;
    ensure!(
        fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        "initial network namespace forbidden"
    );
    ensure!(
        fs::read_to_string("/proc/cmdline")?
            .split_whitespace()
            .any(|v| v == "aegis.ephemeral=1"),
        "disposable ephemeral guest required"
    );
    native("/usr/sbin/ip", &["link", "set", "lo", "up"])?;
    let root = PathBuf::from(format!(
        "/var/lib/aegis/clamd-profile-{}",
        std::process::id()
    ));
    ensure!(!root.exists(), "profile path already exists");
    fs::create_dir(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o711))?;
    let paths = UtmPaths {
        data: root.join("data"),
        run: PathBuf::from(format!("/run/aegis-clamd-profile-{}", std::process::id())),
    };
    let mut config = UtmConfig::default();
    config.enabled = true;
    config.antivirus.max_object_bytes = 16 * 1024;
    config.antivirus.max_expanded_bytes = 64 * 1024;
    config.antivirus.max_archive_depth = 4;
    utm::write_compiled(&config, &paths)?;
    let signatures = PathBuf::from(std::env::var("AEGIS_UTM_SIGNATURES")?);
    ensure!(
        signatures.is_absolute(),
        "absolute signed database fixture required"
    );
    for name in ["main.cvd", "daily.cvd", "bytecode.cvd"] {
        let source = signatures.join(name);
        let metadata = fs::symlink_metadata(&source)?;
        ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() > 512
                && metadata.len() <= 256 * 1024 * 1024,
            "invalid signed diagnostic database"
        );
        let destination = paths.data.join("signatures").join(name);
        fs::copy(source, &destination)?;
        owner(&destination, utm::SCANNER_UID)?;
        println!("PROFILE signed_database={name} bytes={}", metadata.len());
    }
    let service = utm::service_plan(&config, &paths)?
        .into_iter()
        .find(|s| s.name == "clamd")
        .context("native clamd plan missing")?;
    let output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(paths.run.join("clamd-startup.stderr"))?;
    let mut command = std::process::Command::new(&service.executable);
    command
        .args(&service.arguments)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(output.try_clone()?))
        .stderr(std::process::Stdio::from(output))
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(utm::SCANNER_UID) != 0
                || libc::setuid(utm::SCANNER_UID) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);
            let files = libc::rlimit {
                rlim_cur: 4096,
                rlim_max: 4096,
            };
            let core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &files) != 0
                || libc::setrlimit(libc::RLIMIT_CORE, &core) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let started = std::time::Instant::now();
    let mut child = command.spawn()?;
    let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) } as i32;
    if descriptor < 0 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(std::io::Error::last_os_error().into());
    }
    struct ChildGuard {
        child: std::process::Child,
        descriptor: OwnedFd,
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            for signal in [libc::SIGTERM, libc::SIGKILL] {
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        self.descriptor.as_raw_fd(),
                        signal,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                }
                let mut event = libc::pollfd {
                    fd: self.descriptor.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut event, 1, 1000) } > 0 {
                    let _ = self.child.wait();
                    break;
                }
            }
        }
    }
    let mut guard = ChildGuard {
        child,
        descriptor: unsafe { OwnedFd::from_raw_fd(descriptor) },
    };
    let mut next_sample = 0;
    let outcome = async {
        loop {
            let elapsed = started.elapsed().as_secs();
            if elapsed >= next_sample {
                let status = fs::read_to_string(format!("/proc/{}/status", guard.child.id()))?;
                let stat = fs::read_to_string(format!("/proc/{}/stat", guard.child.id()))?;
                let fields = stat
                    .rsplit_once(") ")
                    .context("invalid clamd profile stat")?
                    .1
                    .split_whitespace()
                    .collect::<Vec<_>>();
                let fields_json = status
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .filter(|(key, _)| {
                        [
                            "State",
                            "VmRSS",
                            "VmSize",
                            "Threads",
                            "Uid",
                            "Gid",
                            "NoNewPrivs",
                        ]
                        .contains(key)
                    })
                    .map(|(key, value)| (key.to_owned(), Value::String(value.trim().to_owned())))
                    .collect::<serde_json::Map<_, _>>();
                println!(
                    "PROFILE elapsed_seconds={elapsed} user_ticks={} system_ticks={} status={}",
                    fields.get(11).unwrap_or(&"?"),
                    fields.get(12).unwrap_or(&"?"),
                    Value::Object(fields_json)
                );
                next_sample = elapsed + 15;
            }
            if let Some(status) = guard.child.try_wait()? {
                anyhow::bail!("native clamd exited during cold load: {status}");
            }
            if paths.clamd_socket().exists() {
                let identity = content_scan::engine_identity(&paths, &config).await?;
                println!(
                    "PASS native full-database cold start elapsed_millis={} engine={}",
                    started.elapsed().as_millis(),
                    serde_json::to_string(&identity)?
                );
                break;
            }
            ensure!(
                elapsed < 240,
                "native full-database cold load exceeded diagnostic240-second bound"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        for (name, bytes, expected) in [
            ("clean", CLEAN.to_vec(), content_scan::Verdict::Clean),
            ("eicar", EICAR.to_vec(), content_scan::Verdict::Malware),
            (
                "zip_clean",
                base64::engine::general_purpose::STANDARD.decode(ZIP_CLEAN)?,
                content_scan::Verdict::Clean,
            ),
            (
                "zip_eicar",
                base64::engine::general_purpose::STANDARD.decode(ZIP_EICAR)?,
                content_scan::Verdict::Malware,
            ),
            (
                "encrypted_zip",
                base64::engine::general_purpose::STANDARD.decode(ENCRYPTED_ZIP)?,
                content_scan::Verdict::Unscannable,
            ),
            (
                "expansion_zip",
                base64::engine::general_purpose::STANDARD.decode(EXPANSION_ZIP)?,
                content_scan::Verdict::LimitExceeded,
            ),
        ] {
            let file = root.join(format!("harmless-profile-{name}"));
            fs::write(&file, bytes)?;
            let result = content_scan::scan_file(
                &config,
                &paths,
                &file,
                &content_scan::ObjectContext::default(),
            )
            .await?;
            ensure!(
                result.verdict == expected,
                "native standalone scan outcome {name}: {}",
                serde_json::to_string(&result)?
            );
            if name == "zip_clean" {
                ensure!(
                    result
                        .reason
                        .contains("1 independently expanded archive members scanned"),
                    "native archive member was not independently scanned"
                );
            }
            println!(
                "PASS native standalone full-database scan {name} {}",
                serde_json::to_string(&result)?
            );
        }
        Ok(())
    }
    .await;
    for filename in [
        paths.run.join("clamd/clamd.log"),
        paths.run.join("clamd-startup.stderr"),
    ] {
        if let Ok(bytes) = utm::read_regular(&filename, 2 * 1024 * 1024) {
            let start = bytes.len().saturating_sub(8192);
            println!(
                "PROFILE bounded_native_log={}\n{}",
                filename.file_name().unwrap().to_string_lossy(),
                String::from_utf8_lossy(&bytes[start..])
            );
        }
    }
    outcome
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real appliance, installed native engines, isolated child network namespace and verified CVD medium required"]
async fn guest_utm_tls_antivirus_redis_gate() -> Result<()> {
    ensure!(
        std::env::var("AEGIS_NATIVE_GUEST").as_deref() == Ok("1"),
        "AEGIS_NATIVE_GUEST=1 required"
    );
    aegis::maintenance::require_appliance()?;
    ensure!(
        fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        "initial appliance namespace is forbidden"
    );
    let links: Vec<Value> =
        serde_json::from_slice(&native("/usr/sbin/ip", &["-j", "-d", "link", "show"])?)?;
    pristine_links(&links)?;
    native("/usr/sbin/ip", &["link", "set", "lo", "up"])?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    native(
        "/usr/sbin/ip",
        &["address", "add", &format!("{GEO_ORIGIN}/32"), "dev", "lo"],
    )?;
    let root = PathBuf::from(format!("/var/lib/aegis/utm-native-{}", std::process::id()));
    ensure!(!root.exists(), "native fixture path already exists");
    fs::create_dir(&root)?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o711))?;
    }
    let paths = UtmPaths {
        data: root.join("data"),
        run: PathBuf::from(format!("/run/aegis-utm-native-{}", std::process::id())),
    };
    utm::prepare_paths(&paths)?;
    let signatures = PathBuf::from(std::env::var("AEGIS_UTM_SIGNATURES")?);
    ensure!(
        signatures.is_absolute(),
        "fixture signature path must be absolute"
    );
    for file in ["daily.cvd", "main.cvd", "bytecode.cvd"] {
        let from = signatures.join(file);
        let to = paths.data.join("signatures").join(file);
        let metadata = fs::symlink_metadata(&from)?;
        ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= 256 * 1024 * 1024,
            "invalid diagnostic signature file"
        );
        fs::copy(from, &to)?;
        owner(&to, utm::SCANNER_UID)?;
    }
    utm::generate_ca(&paths, 30)?;
    let origin_ca = UtmPaths::new(&root.join("origin-authority"));
    utm::generate_ca(&origin_ca, 30)?;
    let (certificate, key) =
        make_origin_certificate(&root.join("trusted-origin"), &origin_ca, true)?;
    let (bad_certificate, bad_key) =
        make_origin_certificate(&root.join("untrusted-origin"), &origin_ca, false)?;
    let trusted = origin(&certificate, &key).await?;
    let untrusted = origin(&bad_certificate, &bad_key).await?;
    let geographic = origin_at(&certificate, &key, GEO_ORIGIN).await?;
    let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let proxy_port = proxy_listener.local_addr()?.port();
    drop(proxy_listener);
    let mut config = UtmConfig::default();
    config.enabled = true;
    config.proxy.port = proxy_port;
    config.proxy.connect_ports = vec![trusted.port, untrusted.port, geographic.port];
    config.proxy.connect_ports.sort_unstable();
    config.proxy.connect_ports.dedup();
    config.proxy.enforce_proxy = false;
    config.proxy.tls.enabled = true;
    config.proxy.tls.upstream_ca_certificates_pem = vec![fs::read_to_string(origin_ca.ca_cert())?];
    config.redis.enabled = true;
    config.antivirus.max_object_bytes = 16 * 1024;
    config.antivirus.max_expanded_bytes = 64 * 1024;
    config.antivirus.max_archive_depth = 4;
    let mut guard = RuntimeGuard {
        config: config.clone(),
        paths: paths.clone(),
    };
    if let Err(error) = utm::apply(&config, &paths) {
        let _ = preflight_diagnostics(&paths);
        for file in [
            paths.run.join("proxy/cache.log"),
            paths.run.join("clamd/clamd.log"),
            paths.run.join("clamd/freshclam.log"),
        ] {
            if let Ok(bytes) = fs::read(file) {
                let start = bytes.len().saturating_sub(4096);
                eprintln!(
                    "Native service diagnostic: {}",
                    String::from_utf8_lossy(&bytes[start..])
                );
            }
        }
        return Err(error.context("native UTM service activation"));
    }
    println!("PASS actual native service ownership and endpoint readiness");
    let client = proxy_client(&config, &paths)?;
    let (status, bytes) = fetch(&client, trusted.port, "clean").await?;
    ensure!(
        status == 200 && bytes == CLEAN,
        "trusted TLS clean download failed ({status}): {}",
        String::from_utf8_lossy(&bytes)
    );
    ensure!(
        latest(&paths, "clean")?["dst_ip"] == "127.0.0.1",
        "actual Squid origin IP metadata was not observed"
    );
    println!("PASS TLS interception with trusted enterprise origin and inspection CA");
    let initial_activation = proxy_activation(&paths)?;
    for _ in 0..3 {
        utm::sync_actions(&paths, &[], &[], aegis::runtime::now(), true)?;
        ensure!(
            proxy_activation(&paths)? == initial_activation
                && !utm::reload_recovery_pending(&paths),
            "unchanged containment replaced the listener acknowledgement"
        );
    }
    let unchanged_client = proxy_client(&config, &paths)?;
    let (status, body) = fetch(&unchanged_client, trusted.port, "clean").await?;
    ensure!(
        status == 200
            && body == CLEAN
            && utm::status(&config, &paths, true)["proxy_readiness"]["ready"] == true,
        "unchanged containment interrupted the acknowledged native proxy listener"
    );
    println!("PASS repeated no-op containment preserves listener inode/generation and immediate inspected delivery");
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let before = content_scan::evidence_tail(&paths, 256)?.len();
        let http = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", EICAR.len());
        let header = format!("RESPMOD icap://127.0.0.1:11344/scan ICAP/1.0\r\nX-Client-IP: 127.0.0.1\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n",http.len());
        let mut socket =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, utm::ICAP_PORT)).await?;
        let mut request = header.into_bytes();
        request.extend_from_slice(http.as_bytes());
        request.extend_from_slice(format!("{:x}\r\n", EICAR.len()).as_bytes());
        request.extend_from_slice(EICAR);
        request.extend_from_slice(b"\r\n0\r\n\r\n");
        socket.write_all(&request).await?;
        let mut reply = Vec::new();
        let received =
            tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut reply)).await?;
        ensure!(
            received.is_ok()
                || received
                    .as_ref()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset),
            "unauthenticated ICAP did not close"
        );
        ensure!(
            reply.is_empty() && content_scan::evidence_tail(&paths, 256)?.len() == before,
            "unauthenticated ICAP created client evidence or received a service response"
        );
    }
    println!("PASS authenticated ICAP metadata rejects local evidence forgery");
    let (status, bytes) = fetch(&client, trusted.port, "clean").await?;
    ensure!(
        status == 200 && bytes == CLEAN,
        "repeated clean download failed"
    );
    ensure!(
        latest(&paths, "clean")?["verdict"]["cache_hit"] == true,
        "Redis metadata cache did not record matching prior verdict"
    );
    println!("PASS Redis versioned metadata hit with mandatory fresh scanning");
    combined_geo_proxy_gate(&root, &config, &paths, &geographic, trusted.port).await?;
    // A daemon-writable PID file is not an authority for maintenance signals.
    // The disposable guest test corrupts it while rotation must still reach
    // only the journal/pidfd-owned Squid process.
    let squid_pidfile = paths.run.join("proxy/squid.pid");
    let original_pidfile = fs::read(&squid_pidfile)?;
    struct RestorePidfile(PathBuf, Vec<u8>);
    impl Drop for RestorePidfile {
        fn drop(&mut self) {
            let _ = fs::write(&self.0, &self.1);
        }
    }
    {
        let _restore = RestorePidfile(squid_pidfile.clone(), original_pidfile);
        fs::write(&squid_pidfile, b"1\n")?;
        for _ in 0..3 {
            let mut log = fs::OpenOptions::new()
                .append(true)
                .open(paths.run.join("proxy/cache.log"))?;
            log.write_all(&vec![b'x'; utm::CACHE_LOG_LIMIT as usize + 1024])?;
            log.write_all(b"\nAEGIS harmless rotation fixture\n")?;
            drop(log);
            let result = utm::maintain_logs(&config, &paths)?;
            ensure!(
                result["rotated"] == true,
                "native Squid rotation was not confirmed"
            );
            ensure!(
                fs::metadata(paths.run.join("proxy/cache.log.0"))?.len() <= utm::CACHE_LOG_LIMIT,
                "retained log exceeded its archive bound"
            );
        }
        ensure!(
            !paths.run.join("proxy/cache.log.2").exists(),
            "Squid retained more than two archives"
        );
    }
    let (status, body) = fetch(&client, trusted.port, "clean").await?;
    ensure!(
        status == 200 && body == CLEAN,
        "native log rotation disrupted inspection"
    );
    println!("PASS exact-owned native log rotation, forged PID-file rejection and bounded two-archive retention");
    let (status, bytes) = fetch(&client, trusted.port, "eicar").await?;
    blocked(status, &bytes)?;
    let evidence = latest(&paths, "malware")?;
    ensure!(
        evidence["verdict"]["signature"]
            .as_str()
            .is_some_and(|s| s.to_ascii_lowercase().contains("eicar")),
        "native EICAR signature not observed"
    );
    println!("PASS EICAR malware blocked without original bytes");
    let (status, bytes) = fetch(&client, trusted.port, "gzip-clean").await?;
    ensure!(status == 200, "gzip clean download blocked");
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(bytes.as_slice()).read_to_end(&mut decoded)?;
    ensure!(decoded == CLEAN, "gzip clean content changed");
    latest(&paths, "clean")?;
    let (status, bytes) = fetch(&client, trusted.port, "gzip-eicar").await?;
    blocked(status, &bytes)?;
    latest(&paths, "malware")?;
    println!("PASS gzip clean delivery and gzip EICAR inspection");
    let (status, bytes) = fetch(&client, trusted.port, "zip-clean").await?;
    let expected = base64::engine::general_purpose::STANDARD.decode(ZIP_CLEAN)?;
    ensure!(
        status == 200 && bytes == expected,
        "benign complete ZIP was not delivered intact"
    );
    ensure!(
        latest(&paths, "clean")?["verdict"]["reason"]
            .as_str()
            .is_some_and(|v| v.contains("1 independently expanded archive members")),
        "benign ZIP was not independently expanded and member-scanned"
    );
    let (status, bytes) = fetch(&client, trusted.port, "zip-eicar").await?;
    blocked(status, &bytes)?;
    ensure!(
        !bytes.starts_with(b"PK\x03\x04"),
        "malicious archive bytes escaped"
    );
    latest(&paths, "malware")?;
    println!("PASS benign ZIP delivered after original/member scans; ZIP EICAR blocked without original bytes");
    for (route, verdict) in [
        ("encrypted-zip", "unscannable"),
        ("expanded-zip", "limit_exceeded"),
        ("nested-expanded-zip", "limit_exceeded"),
        ("forged-zip", "limit_exceeded"),
        ("truncated-zip", "unscannable"),
        ("unsupported-archive", "unscannable"),
    ] {
        let (status, body) = fetch(&client, trusted.port, route).await?;
        blocked(status, &body)?;
        ensure!(
            !body.starts_with(b"PK\x03\x04"),
            "uninspected archive bytes escaped"
        );
        latest(&paths, verdict)?;
    }
    println!("PASS independent archive bounds, forged sizes, encryption, truncation and unsupported-container rejection before original bytes");
    for route in ["partial", "unsupported"] {
        let (status, body) = fetch(&client, trusted.port, route).await?;
        blocked(status, &body)?;
        latest(&paths, "unscannable")?;
    }
    println!("PASS range/partial and unsupported encoding block outcomes");
    let (status, body) = fetch(&client, trusted.port, "oversize").await?;
    blocked(status, &body)?;
    println!("PASS bounded object rejection without original bytes");
    let slow_client = client.clone();
    let slow_port = trusted.port;
    let mut pending = tokio::spawn(async move {
        slow_client
            .get(format!("https://127.0.0.1:{slow_port}/slow-eicar"))
            .send()
            .await
    });
    let release = wait_slow_origin(&trusted, "slow-eicar", &mut pending).await?;
    ensure!(
        tokio::time::timeout(Duration::from_millis(250), &mut pending)
            .await
            .is_err(),
        "proxy responded before the original object's terminal chunk"
    );
    release
        .send(())
        .map_err(|_| anyhow::anyhow!("slow EICAR release receiver ended early"))?;
    let response = pending.await??;
    let status = response.status().as_u16();
    let bytes = response.bytes().await?;
    blocked(status, &bytes)?;
    latest(&paths, "malware")?;
    println!("PASS complete-object hold through delayed origin terminal chunk");
    let held_client = client.clone();
    let held_port = trusted.port;
    let mut pending = tokio::spawn(async move {
        held_client
            .get(format!("https://127.0.0.1:{held_port}/slow-clean"))
            .send()
            .await
    });
    let release = wait_slow_origin(&trusted, "slow-clean", &mut pending).await?;
    let at = aegis::runtime::now();
    let scoped = ActiveAction {
        proposal: Proposal {
            id: "native-held-destination".into(),
            policy_revision: 1,
            action: "block_destination".into(),
            target: "127.0.0.1".into(),
            duration_seconds: 60,
            reason: "Native held-object containment fixture".into(),
            evidence_ids: vec!["native-evidence".into()],
            zone: "qa".into(),
        },
        created_at: at,
        expires_at: at + 60,
    };
    let interfaces = [aegis::policy::Interface {
        name: "lo".into(),
        zone: "qa".into(),
        addresses: vec!["127.0.0.1/32".into()],
        dhcp_client: false,
    }];
    // Publish a live policy change without relying on a Squid reload to abort
    // this already active transaction; exercise the broker's final recheck.
    utm::sync_actions(&paths, &interfaces, &[scoped], at, false)?;
    release
        .send(())
        .map_err(|_| anyhow::anyhow!("held clean release receiver ended early"))?;
    let response = pending.await??;
    let status = response.status().as_u16();
    let bytes = response.bytes().await?;
    blocked(status, &bytes)?;
    ensure!(
        bytes.as_ref() != CLEAN,
        "held clean bytes escaped after destination containment"
    );
    latest(&paths, "policy_blocked")?;
    utm::sync_actions(&paths, &interfaces, &[], at + 1, false)?;
    println!("PASS live scoped destination action blocks a held complete object before release");
    match fetch(&client, untrusted.port, "clean").await {
        Ok((status, body)) => {
            ensure!(
                status >= 400 && body != CLEAN,
                "untrusted origin certificate was accepted"
            );
        }
        Err(_) => {}
    }
    println!("PASS upstream untrusted certificate rejected");
    {
        let _outage = HiddenSocket::hide(paths.clamd_socket())?;
        let (status, body) = fetch(&client, trusted.port, "clean").await?;
        blocked(status, &body)?;
        latest(&paths, "scanner_unavailable")?;
    }
    println!("PASS scanner outage blocks even a prior Redis-clean object");
    {
        let _outage = HiddenSocket::hide(paths.redis_socket())?;
        let (status, body) = fetch(&client, trusted.port, "clean").await?;
        ensure!(
            status == 200 && body == CLEAN,
            "Redis outage changed mandatory scanner decision"
        );
        ensure!(
            latest(&paths, "clean")?["verdict"]["cache_hit"] == false,
            "missing Redis service reported a cache hit"
        );
    }
    println!("PASS Redis outage retains fresh scanner delivery");
    let now = aegis::runtime::now();
    let action = ActiveAction {
        proposal: Proposal {
            id: "native-proxy-containment".into(),
            policy_revision: 1,
            action: "block_host".into(),
            target: "127.0.0.1".into(),
            duration_seconds: 60,
            reason: "Native controlled fixture".into(),
            evidence_ids: vec!["native-eicar".into()],
            zone: "qa".into(),
        },
        created_at: now,
        expires_at: now + 60,
    };
    let before_reload = proxy_activation(&paths)?;
    utm::sync_actions(&paths, &[], &[action], now, true)?;
    let denied = proxy_client(&config, &paths)?;
    // A connection refusal cannot count as an acknowledged ACL denial. This
    // first request after sync must reach the real listener and receive its
    // HTTP denial; the existing HTTPS containment control follows unchanged.
    let denied_http = denied
        .get(format!("http://127.0.0.1:{}/clean", trusted.port))
        .send()
        .await?;
    let denied_status = denied_http.status().as_u16();
    let denied_body = denied_http.bytes().await?;
    ensure!(
        denied_status == 403 && denied_body.len() <= 128 * 1024,
        "changed containment did not immediately return the native HTTP denial"
    );
    blocked(denied_status, &denied_body)?;
    match fetch(&denied, trusted.port, "clean").await {
        Ok((status, bytes)) => blocked(status, &bytes)?,
        Err(_) => {}
    }
    let denied_activation = proxy_activation(&paths)?;
    ensure!(
        denied_activation["generation"].as_u64()
            == before_reload["generation"]
                .as_u64()
                .and_then(|n| n.checked_add(1))
            && denied_activation["listener_inode"] != before_reload["listener_inode"]
            && !utm::reload_recovery_pending(&paths),
        "changed ACL was not acknowledged by a new owned listener"
    );
    utm::sync_actions(&paths, &[], &[], now + 1, true)?;
    let cleared_client = proxy_client(&config, &paths)?;
    let (status, body) = fetch(&cleared_client, trusted.port, "clean").await?;
    ensure!(
        status == 200 && body == CLEAN,
        "acknowledged containment removal did not immediately restore inspected delivery"
    );
    let cleared_activation = proxy_activation(&paths)?;
    ensure!(
        cleared_activation["generation"].as_u64()
            == denied_activation["generation"]
                .as_u64()
                .and_then(|n| n.checked_add(1))
            && cleared_activation["listener_inode"] != denied_activation["listener_inode"]
            && !utm::reload_recovery_pending(&paths),
        "containment removal did not acknowledge its replacement listener"
    );
    println!("PASS native Squid changed-ACL listener acknowledgement, immediate denial and immediate inspected reallow");

    // Simulate interruption after durable reload intent but before signaling.
    // This private diagnostic receipt grants no process authority: recovery
    // must also validate the original typed config and exact ownership journal.
    let acl = aegis::storage::read_bounded(&paths.run.join("ai-acls.conf"), 2 * 1024 * 1024)?;
    let content = aegis::storage::read_bounded(
        &paths.run.join("ai-content-containment.json"),
        2 * 1024 * 1024,
    )?;
    aegis::storage::atomic_json(
        &paths.run.join("proxy-reload-pending.json"),
        &json!({
            "version":1,
            "binding":cleared_activation["binding"],
            "acl_digest":aegis::storage::digest(&acl),
            "content_digest":aegis::storage::digest(&content),
            "previous_listener_inode":cleared_activation["listener_inode"],
            "generation":cleared_activation["generation"].as_u64().and_then(|n|n.checked_add(1)).context("activation generation exhausted")?,
            "nonce":hex::encode(rand::random::<[u8;32]>())
        }),
    )?;
    ensure!(
        utm::reload_recovery_pending(&paths)
            && utm::status(&config, &paths, true)["proxy_readiness"]["ready"] == false,
        "interrupted reload incorrectly reported an acknowledged listener"
    );
    utm::apply(&config, &paths)?;
    let restarted = proxy_client(&config, &paths)?;
    let (status, bytes) = fetch(&restarted, trusted.port, "clean").await?;
    ensure!(
        status == 200 && bytes == CLEAN,
        "restart with existing evidence failed"
    );
    latest(&paths, "clean")?;
    ensure!(
        !utm::reload_recovery_pending(&paths)
            && proxy_activation(&paths)?["binding"]["process"]
                != cleared_activation["binding"]["process"],
        "owned restart did not withdraw the interrupted proxy generation"
    );
    println!(
        "PASS interrupted reload owned recovery and restart with preserved inspection evidence"
    );
    config.antivirus.enabled = false;
    config.cache.enabled = true;
    config.cache.disk_mib = 64;
    config.cache.memory_mib = 8;
    config.redis.enabled = false;
    guard.config = config.clone();
    utm::apply(&config, &paths)?;
    let cached_client = proxy_client(&config, &paths)?;
    let (status, body) = fetch(&cached_client, trusted.port, "cache").await?;
    ensure!(
        status == 200 && body == CLEAN,
        "HTTP cache mode first response failed"
    );
    let first = trusted.cache_requests.load(Ordering::SeqCst);
    let (status, body) = fetch(&cached_client, trusted.port, "cache").await?;
    ensure!(
        status == 200 && body == CLEAN,
        "HTTP cache mode repeated response failed"
    );
    ensure!(
        first == 1 && trusted.cache_requests.load(Ordering::SeqCst) == first,
        "explicit non-mandatory HTTP cache did not reuse the cacheable response"
    );
    ensure!(
        paths.data.join("cache/rock").exists(),
        "Rock disk store was not created"
    );
    println!("PASS explicit non-mandatory Squid HTTP caching and Rock store");
    utm::stop(&paths)?;
    trusted.handle.shutdown();
    untrusted.handle.shutdown();
    geographic.handle.shutdown();
    println!(
        "NATIVE_UTM_GATE {}",
        json!({"passed":true,"scope":"local TLS origins through actual Squid,ICAP,ClamAV,Redis in a dedicated appliance child namespace","eicar":"standard harmless antivirus test string","zero_original_malware_bytes":true,"combined_geo_output_country_deny_reallow":true,"combined_htb_fq_codel_proxy_origin_path":true,"independent_archive_and_member_inspection":true,"signature_generation":utm::signature_status(&config,&paths),"system_trust_disabled":false,"existing_transfer_kernel_containment":"separate firewall gate"})
    );
    Ok(())
}
