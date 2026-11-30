use axum::{
    body::{Body, Bytes, HttpBody},
    http::{Request, Response},
    routing::get,
    Router,
};
use http_body_util::BodyExt;
use std::{convert::Infallible, io, time::{Duration, Instant}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::{mpsc, oneshot}};
use tower::ServiceExt;

const PAYLOAD: &[u8] = &[b'A'; 68];

fn slow_body(ready: mpsc::Sender<oneshot::Sender<()>>, bound: Duration) -> Body {
    let body = http_body_util::Full::new(Bytes::from_static(PAYLOAD))
        .map_err(|never: Infallible| -> io::Error { match never {} })
        .with_trailers(async move {
            let wait = async move {
                let (release, receive) = oneshot::channel();
                ready.send(release).await.map_err(|_| io::Error::other("slow controller closed"))?;
                receive.await.map_err(|_| io::Error::other("slow release cancelled"))
            };
            match tokio::time::timeout(bound, wait).await {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(Err(error)),
                Err(_) => Some(Err(io::Error::new(io::ErrorKind::TimedOut, "slow release timed out"))),
            }
        });
    // A stream has no false exact size; Axum must not add Content-Length.
    Body::from_stream(body.into_data_stream())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (ready, mut receive) = mpsc::channel(1);
    let app = Router::new().route("/slow", get(move || {
        let ready = ready.clone();
        async move {
            Response::builder()
                .status(200)
                .header("content-type", "application/octet-stream")
                .header("transfer-encoding", "chunked")
                .body(slow_body(ready, Duration::from_millis(1500)))
                .unwrap()
        }
    }));
    let response = app.clone().oneshot(Request::builder().uri("/slow").body(Body::empty())?).await?;
    let header_values: Vec<_> = response.headers().iter().map(|(n,v)| (n.as_str().to_owned(), v.to_str().unwrap().to_owned())).collect();
    let exact_size = response.body().size_hint().exact();
    assert!(response.headers().get("content-length").is_none());
    assert_eq!(response.headers()["transfer-encoding"], "chunked");
    assert_eq!(exact_size, None);
    drop(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let mut outcomes = Vec::new();
    for mode in ["release", "cancel", "timeout"] {
        let before = Instant::now();
        let mut client = tokio::net::TcpStream::connect(address).await?;
        client.write_all(b"GET /slow HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n").await?;
        let release = tokio::time::timeout(Duration::from_secs(3), receive.recv()).await?.ok_or("missing request release")?;
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !wire.ends_with(b"AAAAAAAA\r\n") {
                let mut chunk = [0; 4096];
                let count = client.read(&mut chunk).await?;
                if count == 0 || wire.len() + count > 8192 {
                    return Err(io::Error::other("missing bounded initial chunk"));
                }
                wire.extend_from_slice(&chunk[..count]);
            }
            Ok::<(), io::Error>(())
        }).await??;
        let split = wire.windows(4).position(|b| b == b"\r\n\r\n").ok_or("missing headers")? + 4;
        let headers = std::str::from_utf8(&wire[..split])?;
        assert!(headers.to_ascii_lowercase().contains("transfer-encoding: chunked\r\n"));
        assert!(!headers.to_ascii_lowercase().contains("content-length:"));
        let mut expected = b"44\r\n".to_vec(); expected.extend_from_slice(PAYLOAD); expected.extend_from_slice(b"\r\n");
        assert_eq!(&wire[split..], expected);
        let mut one = [0u8; 1];
        assert!(tokio::time::timeout(Duration::from_millis(250), client.read(&mut one)).await.is_err());
        let initial_wire = String::from_utf8(wire.clone())?;
        let mut retained = None;
        match mode {
            "release" => release.send(()).map_err(|_| "release receiver ended early")?,
            "cancel" => drop(release),
            "timeout" => retained = Some(release),
            _ => unreachable!(),
        }
        let mut tail = Vec::new();
        let completion = tokio::time::timeout(Duration::from_secs(3), client.take(8192).read_to_end(&mut tail)).await?;
        if mode == "release" { assert_eq!(tail, b"0\r\n\r\n"); assert!(completion.is_ok()); }
        else { assert!(!tail.windows(5).any(|b| b == b"0\r\n\r\n")); }
        if let Some(release) = retained { assert!(release.send(()).is_err()); }
        outcomes.push(serde_json::json!({"mode":mode,"initial_wire":initial_wire,"tail":String::from_utf8_lossy(&tail),"completion":format!("{completion:?}"),"elapsed_millis":before.elapsed().as_millis(),"held_250ms":true}));
    }
    server.abort();
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({"scope":"Direct host HTTP/1 exact pinned Axum/Hyper; harmless 68-byte payload; no Squid or product change","route_response_headers":header_values,"body_exact_size_hint":exact_size,"request_specific_oneshot_release":true,"cases":outcomes}))?);
    Ok(())
}
