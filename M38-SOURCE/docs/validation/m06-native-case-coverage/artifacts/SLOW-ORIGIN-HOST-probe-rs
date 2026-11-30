use axum::{body::{Body, Bytes, HttpBody}, http::{Request, Response, Uri}, routing::get, Router};
use http_body_util::BodyExt;
use std::{convert::Infallible, sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}}, time::{Duration, Instant}};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const PAYLOAD: &[u8] = &[b'A'; 68];

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let started = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicUsize::new(0));
    let signal = started.clone();
    let count = requests.clone();
    let app = Router::new().route("/{*path}", get(move |_uri: Uri| {
        let signal = signal.clone();
        let count = count.clone();
        async move {
            count.fetch_add(1, Ordering::SeqCst);
            // The original native fixture's exact body/framing construction.
            let body = http_body_util::Full::new(Bytes::from_static(PAYLOAD))
                .with_trailers(async move {
                    signal.store(true, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    None::<Result<axum::http::HeaderMap, Infallible>>
                });
            Response::builder()
                .status(200)
                .header("content-type", "application/octet-stream")
                .header("transfer-encoding", "chunked")
                .body(Body::new(body))
                .unwrap()
        }
    }));
    let response = app.clone().oneshot(Request::builder().uri("/slow-eicar").body(Body::empty())?).await?;
    let header_values: Vec<_> = response.headers().iter().map(|(n,v)| (n.as_str().to_owned(), v.to_str().unwrap().to_owned())).collect();
    let exact_size = response.body().size_hint().exact();
    assert_eq!(response.headers()["content-length"], PAYLOAD.len().to_string());
    assert_eq!(response.headers()["transfer-encoding"], "chunked");
    drop(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let before = Instant::now();
    let mut client = tokio::net::TcpStream::connect(address).await?;
    client.write_all(b"GET /slow-eicar HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n").await?;
    let mut wire = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(3), client.take(65536).read_to_end(&mut wire)).await;
    let result = serde_json::json!({
        "scope":"Direct host HTTP/1 Axum/Hyper framing reproduction; no Squid, firewall or production change",
        "route_response_headers":header_values,
        "body_exact_size_hint":exact_size,
        "body_length":PAYLOAD.len(),
        "handler_request_count":requests.load(Ordering::SeqCst),
        "wire_bytes":wire.len(),
        "wire_utf8":String::from_utf8_lossy(&wire),
        "read_outcome":format!("{read:?}"),
        "elapsed_millis":before.elapsed().as_millis(),
        "trailer_future_polled":started.load(Ordering::SeqCst)
    });
    println!("{}", serde_json::to_string_pretty(&result)?);
    server.abort();
    assert!(matches!(read, Ok(Ok(0))), "original response was expected to fail before any wire bytes");
    assert!(wire.is_empty());
    assert!(!started.load(Ordering::SeqCst));
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    Ok(())
}
