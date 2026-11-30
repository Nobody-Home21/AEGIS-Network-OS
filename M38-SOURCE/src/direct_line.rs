//! Text-only Direct Line 3.0 exchange for an operator-published Copilot Studio agent.
use reqwest::{header::HeaderMap, Client, Url};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use std::time::Duration;

async fn read(request: reqwest::RequestBuilder, remaining: &mut usize) -> Result<Value, String> {
    let mut response = request.send().await.map_err(|_| "Direct Line transport failed".to_string())?;
    if !response.status().is_success() {
        return Err(format!("Direct Line returned HTTP {}", response.status().as_u16()));
    }
    if response.content_length().is_some_and(|size| size > *remaining as u64) {
        return Err("Direct Line response exceeds the request budget".into());
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "incomplete Direct Line response")? {
        *remaining = (*remaining).checked_sub(chunk.len()).ok_or("Direct Line response exceeds the request budget")?;
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data).map_err(|_| "invalid Direct Line response".into())
}

fn id<'a>(obj: &'a Value, field: &str) -> Result<&'a str, String> {
    obj[field].as_str().filter(|s| !s.is_empty() && s.len() <= 256
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.|:=".contains(&c))
        && *s != "." && *s != "..").ok_or_else(|| "invalid Direct Line identifier".into())
}

fn correlated<'a>(page: &'a Value, expected_bot: &str, activity: &str) -> Result<Option<&'a str>, String> {
    let activities = page["activities"].as_array().ok_or("missing Direct Line activities")?;
    let mut text = None;
    for item in activities {
        if item["type"] != "message" || item.pointer("/from/id").and_then(Value::as_str) != Some(expected_bot)
            || item["replyToId"].as_str() != Some(activity) { continue; }
        if item.get("attachments").is_some_and(|a| !a.is_null() && !a.as_array().is_some_and(Vec::is_empty))
            || item.get("suggestedActions").is_some_and(|a| !a.is_null()) || text.is_some() {
            return Err("ambiguous or interactive Direct Line response".into());
        }
        text = Some(item["text"].as_str().ok_or("missing Direct Line reply text")?);
    }
    Ok(text)
}

pub(crate) async fn propose(client: &Client, url: Url, auth: HeaderMap, body: Vec<u8>, bot: &str,
                            mut remaining: usize) -> Result<String, String> {
    let conversation = read(client.post(url.clone()).headers(auth), &mut remaining).await?;
    let mut endpoint = url;
    endpoint.path_segments_mut().map_err(|_| "invalid Direct Line endpoint")?
        .push(id(&conversation, "conversationId")?).push("activities");
    let token = conversation["token"].as_str().filter(|s| !s.is_empty() && s.len() <= 8192)
        .ok_or("missing Direct Line conversation token")?;
    let sent = read(client.post(endpoint.clone()).bearer_auth(token)
        .header("content-type","application/json").body(body), &mut remaining).await?;
    let activity = id(&sent, "id")?;
    let mut watermark = None::<String>;
    for _ in 0..60 {
        let mut request = client.get(endpoint.clone()).bearer_auth(token);
        if let Some(cursor) = &watermark { request = request.query(&[("watermark",cursor)]); }
        let page = read(request, &mut remaining).await?;
        if let Some(answer) = correlated(&page, bot, activity)? { return Ok(answer.to_owned()); }
        if let Some(cursor) = page["watermark"].as_str() {
            if cursor.len() > 256 { return Err("invalid Direct Line watermark".into()); }
            watermark = Some(cursor.to_owned());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err("no correlated Direct Line reply before poll limit".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_a_single_correlated_text_reply_from_the_configured_bot() {
        let reply = json!({"type":"message","from":{"id":"soc-bot"},"replyToId":"sent-1","text":"{}"});
        let mut unrelated = reply.clone(); unrelated["replyToId"] = json!("another-request");
        let mut impostor = reply.clone(); impostor["from"]["id"] = json!("user");
        let page = json!({"activities":[unrelated,impostor,reply.clone()]});
        assert_eq!(correlated(&page,"soc-bot","sent-1").unwrap(),Some("{}"));
        assert!(correlated(&json!({"activities":[reply.clone(),reply.clone()]}),"soc-bot","sent-1").is_err());
        let mut card = reply; card["attachments"] = json!([{"contentType":"application/card"}]);
        assert!(correlated(&json!({"activities":[card]}),"soc-bot","sent-1").is_err());
    }
}

#[cfg(test)]
mod mock_exchange {
    use super::*;
    use axum::{extract::State, http::{HeaderMap, StatusCode}, response::IntoResponse,
               routing::{get, post}, Json, Router};
    use std::sync::{Arc, atomic::{AtomicUsize,Ordering}};

    #[tokio::test]
    async fn uses_channel_secret_only_to_open_and_polls_with_scoped_token() {
        async fn open(h: HeaderMap) -> impl IntoResponse {
            if h["authorization"] != "Bearer channel-secret" { return StatusCode::UNAUTHORIZED.into_response(); }
            Json(json!({"conversationId":"test","token":"conversation-only"})).into_response()
        }
        async fn send(h: HeaderMap, Json(a): Json<Value>) -> impl IntoResponse {
            if h["authorization"] != "Bearer conversation-only" || a["type"] != "message" {
                return StatusCode::BAD_REQUEST.into_response();
            }
            Json(json!({"id":"sent"})).into_response()
        }
        async fn poll(State(n): State<Arc<AtomicUsize>>, h: HeaderMap) -> impl IntoResponse {
            if h["authorization"] != "Bearer conversation-only" {return StatusCode::UNAUTHORIZED.into_response();}
            let activities = if n.fetch_add(1,Ordering::SeqCst)==0 {
                json!([{"type":"message","from":{"id":"bot"},"text":"unrelated greeting"}])
            } else {
                json!([{"type":"message","from":{"id":"bot"},"replyToId":"sent","text":"verified reply"}])
            };
            Json(json!({"activities":activities,"watermark":"next"})).into_response()
        }
        let polls=Arc::new(AtomicUsize::new(0));
        let routes=Router::new().route("/conversations",post(open))
            .route("/conversations/test/activities",get(poll).post(send)).with_state(polls.clone());
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url=Url::parse(&format!("http://{}/conversations",listener.local_addr().unwrap())).unwrap();
        let server=tokio::spawn(async move {axum::serve(listener,routes).await.unwrap();});
        let mut h=HeaderMap::new();h.insert("authorization","Bearer channel-secret".parse().unwrap());
        let text=propose(&Client::new(),url,h,br#"{"type":"message"}"#.to_vec(),"bot",8192).await.unwrap();
        assert_eq!(text,"verified reply");assert_eq!(polls.load(Ordering::SeqCst),2);
        server.abort();
    }
}
