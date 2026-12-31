//! Hop 1: `POST /api/v1/mcp/sessions`.

use crate::tofu::origin_key;
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use std::time::Duration;

/// Longest reason of a refusal shown to the client, in characters.
const MAX_REASON_CHARS: usize = 300;

/// Longest wait for a visit to open. Vauban answers well before: it gives
/// the MCP server and its own vault ten seconds each.
const OPEN_WITHIN: Duration = Duration::from_secs(60);

/// Why hop 1 gave no visit: what Vauban answered, or how the connection
/// failed (no `status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRefused {
    pub status: Option<u16>,
    pub reason: String,
}

impl std::fmt::Display for OpenRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(status) => write!(
                f,
                "Vauban did not open the visit (HTTP {status}): {}",
                self.reason
            ),
            None => write!(f, "Vauban did not open the visit: {}", self.reason),
        }
    }
}

impl From<String> for OpenRefused {
    fn from(reason: String) -> Self {
        Self {
            status: None,
            reason,
        }
    }
}

/// The sentence of a refused hop 1: `error` of Vauban's answer, on one
/// line. An answer that is not Vauban's (a proxy's page) is not shown.
fn refusal(status: u16, body: &str) -> OpenRefused {
    let said = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
        .map(|s| {
            s.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(MAX_REASON_CHARS)
                .collect::<String>()
        })
        .filter(|s| !s.trim().is_empty());
    OpenRefused {
        status: Some(status),
        reason: said.unwrap_or_else(|| "no reason given".to_string()),
    }
}

/// How long a visit lasts: `expires_at` of hop 1 less the bastion's own
/// clock (its `Date` header), so a wrong local clock changes nothing.
/// `None` when the answer does not say, or says a time already past.
fn lasts(body: &str, date: Option<&str>) -> Option<Duration> {
    let v: Value = serde_json::from_str(body).ok()?;
    let ends = chrono::DateTime::parse_from_rfc3339(v.get("expires_at")?.as_str()?).ok()?;
    let now = chrono::DateTime::parse_from_rfc2822(date?).ok()?;
    (ends - now).to_std().ok().filter(|d| !d.is_zero())
}

#[derive(Debug)]
pub struct Hop1 {
    pub url: String,
    pub bearer: SecretString,
    pub transport: String,
    pub tunnel_spki: Option<String>,
    /// The visit, to end it when the client stops.
    pub session_id: Option<uuid::Uuid>,
    /// From the answer to the end of the visit; `None` when not known.
    pub lasts: Option<Duration>,
}

fn visit_id(answer: &Value) -> Option<uuid::Uuid> {
    answer.get("session_id")?.as_str()?.parse().ok()
}

/// `expected_origin` is [`origin_key`] of `--url`. A hop-2 `url` on any
/// other origin, or not on `https://`, is refused.
pub fn parse_hop1(body: &str, expected_origin: &str) -> Result<Hop1, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("hop 1 json: {e}"))?;
    let url = v
        .get("url")
        .and_then(Value::as_str)
        .ok_or("hop 1 response has no url")?
        .to_string();
    let origin = origin_key(&url)?;
    if origin != expected_origin {
        return Err(format!(
            "hop 1 url is on {origin}, not on --url origin {expected_origin}; refusing"
        ));
    }
    let bearer = v
        .get("bearer")
        .and_then(Value::as_str)
        .filter(|s| s.starts_with("vbw_"))
        .ok_or("hop 1 response has no vbw_ bearer")?
        .to_string();
    let transport = v
        .get("transport")
        .and_then(Value::as_str)
        .unwrap_or("direct")
        .to_string();
    let tunnel_spki = v
        .get("tunnel_spki")
        .and_then(Value::as_str)
        .map(str::to_string);
    let session_id = visit_id(&v);
    Ok(Hop1 {
        session_id,
        url,
        bearer: SecretString::from(bearer),
        transport,
        tunnel_spki,
        lasts: None,
    })
}

pub fn tunnel_ws_url(mcp_url: &str) -> Result<String, String> {
    let trimmed = mcp_url.trim_end_matches('/').trim_end_matches("/mcp");
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| format!("hop 2 must be https://, got {mcp_url}"))?;
    Ok(format!("wss://{rest}/mcp/tunnel"))
}

/// End the visit `id`, opened with the same key.
pub async fn close_session(
    client: &reqwest::Client,
    bastion: &str,
    api_key: &SecretString,
    id: uuid::Uuid,
) -> Result<(), String> {
    let base = bastion.trim_end_matches('/');
    let response = client
        .post(format!("{base}/api/v1/sessions/{id}/terminate"))
        .header(
            "authorization",
            format!("Bearer {}", api_key.expose_secret()),
        )
        .send()
        .await
        .map_err(|e| crate::error_chain(&e))?;
    match response.status() {
        s if s.is_success() => Ok(()),
        s => Err(format!("HTTP {s}")),
    }
}

/// End a visit Vauban opened and this client does not use: it would hold one
/// of the user's sessions until its time. Bounded; the refusal is told
/// either way.
pub async fn close_refused(
    client: &reqwest::Client,
    bastion: &str,
    api_key: &SecretString,
    id: Option<uuid::Uuid>,
) {
    let Some(id) = id else { return };
    let close = close_session(client, bastion, api_key, id);
    match tokio::time::timeout(crate::visit::CLOSE_WITHIN, close).await {
        Ok(Ok(())) => tracing::info!("the visit refused by this client is ended"),
        Ok(Err(error)) => tracing::warn!(error, "the refused visit stays open until its time"),
        Err(_) => tracing::warn!("no answer in time, the refused visit may stay open"),
    }
}

/// The body of hop 1. `replaces`, the visit this one follows, is only said
/// when there is one.
fn open_request(asset: &str, justification: &str, replaces: Option<uuid::Uuid>) -> Value {
    let mut body = serde_json::json!({"asset_id": asset, "justification": justification});
    if let Some(id) = replaces {
        body["replaces"] = id.to_string().into();
    }
    body
}

pub async fn open_session(
    client: &reqwest::Client,
    bastion: &str,
    api_key: &SecretString,
    asset: &str,
    justification: &str,
    replaces: Option<uuid::Uuid>,
) -> Result<Hop1, OpenRefused> {
    let expected_origin = origin_key(bastion)?;
    let base = bastion.trim_end_matches('/');
    let response = client
        .post(format!("{base}/api/v1/mcp/sessions"))
        .header(
            "authorization",
            format!("Bearer {}", api_key.expose_secret()),
        )
        .json(&open_request(asset, justification, replaces))
        .timeout(OPEN_WITHIN)
        .send()
        .await
        .map_err(|e| format!("hop 1: {}", crate::error_chain(&e)))?;
    let status = response.status();
    let date = response
        .headers()
        .get("date")
        .and_then(|d| d.to_str().ok())
        .map(str::to_string);
    let text = response
        .text()
        .await
        .map_err(|e| format!("hop 1 body: {e}"))?;
    if !status.is_success() {
        return Err(refusal(status.as_u16(), &text));
    }
    let mut hop = match parse_hop1(&text, &expected_origin) {
        Ok(hop) => hop,
        Err(why) => {
            let id = serde_json::from_str(&text).ok().as_ref().and_then(visit_id);
            close_refused(client, bastion, api_key, id).await;
            return Err(why.into());
        }
    };
    hop.lasts = lasts(&text, date.as_deref());
    Ok(hop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A bastion that does not end the refused visit, or never answers: the
    /// client is not held, and an error is not read as an end.
    #[tokio::test]
    async fn a_refused_visit_that_cannot_be_ended_holds_nobody() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let door = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bastion = format!("http://{}", door.local_addr().unwrap());
        let served = tokio::spawn(async move {
            let mut asked = Vec::new();
            let mut open = Vec::new();
            for answers in [true, true, false] {
                let (mut tcp, _) = door.accept().await.unwrap();
                let mut head = vec![0; 4096];
                let n = tcp.read(&mut head).await.unwrap();
                let head = String::from_utf8_lossy(&head[..n]).into_owned();
                asked.push(head.lines().next().unwrap_or_default().to_string());
                if answers {
                    let no = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    tcp.write_all(no).await.unwrap();
                } else {
                    open.push(tcp);
                }
            }
            (asked, open)
        });
        let client = reqwest::Client::new();
        let key = SecretString::from("vbn_test".to_string());
        let id = uuid::Uuid::from_u128(7);
        let said = close_session(&client, &bastion, &key, id)
            .await
            .unwrap_err();
        assert!(said.contains("503"), "{said}");
        for _ in 0..2 {
            let begun = std::time::Instant::now();
            close_refused(&client, &bastion, &key, Some(id)).await;
            assert!(begun.elapsed() < crate::visit::CLOSE_WITHIN * 2);
        }
        let (asked, _open) = served.await.unwrap();
        let wanted = format!("POST /api/v1/sessions/{id}/terminate HTTP/1.1");
        assert_eq!(asked, vec![wanted; 3]);
    }

    #[test]
    fn a_refusal_says_what_vauban_said() {
        let said = refusal(
            403,
            r#"{"error":"No access rule grants you access to this asset","status":403}"#,
        );
        assert_eq!(
            said.to_string(),
            "Vauban did not open the visit (HTTP 403): No access rule grants you access to this asset"
        );
        for other in ["<html>Bad Gateway</html>", "", "{}", r#"{"error":" "}"#] {
            assert_eq!(
                refusal(502, other).to_string(),
                "Vauban did not open the visit (HTTP 502): no reason given",
                "{other}"
            );
        }
        assert_eq!(
            OpenRefused::from("hop 1: refused".to_string()).to_string(),
            "Vauban did not open the visit: hop 1: refused"
        );
    }

    /// Vauban reads `replaces` under this name (`OpenMcpSessionRequest`).
    #[test]
    fn hop_1_names_the_visit_it_replaces() {
        let id = uuid::Uuid::from_u128(7);
        let first = open_request("a", "because of a task", None);
        let want = serde_json::json!({"asset_id": "a", "justification": "because of a task"});
        assert_eq!(first, want);
        let next = open_request("a", "because of a task", Some(id));
        assert_eq!(next["replaces"], id.to_string());
    }

    #[test]
    fn a_visit_lasts_by_the_bastions_clock() {
        let body = r#"{"expires_at":"2026-12-23T20:00:00Z"}"#;
        let at = |date| lasts(body, Some(date));
        assert_eq!(
            at("Wed, 23 Dec 2026 19:00:00 GMT"),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(at("Wed, 23 Dec 2026 20:00:00 GMT"), None, "already over");
        assert_eq!(at("Wed, 23 Dec 2026 21:00:00 GMT"), None, "in the past");
        assert_eq!(at("yesterday"), None);
        assert_eq!(lasts(body, None), None);
        assert_eq!(lasts("{}", Some("Wed, 23 Dec 2026 19:00:00 GMT")), None);
    }

    proptest! {
        /// Whatever the answer holds, the reason is one bounded line.
        #[test]
        fn a_reason_is_one_bounded_line(said in any::<String>(), raw in any::<bool>()) {
            let body = if raw { said } else { serde_json::json!({"error": said}).to_string() };
            let text = refusal(500, &body).reason;
            prop_assert!(!text.is_empty() && !text.chars().any(char::is_control));
            prop_assert!(text.chars().count() <= MAX_REASON_CHARS);
        }
    }

    #[test]
    fn hop1_parses_url_bearer_and_pin() {
        let raw = r#"{"url":"https://b.example/mcp","bearer":"vbw_abc","transport":"tunnel","tunnel_spki":"SHA256:aaaa"}"#;
        let hop = parse_hop1(raw, "b.example:443").unwrap();
        assert_eq!(hop.url, "https://b.example/mcp");
        assert_eq!(hop.bearer.expose_secret(), "vbw_abc");
        assert_eq!(hop.tunnel_spki.as_deref(), Some("SHA256:aaaa"));
        assert_eq!(
            tunnel_ws_url(&hop.url).unwrap(),
            "wss://b.example/mcp/tunnel"
        );
    }

    #[test]
    fn forged_hop1_without_bearer_is_rejected() {
        assert!(parse_hop1(r#"{"url":"https://b.example/mcp"}"#, "b.example:443").is_err());
    }

    #[test]
    fn attack_hop1_url_host_substitution_is_rejected() {
        for url in [
            "https://evil.example/mcp",
            "https://b.example:8443/mcp",
            "https://b.example.evil.example/mcp",
            "https://evil.example/b.example/mcp",
        ] {
            let raw =
                format!(r#"{{"url":"{url}","bearer":"vbw_abc","tunnel_spki":"SHA256:aaaa"}}"#);
            assert!(parse_hop1(&raw, "b.example:443").is_err(), "{url}");
        }
        let raw = r#"{"url":"https://B.Example./mcp","bearer":"vbw_abc"}"#;
        assert!(parse_hop1(raw, "b.example:443").is_ok());
    }

    #[test]
    fn plain_http_hop2_is_refused_everywhere() {
        let raw = r#"{"url":"http://b.example/mcp","bearer":"vbw_abc"}"#;
        assert!(parse_hop1(raw, "b.example:443").is_err());
        assert!(tunnel_ws_url("http://b.example/mcp").is_err());
    }
}
