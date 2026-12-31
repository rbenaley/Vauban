//! Helpers shared by the proxy's tests: wait for a condition, never for a
//! fixed time (a fixed pause is either too short on a loaded machine or
//! too long everywhere else).

use std::time::Duration;

/// Longest a test waits for a condition before failing.
pub(crate) const WAIT_LIMIT: Duration = Duration::from_secs(5);

/// Wait until `ready` holds; fail naming `what` past [`WAIT_LIMIT`].
pub(crate) async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    wait_for(what, || ready().then_some(())).await;
}

/// Wait until `probe` returns a value; fail naming `what` past
/// [`WAIT_LIMIT`].
pub(crate) async fn wait_for<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    loop {
        if let Some(v) = probe() {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// What the proxy logged on this thread while the guard of
/// [`capture_logs`] lives: one line per event, its message then its
/// fields as `name=value`.
#[derive(Clone, Default)]
pub(crate) struct Logs(std::sync::Arc<std::sync::Mutex<String>>);

impl Logs {
    pub(crate) fn text(&self) -> String {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logs {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut line = event.metadata().level().to_string();
        event.record(&mut LineFields(&mut line));
        line.push('\n');
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_str(&line);
    }
}

struct LineFields<'a>(&'a mut String);

impl tracing::field::Visit for LineFields<'_> {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.record_debug(field, &format_args!("{value}"));
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = match field.name() {
            "message" => write!(self.0, " {value:?}"),
            name => write!(self.0, " {name}={value:?}"),
        };
    }
}

/// Call before a test sets its own subscriber. While a single one exists,
/// `tracing` asks the thread that first reaches a log line whether anyone
/// listens, and keeps the answer: a test on another thread would silence
/// it for this one. A second subscriber, kept forever, makes it ask all.
pub(crate) fn listen_on_every_thread() {
    static SECOND: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    SECOND.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
}

/// Record every log event of this thread, at every level, until the
/// guard drops.
pub(crate) fn capture_logs() -> (tracing::subscriber::DefaultGuard, Logs) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let logs = Logs::default();
    listen_on_every_thread();
    let subscriber = tracing_subscriber::registry().with(logs.clone());
    (tracing::subscriber::set_default(subscriber), logs)
}

/// A body under the size cap whose nested raw values overflow the stack of
/// serde_json before 1.0.157 (RUSTSEC-2026-0650).
pub(crate) fn nested_raw_values(layers: usize) -> String {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!("{{\"$serde_json::private::RawValue\":\"{text}\"}}");
    }
    nested
}

/// The HTTP request of one JSON-RPC body, for a test that calls the
/// handler directly.
pub(crate) fn json_request(body: serde_json::Value) -> axum::extract::Request {
    axum::http::Request::post("/mcp")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap()
}

/// The vault's key ring for asset secrets, as the vault derives it.
fn credentials() -> vauban_vault::keyring::Keyring {
    vauban_vault::keyring::Keyring::new(&[7; 32], "credentials", 1)
}

/// What the database holds for an SSH, RDP or SQL secret, or for an MCP one
/// saved before labels: `secret` really encrypted in `credentials`.
pub(crate) fn unlabelled(secret: &str) -> Vec<u8> {
    credentials()
        .encrypt(secret.as_bytes())
        .unwrap()
        .into_bytes()
}

/// What web stores for the secret `kind` of the MCP asset `asset`.
pub(crate) fn sealed(
    kind: shared::mcp_secret::McpSecretKind,
    asset: &str,
    secret: &str,
) -> Vec<u8> {
    unlabelled(&shared::mcp_secret::label(kind, asset, secret).unwrap())
}

/// A bearer of `asset`, whatever it is.
pub(crate) fn sealed_for(asset: &str) -> Vec<u8> {
    sealed(
        shared::mcp_secret::McpSecretKind::Bearer,
        asset,
        "upstream-bearer",
    )
}

/// What the vault answers to a ciphertext of `credentials`: its text, or
/// its own error.
pub(crate) fn vault_opens(ciphertext: &str) -> Result<String, String> {
    let opened = credentials().decrypt(ciphertext);
    opened
        .map(|text| String::from_utf8(text).unwrap())
        .map_err(|e| e.to_string())
}

/// A vault that opens with its real keys whatever the proxy asks.
pub(crate) fn credentials_vault() -> std::sync::Arc<crate::vault::VaultDecryptClient> {
    use shared::messages::{Message, SensitiveString};
    let (client_ch, vault_ch) = shared::ipc::IpcChannel::pair().unwrap();
    let client = crate::vault::VaultDecryptClient::new(client_ch).unwrap();
    tokio::spawn(std::sync::Arc::clone(&client).process_incoming());
    std::thread::spawn(move || {
        while let Ok(Message::VaultDecrypt {
            request_id,
            ciphertext,
            ..
        }) = vault_ch.recv()
        {
            let opened = vault_opens(&ciphertext);
            let _ = vault_ch.send(&Message::VaultDecryptResponse {
                request_id,
                error: opened.as_ref().err().cloned(),
                plaintext: opened.ok().map(SensitiveString::new),
            });
        }
    });
    client
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A text field is logged bare, as `name=value`, not quoted.
    #[test]
    fn a_text_field_is_captured_unquoted() {
        let (_guard, logs) = capture_logs();
        let who: &str = "alice";
        tracing::warn!(who, "seen");
        let text = logs.text();
        assert!(text.contains(" who=alice"), "{text}");
        assert!(text.starts_with("WARN seen "), "{text}");
    }

    #[tokio::test]
    async fn waits_until_the_condition_then_returns_its_value() {
        let mut n = 0;
        let got = wait_for("three probes", || {
            n += 1;
            (n >= 3).then_some(n)
        })
        .await;
        assert_eq!(got, 3);
        wait_until("already true", || true).await;
    }

    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "timed out waiting for never")]
    async fn fails_naming_what_never_came() {
        wait_until("never", || false).await;
    }
}
