//! HTTP abstraction with response size limits and a production reqwest client.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::FutureExt;
use serde_json::Value;
use tokio::sync::{oneshot, Mutex};

/// HTTP failure with retry classification.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct HttpError {
    /// Human-readable error message.
    pub message: String,
    /// HTTP status, when a response was received.
    pub status: Option<u16>,
    /// Whether a retry may succeed.
    pub retryable: bool,
}

impl HttpError {
    /// Build a non-retryable error.
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: None,
            retryable: false,
        }
    }

    /// Build a retryable error.
    pub fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: None,
            retryable: true,
        }
    }
}

/// Minimal JSON HTTP interface, mockable for offline tests.
#[async_trait]
pub trait HttpClient: Send + Sync {
    /// Perform a GET request and parse a JSON response.
    async fn get_json(&self, url: &str, max_bytes: usize) -> Result<Value, HttpError>;

    /// Perform a POST request with a JSON body and parse a JSON response.
    async fn post_json(
        &self,
        url: &str,
        body: &Value,
        max_bytes: usize,
    ) -> Result<Value, HttpError>;
}

/// Production HTTP client using reqwest and rustls.
#[derive(Debug, Clone)]
pub struct ReqwestHttpClient {
    client: reqwest::Client,
}

impl ReqwestHttpClient {
    /// Build a client with timeouts and a redirect policy that never leaves the
    /// original HTTPS origin. This prevents a compromised or misconfigured
    /// registry endpoint from redirecting the scanner to plaintext HTTP,
    /// localhost, link-local addresses or another host.
    pub fn new(timeout: Duration) -> Result<Self, HttpError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    return attempt.error("redirect limit exceeded");
                }
                let Some(initial) = attempt.previous().first() else {
                    return attempt.error("redirect has no original request URL");
                };
                if is_safe_redirect(initial, attempt.url()) {
                    attempt.follow()
                } else {
                    attempt.error("redirect target is not the original HTTPS origin")
                }
            }))
            .user_agent(format!("rcheck/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| {
                HttpError::permanent(format!("failed to build HTTP client: {error}"))
            })?;
        Ok(Self { client })
    }

    async fn read_limited(
        mut response: reqwest::Response,
        max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError> {
        if let Some(length) = response.content_length() {
            let length = usize::try_from(length).unwrap_or(usize::MAX);
            if length > max_bytes {
                return Err(HttpError::permanent(format!(
                    "response size {length} exceeds limit of {max_bytes} bytes"
                )));
            }
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            HttpError::transient(format!("failed to read response body: {error}"))
        })? {
            let new_len = body.len().checked_add(chunk.len()).ok_or_else(|| {
                HttpError::permanent(format!("response exceeded limit of {max_bytes} bytes"))
            })?;
            if new_len > max_bytes {
                return Err(HttpError::permanent(format!(
                    "response exceeded limit of {max_bytes} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn handle(
        response: reqwest::Response,
        max_bytes: usize,
        url: &str,
    ) -> Result<Value, HttpError> {
        let status = response.status();
        if !status.is_success() {
            let retryable = status.is_server_error()
                || status == reqwest::StatusCode::TOO_MANY_REQUESTS
                || status == reqwest::StatusCode::REQUEST_TIMEOUT;
            let code = status.as_u16();
            let body = Self::read_limited(response, 64 * 1024)
                .await
                .unwrap_or_default();
            let preview = String::from_utf8_lossy(&body);
            let preview = preview.chars().take(300).collect::<String>();
            return Err(HttpError {
                message: format!("HTTP {code} from {url}: {preview}"),
                status: Some(code),
                retryable,
            });
        }
        let body = Self::read_limited(response, max_bytes).await?;
        serde_json::from_slice(&body).map_err(|error| {
            HttpError::permanent(format!("invalid JSON response from {url}: {error}"))
        })
    }
}

#[async_trait]
impl HttpClient for ReqwestHttpClient {
    async fn get_json(&self, url: &str, max_bytes: usize) -> Result<Value, HttpError> {
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|error| classify_reqwest_error(error, url))?;
        Self::handle(response, max_bytes, url).await
    }

    async fn post_json(
        &self,
        url: &str,
        body: &Value,
        max_bytes: usize,
    ) -> Result<Value, HttpError> {
        let response = self
            .client
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|error| classify_reqwest_error(error, url))?;
        Self::handle(response, max_bytes, url).await
    }
}

/// In-flight request key: method, URL, canonical body and response size limit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RequestKey {
    method: &'static str,
    url: String,
    body: String,
    max_bytes: usize,
}

type BoxedJson = Pin<Box<dyn Future<Output = Result<Value, HttpError>> + Send + 'static>>;
type SharedJson = futures::future::Shared<BoxedJson>;

struct Flight {
    shared: SharedJson,
    token: Arc<()>,
}

/// Counters describing in-flight coalescing activity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoalescingStats {
    /// Transport requests actually started.
    pub started: usize,
    /// Callers that joined an existing in-flight request.
    pub coalesced: usize,
}

/// HTTP decorator that shares one in-flight response between identical callers.
///
/// Results are shared only while the transport request is running. Failures are
/// never written to the durable cache, and callers arriving after completion
/// start a fresh request instead of reusing a stale error.
pub struct CoalescingHttpClient {
    inner: Arc<dyn HttpClient>,
    flights: Arc<Mutex<HashMap<RequestKey, Arc<Flight>>>>,
    started: Arc<AtomicUsize>,
    coalesced: Arc<AtomicUsize>,
}

impl Clone for CoalescingHttpClient {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            flights: self.flights.clone(),
            started: self.started.clone(),
            coalesced: self.coalesced.clone(),
        }
    }
}

impl fmt::Debug for CoalescingHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoalescingHttpClient")
            .field(
                "in_flight",
                &self
                    .flights
                    .try_lock()
                    .map(|guard| guard.len())
                    .unwrap_or(0),
            )
            .finish()
    }
}

impl CoalescingHttpClient {
    /// Wrap an HTTP client with in-flight request coalescing.
    pub fn new(inner: Arc<dyn HttpClient>) -> Self {
        Self {
            inner,
            flights: Arc::new(Mutex::new(HashMap::new())),
            started: Arc::new(AtomicUsize::new(0)),
            coalesced: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Current coalescing counters.
    pub fn stats(&self) -> CoalescingStats {
        CoalescingStats {
            started: self.started.load(Ordering::SeqCst),
            coalesced: self.coalesced.load(Ordering::SeqCst),
        }
    }

    async fn join(&self, key: RequestKey, future: BoxedJson) -> Result<Value, HttpError> {
        if tokio::runtime::Handle::try_current().is_err() {
            return future.await;
        }
        let existing = {
            let flights = self.flights.lock().await;
            flights.get(&key).cloned()
        };
        if let Some(flight) = existing {
            self.coalesced.fetch_add(1, Ordering::SeqCst);
            return flight.shared.clone().await;
        }

        let flights = self.flights.clone();
        let cleanup_key = key.clone();
        let token = Arc::new(());
        let cleanup_token = token.clone();
        let (sender, receiver) = oneshot::channel();
        tokio::spawn(async move {
            let result = future.await;
            let mut flights = flights.lock().await;
            if let Some(current) = flights.get(&cleanup_key) {
                if Arc::ptr_eq(&current.token, &cleanup_token) {
                    flights.remove(&cleanup_key);
                }
            }
            drop(flights);
            let _ = sender.send(result);
        });
        let shared = async move {
            receiver
                .await
                .unwrap_or_else(|_| Err(HttpError::permanent("coalesced request was cancelled")))
        }
        .boxed()
        .shared();
        let flight = Arc::new(Flight { shared, token });
        let mut flights = self.flights.lock().await;
        if let Some(existing) = flights.get(&key).cloned() {
            self.coalesced.fetch_add(1, Ordering::SeqCst);
            drop(flights);
            return existing.shared.clone().await;
        }
        flights.insert(key, flight.clone());
        self.started.fetch_add(1, Ordering::SeqCst);
        drop(flights);
        flight.shared.clone().await
    }
}

#[async_trait]
impl HttpClient for CoalescingHttpClient {
    async fn get_json(&self, url: &str, max_bytes: usize) -> Result<Value, HttpError> {
        let key = RequestKey {
            method: "GET",
            url: url.to_string(),
            body: String::new(),
            max_bytes,
        };
        let inner = self.inner.clone();
        let url = url.to_string();
        let future = async move { inner.get_json(&url, max_bytes).await }.boxed();
        self.join(key, future).await
    }

    async fn post_json(
        &self,
        url: &str,
        body: &Value,
        max_bytes: usize,
    ) -> Result<Value, HttpError> {
        let body_text = serde_json::to_string(body).map_err(|error| {
            HttpError::permanent(format!("failed to encode coalescing key: {error}"))
        })?;
        let key = RequestKey {
            method: "POST",
            url: url.to_string(),
            body: body_text,
            max_bytes,
        };
        let inner = self.inner.clone();
        let url = url.to_string();
        let body = body.clone();
        let future = async move { inner.post_json(&url, &body, max_bytes).await }.boxed();
        self.join(key, future).await
    }
}

/// Whether a redirect may be followed without weakening transport or network
/// boundary guarantees.
///
/// Only HTTPS URLs on the exact same host and effective port as the original
/// request are accepted. Credentials in redirect URLs are rejected.
fn is_safe_redirect(initial: &reqwest::Url, next: &reqwest::Url) -> bool {
    if initial.scheme() != "https" || next.scheme() != "https" {
        return false;
    }
    if !next.username().is_empty() || next.password().is_some() {
        return false;
    }
    let Some(initial_host) = initial.host_str() else {
        return false;
    };
    let Some(next_host) = next.host_str() else {
        return false;
    };
    initial_host.eq_ignore_ascii_case(next_host)
        && initial.port_or_known_default() == next.port_or_known_default()
}

fn classify_reqwest_error(error: reqwest::Error, url: &str) -> HttpError {
    let retryable = error.is_timeout() || error.is_connect() || error.is_request();
    HttpError {
        message: format!("request to {url} failed: {error}"),
        status: error.status().map(|status| status.as_u16()),
        retryable,
    }
}

/// Retry an async operation with exponential backoff.
pub async fn with_retry<T, F, Fut>(
    attempts: usize,
    base_delay: Duration,
    mut operation: F,
) -> Result<T, HttpError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, HttpError>>,
{
    let attempts = attempts.max(1);
    let mut last_error = None;
    for attempt in 0..attempts {
        match operation().await {
            Ok(value) => return Ok(value),
            Err(error) => {
                if !error.retryable || attempt + 1 >= attempts {
                    return Err(error);
                }
                last_error = Some(error);
                let multiplier = 1u64 << attempt.min(5);
                tokio::time::sleep(base_delay * multiplier as u32).await;
            }
        }
    }
    Err(last_error.unwrap_or_else(|| HttpError::transient("request failed")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn redirects_stay_on_the_original_https_origin() {
        let initial = reqwest::Url::parse("https://registry.example.test/api").unwrap();
        let same_origin = reqwest::Url::parse("https://registry.example.test/redirected").unwrap();
        let other_host = reqwest::Url::parse("https://evil.example.test/steal").unwrap();
        let plaintext = reqwest::Url::parse("http://registry.example.test/api").unwrap();
        let localhost = reqwest::Url::parse("https://127.0.0.1/admin").unwrap();
        let credentials =
            reqwest::Url::parse("https://user:pass@registry.example.test/api").unwrap();
        let other_port = reqwest::Url::parse("https://registry.example.test:8443/api").unwrap();

        assert!(is_safe_redirect(&initial, &same_origin));
        assert!(!is_safe_redirect(&initial, &other_host));
        assert!(!is_safe_redirect(&initial, &plaintext));
        assert!(!is_safe_redirect(&initial, &localhost));
        assert!(!is_safe_redirect(&initial, &credentials));
        assert!(!is_safe_redirect(&initial, &other_port));
        assert!(!is_safe_redirect(&plaintext, &same_origin));
    }

    #[tokio::test]
    async fn retries_transient_failures() {
        let counter = Arc::new(AtomicUsize::new(0));
        let result: Result<u32, HttpError> = with_retry(3, Duration::from_millis(1), || {
            let counter = counter.clone();
            async move {
                let attempt = counter.fetch_add(1, Ordering::SeqCst);
                if attempt < 2 {
                    Err(HttpError::transient("try again"))
                } else {
                    Ok(42)
                }
            }
        })
        .await;
        assert_eq!(result.unwrap(), 42);
        assert_eq!(counter.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn does_not_retry_permanent_errors() {
        let counter = Arc::new(AtomicUsize::new(0));
        let result: Result<u32, HttpError> = with_retry(5, Duration::from_millis(1), || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Err(HttpError::permanent("bad"))
            }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[derive(Default)]
    struct CountingHttpClient {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl HttpClient for CountingHttpClient {
        async fn get_json(&self, _url: &str, _max_bytes: usize) -> Result<Value, HttpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(json!({"ok": true}))
        }

        async fn post_json(
            &self,
            _url: &str,
            body: &Value,
            _max_bytes: usize,
        ) -> Result<Value, HttpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(body.clone())
        }
    }

    #[tokio::test]
    async fn coalesces_identical_gets() {
        let inner = Arc::new(CountingHttpClient::default());
        let client = Arc::new(CoalescingHttpClient::new(inner.clone()));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let client = client.clone();
            tasks.push(tokio::spawn(async move {
                client
                    .get_json("https://example.test/pkg", 1024)
                    .await
                    .expect("request")
            }));
        }
        for task in tasks {
            assert_eq!(task.await.expect("task"), json!({"ok": true}));
        }
        assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
        let stats = client.stats();
        assert_eq!(stats.started, 1);
        assert_eq!(stats.coalesced, 3);
    }

    #[derive(Default)]
    struct AlwaysFailingHttpClient {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl HttpClient for AlwaysFailingHttpClient {
        async fn get_json(&self, _url: &str, _max_bytes: usize) -> Result<Value, HttpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            Err(HttpError::permanent("simulated failure"))
        }

        async fn post_json(
            &self,
            _url: &str,
            _body: &Value,
            _max_bytes: usize,
        ) -> Result<Value, HttpError> {
            Err(HttpError::permanent("unused"))
        }
    }

    #[tokio::test]
    async fn failures_are_shared_while_in_flight_but_never_cached() {
        let inner = Arc::new(AlwaysFailingHttpClient::default());
        let client = Arc::new(CoalescingHttpClient::new(inner.clone()));
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let client = client.clone();
            tasks.push(tokio::spawn(async move {
                client
                    .get_json("https://example.test/failing", 1024)
                    .await
                    .expect_err("failure must be preserved")
            }));
        }
        for task in tasks {
            assert!(!task.await.expect("task").retryable);
        }
        assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
        assert_eq!(client.stats().coalesced, 2);

        let retry = client
            .get_json("https://example.test/failing", 1024)
            .await
            .expect_err("later caller must retry rather than reuse a stale failure");
        assert!(!retry.retryable);
        assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
        assert_eq!(client.stats().started, 2);
    }

    #[tokio::test]
    async fn post_body_and_size_limit_are_part_of_the_key() {
        let inner = Arc::new(CountingHttpClient::default());
        let client = CoalescingHttpClient::new(inner.clone());
        let first = client
            .post_json("https://example.test/query", &json!({"package": "a"}), 1024)
            .await
            .expect("first request");
        let second = client
            .post_json("https://example.test/query", &json!({"package": "b"}), 1024)
            .await
            .expect("second request");
        let limited = client
            .post_json("https://example.test/query", &json!({"package": "a"}), 512)
            .await
            .expect("limited request");
        assert_eq!(first, json!({"package": "a"}));
        assert_eq!(second, json!({"package": "b"}));
        assert_eq!(limited, json!({"package": "a"}));
        assert_eq!(inner.calls.load(Ordering::SeqCst), 3);
        assert_eq!(client.stats().coalesced, 0);
    }
}
