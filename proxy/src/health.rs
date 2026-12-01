//! Dedicated plain-HTTP health-check listener on a separate port.
//!
//! Load balancers (such as an AWS Network Load Balancer using a health-check
//! port override) and container orchestrators send frequent probes that cannot
//! present DenBrowser attestation tokens or mTLS client certificates.  Serving
//! those probes on the main TLS proxy listener either fails attestation (or the
//! TLS handshake when `[mtls]` is enabled or TCP probes are used) and spams the
//! audit/system log, or forces an unauthenticated, unlogged carve-out onto the
//! traffic port.
//!
//! Instead, when `[health]` is enabled, this module registers a second Pingora
//! listening [`Service`] on `[health].listen` using plain HTTP — completely
//! separate from `DenBrowserProxy` and `RequestAudit`:
//!
//! * `GET` / `HEAD` to `[health].path` → `200 OK` (`503 Service Unavailable`
//!   for already-accepted in-flight probes once Pingora signals graceful
//!   shutdown; on `SIGTERM`, Pingora stops accepting new connections on both
//!   listeners immediately, so subsequent probes receive connection refused).
//! * Any other path (or non-origin-form garbage target) → `404 Not Found`.
//! * Any other method on `[health].path` → `405 Method Not Allowed` with
//!   `Allow: GET, HEAD`.
//! * Clean TCP connect-and-close probes (e.g. NLB TCP checks) → closed quietly.
//! * No audit records and no `INFO`/`WARN`/`ERROR` log lines per probe; read,
//!   write, timeout, and concurrency-cap events are logged at `DEBUG` only,
//!   without request paths, query strings, or headers.
//!
//! Keep this endpoint shallow: it proves the proxy finished startup (config,
//! keys, CAs loaded) and Pingora's worker loop is accepting and serving HTTP
//! requests, without coupling every instance's target health to transient
//! upstream blips.  Restrict `[health].listen` at the network layer (for
//! example, VPC/NLB security-group rules only, with no external load-balancer
//! listener forwarding to this port).

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, StatusCode, header};
use pingora_core::ErrorType;
use pingora_core::apps::{HttpServerApp, ReusedHttpStream};
use pingora_core::protocols::http::ServerSession;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::listening::Service;
use pingora_http::{RequestHeader, ResponseHeader};
use tokio::sync::Semaphore;
use tracing::debug;

use crate::config::HealthConfig;

/// Total wall-clock timeout for a single health-check connection (request read,
/// response write, and shutdown) so an idle peer, slowloris header trickle, or
/// stalled client read cannot hold a health task open indefinitely.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of concurrent health-check connections handled at once.
///
/// Pingora's `Service` spawns one task per accepted connection and allows up to
/// 1 MiB of buffered request headers per `ServerSession`.  Capping concurrency
/// keeps memory and file-descriptor usage bounded even if the port is flooded,
/// while comfortably covering NLB nodes across AZs plus local monitors.
const MAX_CONCURRENT_PROBES: usize = 64;

const OK_BODY: &[u8] = b"ok\n";
const SHUTTING_DOWN_BODY: &[u8] = b"shutting down\n";

/// Validated `[health]` configuration, ready to be turned into a Pingora
/// listening [`Service`].
#[derive(Debug, Clone)]
pub struct HealthEndpoint {
    listen: String,
    path: String,
}

impl HealthEndpoint {
    /// Parse and validate `[health]`.  Returns `Ok(None)` when disabled.
    ///
    /// Rejects invalid bind addresses, port `0`, addresses that overlap
    /// `[proxy].listen`, and malformed paths so misconfiguration aborts startup
    /// cleanly instead of sharing a Pingora `ListenFds` socket between TLS and
    /// plain HTTP or panicking inside a Pingora worker task on `EADDRINUSE`.
    pub fn from_config(cfg: &HealthConfig, proxy_listen: &str) -> anyhow::Result<Option<Self>> {
        if !cfg.enabled {
            return Ok(None);
        }

        let listen = validate_listen(&cfg.listen, proxy_listen)?;
        validate_path(&cfg.path)?;

        Ok(Some(Self {
            listen,
            path: cfg.path.clone(),
        }))
    }

    /// Configured bind address (e.g. `0.0.0.0:8082`).
    pub fn listen(&self) -> &str {
        &self.listen
    }

    /// Configured health-check path (e.g. `/healthz`).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Probe that `[health].listen` can actually be bound before Pingora takes
    /// over.
    ///
    /// Pingora binds listening sockets inside a spawned Tokio task and panics
    /// on failure, which Tokio swallows on that worker while leaving the main
    /// TLS proxy running with a dead health listener.  Binding and immediately
    /// dropping a probe socket here turns `EACCES`, `EADDRNOTAVAIL`, and
    /// `EADDRINUSE` into a clean startup failure logged through `fatal` (modulo
    /// the small TOCTOU window before Pingora binds).
    pub fn preflight_bind(&self) -> anyhow::Result<()> {
        TcpListener::bind(&self.listen).map_err(|e| {
            anyhow::anyhow!("cannot bind [health].listen ({}): {e}", self.listen)
        })?;
        Ok(())
    }

    /// Build the Pingora listening service for this health endpoint.
    ///
    /// Runs on a single dedicated worker thread (`threads = Some(1)`) so the
    /// health listener adds minimal overhead regardless of global worker count.
    pub fn into_service(self) -> Service<HealthApp> {
        let mut svc = Service::new(
            "Health Check".to_owned(),
            HealthApp::new(self.path, IO_TIMEOUT, MAX_CONCURRENT_PROBES),
        );
        svc.threads = Some(1);
        svc.add_tcp(&self.listen);
        svc
    }
}

/// Validate `[health].listen` and ensure it cannot collide with `[proxy].listen`.
fn validate_listen(listen: &str, proxy_listen: &str) -> anyhow::Result<String> {
    if listen.trim().is_empty() {
        anyhow::bail!("[health].listen is required when [health].enabled is true");
    }
    if listen != listen.trim() {
        anyhow::bail!("[health].listen must not have leading or trailing whitespace");
    }
    let health_addr: SocketAddr = listen.parse().map_err(|e| {
        anyhow::anyhow!(
            "[health].listen must be an IP:port socket address (e.g. \"0.0.0.0:8082\"), \
             got {listen:?}: {e}"
        )
    })?;
    if health_addr.port() == 0 {
        anyhow::bail!("[health].listen port must be non-zero (got {listen:?})");
    }

    // In Pingora 0.9, two services using the exact same listen string share one
    // raw listening fd via Pingora's `ListenFds` map (splitting traffic between
    // TLS and plain HTTP), while distinct overlapping addresses (e.g. wildcard
    // vs specific IP on the same port) fail `bind()` with `EADDRINUSE`, retry
    // for 30 s, and panic the service worker task.  Catch overlaps up front.
    if addresses_overlap(health_addr, proxy_listen) {
        anyhow::bail!(
            "[health].listen ({listen}) overlaps [proxy].listen ({proxy_listen}) — \
             the health endpoint must use a separate port or non-overlapping bind address"
        );
    }

    Ok(listen.to_owned())
}

/// True when `health_addr` could bind the same port/interface as `proxy_listen`.
fn addresses_overlap(health_addr: SocketAddr, proxy_listen: &str) -> bool {
    let proxy_listen = proxy_listen.trim();
    if let Ok(proxy_addr) = proxy_listen.parse::<SocketAddr>() {
        if health_addr.port() != proxy_addr.port() {
            return false;
        }
        // Canonicalize IPv4-mapped IPv6 addresses (e.g. `::ffff:127.0.0.1` →
        // `127.0.0.1`, `::ffff:0.0.0.0` → `0.0.0.0`) so dual-stack overlaps
        // cannot slip past equality or wildcard checks.  Wildcard `::` and
        // `0.0.0.0` on the same port are treated conservatively as overlapping.
        let health_ip = health_addr.ip().to_canonical();
        let proxy_ip = proxy_addr.ip().to_canonical();
        return health_ip == proxy_ip || health_ip.is_unspecified() || proxy_ip.is_unspecified();
    }

    // `[proxy].listen` may be a hostname:port (e.g. `localhost:8081`); without
    // doing DNS at validation time, treat a matching port as a potential
    // overlap so we fail closed.
    if let Some((_, port_str)) = proxy_listen.rsplit_once(':')
        && let Ok(proxy_port) = port_str.parse::<u16>()
    {
        return health_addr.port() == proxy_port;
    }
    false
}

/// Validate `[health].path`: an origin-form path starting with `/`, visible
/// ASCII only, with no query string or fragment.
fn validate_path(path: &str) -> anyhow::Result<()> {
    if path.is_empty() {
        anyhow::bail!("[health].path must not be empty");
    }
    if !path.starts_with('/') {
        anyhow::bail!("[health].path must start with '/' (got {path:?})");
    }
    if path.contains(['?', '#']) {
        anyhow::bail!(
            "[health].path must be a path without query string or fragment (got {path:?})"
        );
    }
    if !path.bytes().all(|b| b.is_ascii_graphic()) {
        anyhow::bail!(
            "[health].path must contain only visible ASCII characters without whitespace \
             (got {path:?})"
        );
    }
    Ok(())
}

/// True when `req` targets `expected_path` using a valid origin-form (`/...`)
/// or `http://` absolute-form request target.
///
/// Checking `raw_path()` guards against Pingora's `parse_request_target`
/// anchoring unclassifiable/authority-form targets (such as `foo:bar` or
/// `example.com:443`) to `Uri::default()`, whose `.path()` is `"/"`.
fn request_matches_path(req: &RequestHeader, expected_path: &str) -> bool {
    if req.uri.path() != expected_path {
        return false;
    }
    let raw = req.raw_path();
    raw.starts_with(b"/")
        || raw
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
}

/// Pingora [`HttpServerApp`] serving the health-check endpoint.
///
/// Implemented directly on [`HttpServerApp`] rather than `ServeHttp` so that:
/// * connections are always closed after a single request (`Connection: close`),
///   avoiding idle keep-alive sockets and unread-body state issues;
/// * a bounded concurrency semaphore caps simultaneous in-flight probes;
/// * an overall wall-clock timeout bounds idle peers, slowloris header
///   trickling, and stalled response writes/flushes;
/// * TCP connect-and-close probes and transport errors stay at `debug!` instead
///   of emitting `info!`/`warn!`/`error!` lines or logging raw request paths.
pub struct HealthApp {
    path: String,
    io_timeout: Duration,
    in_flight: Semaphore,
}

impl HealthApp {
    fn new(path: String, io_timeout: Duration, max_concurrent: usize) -> Self {
        Self {
            path,
            io_timeout,
            in_flight: Semaphore::new(max_concurrent),
        }
    }
}

#[async_trait]
impl HttpServerApp for HealthApp {
    async fn process_new_http(
        self: &Arc<Self>,
        mut session: ServerSession,
        shutdown: &ShutdownWatch,
    ) -> Option<ReusedHttpStream> {
        let Ok(_permit) = self.in_flight.try_acquire() else {
            debug!("health concurrency limit reached; dropping connection");
            return None;
        };

        // Pingora's `ServerApp::process_new` sets `keepalive(Some(60))` before
        // invoking `process_new_http`, and `HttpSession::read_request_buf`
        // prioritizes `keepalive_timeout` over `read_timeout`.  Clear keep-alive
        // up front so `read_timeout` is active during `read_request()`, and
        // clear it again in `write_response()` after `read_request()` resets
        // keep-alive from the incoming HTTP/1.1 headers.
        session.set_keepalive(None);
        session.set_read_timeout(Some(self.io_timeout));
        session.set_write_timeout(Some(self.io_timeout));

        // Wrap the entire exchange in an overall wall-clock timeout: Pingora's
        // `read_timeout` is per-read (vulnerable to slowloris trickling across
        // the 1 MiB header buffer), and Pingora does not apply `write_timeout`
        // to `write_response_header` or `finish`/`shutdown`.
        if tokio::time::timeout(
            self.io_timeout,
            handle_connection(&self.path, session, shutdown),
        )
        .await
        .is_err()
        {
            debug!("health connection timed out");
        }

        // Never return a reusable stream (`Connection: close` is always sent).
        None
    }
}

async fn handle_connection(
    expected_path: &str,
    mut session: ServerSession,
    shutdown: &ShutdownWatch,
) {
    match session.read_request().await {
        Ok(true) => {}
        Ok(false) => {
            // Clean EOF or pre-first-byte reset — normal for a TCP-level
            // health check that connects and closes immediately.
            debug!("health connection closed before sending a request");
            return;
        }
        Err(e) => {
            // Record only Pingora's error type, never raw request data.
            debug!(error = e.etype().as_str(), "health request read failed");
            if *e.etype() == ErrorType::InvalidHTTPHeader {
                let _ =
                    write_response(&mut session, StatusCode::BAD_REQUEST, None, b"", false).await;
                let _ = session.finish().await;
            }
            return;
        }
    }

    let (method, path_matches) = {
        let req = session.req_header();
        (req.method.clone(), request_matches_path(req, expected_path))
    };

    let write_result = if !path_matches {
        debug!("health probe missed configured path");
        write_response(&mut session, StatusCode::NOT_FOUND, None, b"", false).await
    } else if !matches!(method, Method::GET | Method::HEAD) {
        debug!("health probe used disallowed HTTP method");
        write_response(
            &mut session,
            StatusCode::METHOD_NOT_ALLOWED,
            Some("GET, HEAD"),
            b"",
            false,
        )
        .await
    } else {
        let is_head = method == Method::HEAD;
        if *shutdown.borrow() {
            write_response(
                &mut session,
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                SHUTTING_DOWN_BODY,
                is_head,
            )
            .await
        } else {
            write_response(&mut session, StatusCode::OK, None, OK_BODY, is_head).await
        }
    };

    if let Err(e) = write_result {
        debug!(error = e.etype().as_str(), "health response write failed");
        return;
    }
    if let Err(e) = session.finish().await {
        debug!(error = e.etype().as_str(), "health session finish failed");
    }
}

async fn write_response(
    session: &mut ServerSession,
    status: StatusCode,
    allow: Option<&str>,
    body: &'static [u8],
    head_only: bool,
) -> pingora_core::Result<()> {
    // Must be called after `read_request()`, which resets Pingora's per-request
    // keep-alive state from the incoming HTTP/1.1 headers.
    session.set_keepalive(None);
    let mut header = ResponseHeader::build(status, Some(5))?;
    header.insert_header(header::CONTENT_LENGTH, body.len())?;
    header.insert_header(header::CACHE_CONTROL, "no-store")?;
    if !body.is_empty() {
        header.insert_header(header::CONTENT_TYPE, "text/plain; charset=utf-8")?;
    }
    if let Some(allow) = allow {
        header.insert_header(header::ALLOW, allow)?;
    }
    session.write_response_header(Box::new(header)).await?;
    if !body.is_empty() && !head_only {
        session
            .write_response_body(Bytes::from_static(body), true)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fmt::Write as _;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use std::time::Instant;

    use pingora_core::apps::ServerApp;
    use pingora_core::protocols::l4::stream::Stream as L4Stream;
    use pingora_core::protocols::l4::virt::{VirtualSockOpt, VirtualSocket, VirtualSocketStream};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tracing::Level;
    use tracing::field::{Field, Visit};
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt;

    fn cfg(listen: &str, path: &str) -> HealthConfig {
        HealthConfig {
            enabled: true,
            listen: listen.to_owned(),
            path: path.to_owned(),
        }
    }

    // ── Config validation ───────────────────────────────────────────────────

    #[test]
    fn disabled_returns_none_even_with_empty_listen() {
        let c = HealthConfig::default();
        assert!(HealthEndpoint::from_config(&c, "0.0.0.0:8081").unwrap().is_none());
    }

    #[test]
    fn enabled_accepts_valid_ipv4_and_ipv6_addresses() {
        let ep = HealthEndpoint::from_config(&cfg("0.0.0.0:8082", "/healthz"), "0.0.0.0:8081")
            .unwrap()
            .unwrap();
        assert_eq!(ep.listen(), "0.0.0.0:8082");
        assert_eq!(ep.path(), "/healthz");

        let ep6 = HealthEndpoint::from_config(&cfg("[::1]:8082", "/"), "[::]:8081")
            .unwrap()
            .unwrap();
        assert_eq!(ep6.listen(), "[::1]:8082");
        assert_eq!(ep6.path(), "/");

        // Two distinct specific IPs on the same port do not overlap.
        assert!(
            HealthEndpoint::from_config(&cfg("127.0.0.1:8081", "/healthz"), "10.0.0.5:8081")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn enabled_rejects_missing_or_malformed_listen() {
        for bad in [
            "",
            "   ",
            " 0.0.0.0:8082",
            "0.0.0.0:8082 ",
            "not-an-addr",
            "localhost:8082",
            "0.0.0.0:0",
        ] {
            let err = HealthEndpoint::from_config(&cfg(bad, "/healthz"), "0.0.0.0:8081")
                .unwrap_err()
                .to_string();
            assert!(err.contains("[health].listen"), "{bad:?} -> {err}");
        }
    }

    #[test]
    fn enabled_rejects_listen_overlapping_proxy_listen() {
        for (health_listen, proxy_listen) in [
            ("0.0.0.0:8081", "0.0.0.0:8081"),
            ("127.0.0.1:8081", "0.0.0.0:8081"),
            ("0.0.0.0:8081", "127.0.0.1:8081"),
            ("[::]:8081", "0.0.0.0:8081"),
            ("127.0.0.1:8081", "[::]:8081"),
            ("[::1]:8081", "[::1]:8081"),
            ("[::ffff:127.0.0.1]:8081", "127.0.0.1:8081"),
            ("127.0.0.1:8081", "[::ffff:127.0.0.1]:8081"),
            ("[::ffff:0.0.0.0]:8081", "127.0.0.1:8081"),
            ("10.0.0.5:8081", "[::ffff:0.0.0.0]:8081"),
            ("127.0.0.1:8081", "localhost:8081"),
        ] {
            let err = HealthEndpoint::from_config(&cfg(health_listen, "/healthz"), proxy_listen)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("overlaps [proxy].listen"),
                "{health_listen} vs {proxy_listen} -> {err}"
            );
        }
    }

    #[test]
    fn enabled_rejects_invalid_paths() {
        for bad in [
            "",
            "healthz",
            "/healthz?a=1",
            "/healthz#frag",
            "/health z",
            " /healthz",
            "/healthz ",
            "/health\r\nz",
            "/health\x00z",
            "/hëalth",
        ] {
            let err = HealthEndpoint::from_config(&cfg("0.0.0.0:8082", bad), "0.0.0.0:8081")
                .unwrap_err()
                .to_string();
            assert!(err.contains("[health].path"), "{bad:?} -> {err}");
        }
    }

    #[test]
    fn preflight_bind_catches_in_use_port_and_succeeds_when_free() {
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = occupied.local_addr().unwrap();
        let ep = HealthEndpoint::from_config(&cfg(&addr.to_string(), "/healthz"), "0.0.0.0:8081")
            .unwrap()
            .unwrap();

        let err = ep.preflight_bind().unwrap_err().to_string();
        assert!(err.contains("[health].listen"), "{err}");

        drop(occupied);
        ep.preflight_bind().unwrap();
    }

    // ── HTTP handling, timeouts, concurrency, and zero-spam logging ─────────

    #[derive(Debug)]
    struct MemSocket {
        request: Vec<u8>,
        read_pos: usize,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for MemSocket {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let n = (self.request.len() - self.read_pos).min(buf.remaining());
            if n > 0 {
                let start = self.read_pos;
                buf.put_slice(&self.request[start..start + n]);
                self.read_pos += n;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for MemSocket {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.written.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl VirtualSocket for MemSocket {
        fn set_socket_option(&self, _opt: VirtualSockOpt) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Debug, Clone)]
    struct RecordedEvent {
        level: Level,
        target: String,
        fields: String,
    }

    struct FieldConcat(String);

    impl Visit for FieldConcat {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let _ = write!(self.0, "{}={value:?} ", field.name());
        }
    }

    /// Captures all tracing events (all levels) emitted during a request.
    ///
    /// Note: Pingora itself emits via the `log` facade, which reaches `tracing`
    /// only when `tracing_log::LogTracer` is initialized (once per test binary
    /// in `logging::tests::init_syncs_log_bridge_level`).  All `health.rs`
    /// events emit directly through `tracing` and are always captured here.
    #[derive(Clone, Default)]
    struct EventCapture(Arc<Mutex<Vec<RecordedEvent>>>);

    impl EventCapture {
        fn info_and_above(&self) -> Vec<String> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.level <= Level::INFO)
                .map(|e| format!("{}:{}:{}", e.level, e.target, e.fields))
                .collect()
        }

        fn all(&self) -> Vec<RecordedEvent> {
            self.0.lock().unwrap().clone()
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EventCapture {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = FieldConcat(String::new());
            event.record(&mut fields);
            self.0.lock().unwrap().push(RecordedEvent {
                level: *event.metadata().level(),
                target: event.metadata().target().to_owned(),
                fields: fields.0,
            });
        }
    }

    /// Drive `ServerApp::process_new` (the real Pingora entry point, including
    /// its default `set_keepalive(Some(60))`) on one raw request.
    async fn drive(
        path: &str,
        raw_request: &[u8],
        shutting_down: bool,
    ) -> (String, bool, EventCapture) {
        let app = Arc::new(HealthApp::new(
            path.to_owned(),
            IO_TIMEOUT,
            MAX_CONCURRENT_PROBES,
        ));
        let written = Arc::new(Mutex::new(Vec::new()));
        let socket = MemSocket {
            request: raw_request.to_vec(),
            read_pos: 0,
            written: written.clone(),
        };
        let stream: pingora_core::protocols::Stream =
            Box::new(L4Stream::from(VirtualSocketStream::new(Box::new(socket))));
        let (_tx, rx) = tokio::sync::watch::channel(shutting_down);

        let capture = EventCapture::default();
        let subscriber = tracing_subscriber::registry().with(capture.clone());
        let reused = app
            .process_new(stream, &rx)
            .with_subscriber(subscriber)
            .await
            .is_some();

        let response = String::from_utf8_lossy(&written.lock().unwrap()).into_owned();
        (response, reused, capture)
    }

    fn split_response(raw: &str) -> (&str, &str) {
        raw.split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("expected HTTP header/body separator in {raw:?}"))
    }

    #[tokio::test]
    async fn get_healthz_returns_200_ok_silently_and_closes() {
        let (resp, reused, capture) = drive(
            "/healthz",
            b"GET /healthz HTTP/1.1\r\nHost: 10.0.1.5:8082\r\n\r\n",
            false,
        )
        .await;
        assert!(!reused, "health listener must not reuse keep-alive connections");
        assert!(
            capture.info_and_above().is_empty(),
            "expected zero INFO+ log events, got: {:?}",
            capture.info_and_above()
        );

        let (head, body) = split_response(&resp);
        let head_lower = head.to_ascii_lowercase();
        assert!(head_lower.starts_with("http/1.1 200 ok\r\n"), "{head}");
        assert!(head_lower.contains("content-length: 3\r\n"), "{head}");
        assert!(
            head_lower.contains("content-type: text/plain; charset=utf-8\r\n"),
            "{head}"
        );
        assert!(head_lower.contains("cache-control: no-store\r\n"), "{head}");
        assert!(head_lower.contains("connection: close"), "{head}");
        assert_eq!(body, "ok\n");
    }

    #[tokio::test]
    async fn explicit_keep_alive_request_still_receives_connection_close() {
        let (resp, reused, capture) = drive(
            "/healthz",
            b"GET /healthz HTTP/1.1\r\nHost: [::1]:8082\r\nConnection: keep-alive\r\n\r\n",
            false,
        )
        .await;
        assert!(!reused);
        assert!(capture.info_and_above().is_empty());
        let (head, body) = split_response(&resp);
        let head_lower = head.to_ascii_lowercase();
        assert!(head_lower.starts_with("http/1.1 200 ok\r\n"), "{head}");
        assert!(head_lower.contains("connection: close"), "{head}");
        assert!(!head_lower.contains("connection: keep-alive"), "{head}");
        assert_eq!(body, "ok\n");
    }

    #[tokio::test]
    async fn http10_without_host_header_returns_200_ok() {
        let (resp, reused, capture) =
            drive("/healthz", b"GET /healthz HTTP/1.0\r\n\r\n", false).await;
        assert!(!reused);
        assert!(capture.info_and_above().is_empty());
        let (head, body) = split_response(&resp);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n") || head.starts_with("HTTP/1.0 200 OK\r\n"), "{head}");
        assert_eq!(body, "ok\n");
    }

    #[tokio::test]
    async fn get_healthz_with_query_string_still_matches_path() {
        let (resp, reused, capture) = drive(
            "/healthz",
            b"GET /healthz?check=nlb HTTP/1.1\r\nHost: proxy\r\n\r\n",
            false,
        )
        .await;
        assert!(!reused);
        assert!(capture.info_and_above().is_empty());
        let (head, body) = split_response(&resp);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert_eq!(body, "ok\n");
    }

    #[tokio::test]
    async fn head_healthz_returns_200_with_content_length_and_empty_body() {
        let (resp, reused, capture) = drive(
            "/healthz",
            b"HEAD /healthz HTTP/1.1\r\nHost: proxy\r\n\r\n",
            false,
        )
        .await;
        assert!(!reused);
        assert!(capture.info_and_above().is_empty());
        let (head, body) = split_response(&resp);
        let head_lower = head.to_ascii_lowercase();
        assert!(head_lower.starts_with("http/1.1 200 ok\r\n"), "{head}");
        assert!(head_lower.contains("content-length: 3\r\n"), "{head}");
        assert!(head_lower.contains("connection: close"), "{head}");
        assert!(body.is_empty(), "HEAD must not send a body, got {body:?}");
    }

    #[tokio::test]
    async fn wrong_path_returns_404_silently() {
        let (resp, reused, capture) =
            drive("/healthz", b"GET / HTTP/1.1\r\nHost: proxy\r\n\r\n", false).await;
        assert!(!reused);
        assert!(capture.info_and_above().is_empty());
        let (head, body) = split_response(&resp);
        let head_lower = head.to_ascii_lowercase();
        assert!(head_lower.starts_with("http/1.1 404 "), "{head}");
        assert!(head_lower.contains("content-length: 0\r\n"), "{head}");
        assert!(head_lower.contains("connection: close"), "{head}");
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn non_origin_form_targets_do_not_match_root_health_path() {
        for raw in [
            b"GET foo:bar HTTP/1.1\r\nHost: proxy\r\n\r\n".as_slice(),
            b"GET example.com:443 HTTP/1.1\r\nHost: proxy\r\n\r\n".as_slice(),
            b"GET * HTTP/1.1\r\nHost: proxy\r\n\r\n".as_slice(),
            b"GET ?only=query HTTP/1.1\r\nHost: proxy\r\n\r\n".as_slice(),
        ] {
            let (resp, reused, capture) = drive("/", raw, false).await;
            assert!(!reused);
            assert!(capture.info_and_above().is_empty());
            let (head, _) = split_response(&resp);
            assert!(
                head.starts_with("HTTP/1.1 404 "),
                "expected 404 for {:?}, got {head}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[tokio::test]
    async fn disallowed_method_returns_405_with_allow_header_silently() {
        let (resp, reused, capture) = drive(
            "/healthz",
            b"POST /healthz HTTP/1.1\r\nHost: proxy\r\nContent-Length: 4\r\n\r\ntest",
            false,
        )
        .await;
        assert!(!reused);
        assert!(capture.info_and_above().is_empty());
        let (head, body) = split_response(&resp);
        let head_lower = head.to_ascii_lowercase();
        assert!(head_lower.starts_with("http/1.1 405 "), "{head}");
        assert!(head_lower.contains("allow: get, head\r\n"), "{head}");
        assert!(head_lower.contains("content-length: 0\r\n"), "{head}");
        assert!(head_lower.contains("connection: close"), "{head}");
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn shutting_down_returns_503_for_get_and_head() {
        let (resp, reused, capture) = drive(
            "/healthz",
            b"GET /healthz HTTP/1.1\r\nHost: proxy\r\n\r\n",
            true,
        )
        .await;
        assert!(!reused);
        assert!(capture.info_and_above().is_empty());
        let (head, body) = split_response(&resp);
        assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
        assert_eq!(body, "shutting down\n");

        let (head_resp, _, capture) = drive(
            "/healthz",
            b"HEAD /healthz HTTP/1.1\r\nHost: proxy\r\n\r\n",
            true,
        )
        .await;
        assert!(capture.info_and_above().is_empty());
        let (head, body) = split_response(&head_resp);
        assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("content-length: {}\r\n", SHUTTING_DOWN_BODY.len())),
            "{head}"
        );
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn tcp_connect_and_close_probe_is_silent() {
        let (resp, reused, capture) = drive("/healthz", b"", false).await;
        assert!(!reused);
        assert!(resp.is_empty());
        assert!(
            capture.info_and_above().is_empty(),
            "TCP probe must not log at INFO+: {:?}",
            capture.info_and_above()
        );
    }

    #[tokio::test]
    async fn malformed_tls_and_invalid_header_probes_return_400_silently() {
        // Minimal TLS ClientHello record sent accidentally to plain-HTTP port.
        let tls_client_hello: &[u8] = &[
            0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00,
        ];
        for raw in [
            b"NOT HTTP AT ALL\r\n\r\n".as_slice(),
            tls_client_hello,
            b"GET /healthz HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n".as_slice(),
            b"GET /healthz HTTP/1.1\r\nHost: proxy\r\nContent-Length: abc\r\n\r\n".as_slice(),
        ] {
            let (resp, reused, capture) = drive("/healthz", raw, false).await;
            assert!(!reused);
            assert!(
                capture.info_and_above().is_empty(),
                "malformed probe must not log at INFO+: {:?}",
                capture.info_and_above()
            );
            let (head, body) = split_response(&resp);
            let head_lower = head.to_ascii_lowercase();
            assert!(head_lower.starts_with("http/1.1 400 "), "{head}");
            assert!(head_lower.contains("connection: close"), "{head}");
            assert!(body.is_empty());
        }
    }

    #[tokio::test]
    async fn debug_logs_never_leak_paths_queries_or_headers() {
        let secret_path = "/secret-document-path";
        let secret_query = "token=supersecretvalue";
        let secret_header = "X-Secret-Header: sensitive-header-value";
        let req = format!(
            "GET {secret_path}?{secret_query} HTTP/1.1\r\nHost: proxy\r\n{secret_header}\r\n\r\n"
        );
        let (_, _, capture) = drive("/healthz", req.as_bytes(), false).await;
        for ev in capture.all() {
            if ev.target.starts_with("denbrowser_proxy") {
                assert!(!ev.fields.contains(secret_path), "leaked path: {ev:?}");
                assert!(!ev.fields.contains(secret_query), "leaked query: {ev:?}");
                assert!(!ev.fields.contains("sensitive-header-value"), "leaked header: {ev:?}");
            }
        }
    }

    #[tokio::test]
    async fn idle_connection_times_out_promptly_instead_of_pingora_60s_keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Arc::new(HealthApp::new(
            "/healthz".to_owned(),
            Duration::from_millis(80),
            MAX_CONCURRENT_PROBES,
        ));
        let (_tx, rx) = tokio::sync::watch::channel(false);

        let started = Instant::now();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let l4: pingora_core::protocols::Stream = Box::new(L4Stream::from(stream));
            app.process_new(l4, &rx).await
        });

        // Connect and send nothing, keeping the client socket alive.
        let _idle_client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let reused = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("idle connection should time out at io_timeout, not 60 s")
            .unwrap();
        assert!(reused.is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn slowloris_trickle_is_bounded_by_overall_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Arc::new(HealthApp::new(
            "/healthz".to_owned(),
            Duration::from_millis(120),
            MAX_CONCURRENT_PROBES,
        ));
        let (_tx, rx) = tokio::sync::watch::channel(false);

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let l4: pingora_core::protocols::Stream = Box::new(L4Stream::from(stream));
            app.process_new(l4, &rx).await
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let trickle = tokio::spawn(async move {
            for b in b"GET /healthz HTTP/1.1\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n" {
                if client.write_all(&[*b]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        let reused = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("slowloris connection must be cut off by overall wall-clock timeout")
            .unwrap();
        assert!(reused.is_none());
        trickle.abort();
    }

    #[tokio::test]
    async fn concurrency_cap_drops_excess_probes_silently() {
        let app = Arc::new(HealthApp::new("/healthz".to_owned(), IO_TIMEOUT, 1));
        // Hold the sole permit to simulate a saturated listener.
        let _held = app.in_flight.acquire().await.unwrap();

        let written = Arc::new(Mutex::new(Vec::new()));
        let socket = MemSocket {
            request: b"GET /healthz HTTP/1.1\r\nHost: proxy\r\n\r\n".to_vec(),
            read_pos: 0,
            written: written.clone(),
        };
        let stream: pingora_core::protocols::Stream =
            Box::new(L4Stream::from(VirtualSocketStream::new(Box::new(socket))));
        let (_tx, rx) = tokio::sync::watch::channel(false);

        let capture = EventCapture::default();
        let subscriber = tracing_subscriber::registry().with(capture.clone());
        let reused = app
            .process_new(stream, &rx)
            .with_subscriber(subscriber)
            .await
            .is_some();

        assert!(!reused);
        assert!(written.lock().unwrap().is_empty());
        assert!(capture.info_and_above().is_empty());
    }

    #[tokio::test]
    async fn end_to_end_tcp_health_service_answers_over_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Arc::new(HealthApp::new(
            "/healthz".to_owned(),
            IO_TIMEOUT,
            MAX_CONCURRENT_PROBES,
        ));
        let (_tx, rx) = tokio::sync::watch::channel(false);

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let l4: pingora_core::protocols::Stream = Box::new(L4Stream::from(stream));
            app.process_new(l4, &rx).await
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert!(server.await.unwrap().is_none());

        let resp = String::from_utf8(resp).unwrap();
        let (head, body) = split_response(&resp);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert_eq!(body, "ok\n");
    }
}
