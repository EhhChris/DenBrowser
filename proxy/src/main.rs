use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use clap::Parser;
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::protocols::http::v2::server::{H2Options, default_h2_options};
use pingora_core::protocols::Digest;
use pingora_core::server::configuration::ServerConf;
use pingora_core::server::Server;
use pingora_core::services::listening::Service;
use pingora_core::tls::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::Result;
use pingora_http::RequestHeader;
use openssl::hash::{Hasher, MessageDigest};
use pingora_proxy::{http_proxy_service, HttpProxy, ProxyHttp, Session};
use tracing::{error, info, warn};

mod attest;
mod audit;
mod config;
mod health;
mod kem;
mod listener_tls;
mod logging;
mod machine;
mod mtls;
mod passthrough;
mod ratelimit;
#[cfg(test)]
mod test_support;
mod tls_key;
mod upstream_tls;
use attest::{AttestInputs, BodyBinding, Verifier};
use audit::{Reason, RequestAudit};
use config::Config;
use health::HealthEndpoint;
use machine::{MachineError, MachineIdentity};
use mtls::ClientCert;
use passthrough::BypassPolicy;
use ratelimit::RateLimiter;
use upstream_tls::UpstreamTls;

/// Maximum bytes of a *bound* (hash-verified) request body.
///
/// A bound body is buffered and hashed in `request_filter` *before* the upstream
/// is ever contacted, so the backend never sees an unverified byte.  To forward
/// the body afterwards we rely on pingora's request retry buffer, which natively
/// replays it to the upstream — and that buffer is a `FixedBuffer` hardcoded to
/// `BODY_BUF_LIMIT` (64 KiB).  Past its capacity it marks itself truncated and,
/// since pingora 0.9.0, drops what it had buffered, so nothing can be replayed.
/// So the bound path is capped at exactly that limit: a bound request whose body
/// exceeds it is rejected with 413.  The browser is expected to send anything larger as
/// an *unbound* upload (see `BodyBinding::Unbound`), which streams straight
/// through with no size cap and no per-body hash.
/// TODO: Revisit this... inspection before streaming should be possible per: https://github.com/cloudflare/pingora/issues/67
/// Likely to do with how we're holding back headers before streaming as well though.
const BOUND_BODY_MAX: usize = 64 * 1024;

/// How much upload data a browser may send over HTTP/2 before it waits for the
/// proxy, both per upload and per connection.
///
/// The default of 64 KiB makes uploads slow on high-latency links.  The browser's
/// side is `network.tcp.sendbuffer` in config/mozilla.cfg, which leaves the size
/// to the operating system.
const H2_WINDOW: u32 = 8 * 1024 * 1024;

const UPSTREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(120);

fn h2_options() -> H2Options {
    let mut options = default_h2_options();
    options
        .initial_window_size(H2_WINDOW)
        .initial_connection_window_size(H2_WINDOW);
    options
}

/// The proxy service, with `h2_options` applied to the connections it accepts.
fn proxy_service(
    conf: &Arc<ServerConf>,
    proxy: DenBrowserProxy,
) -> Service<HttpProxy<DenBrowserProxy>> {
    let mut svc = http_proxy_service(conf, proxy);
    svc.app_logic_mut()
        .expect("a new service has its app")
        .h2_options = Some(h2_options());
    svc
}

/// Request header carrying the workstation's machine certificate, base64 DER.
///
/// Named once so the read in `request_filter` and the strip in
/// `upstream_request_filter` cannot drift — a strip that misses its header
/// leaks the certificate to the backend.
const MACHINE_CERT_HEADER: &str = "x-denbrowser-machine-cert";

/// The attestation headers, named once for the same reason.
const TS_HEADER: &str = "x-denbrowser-ts";
const NONCE_HEADER: &str = "x-denbrowser-nonce";
const TOKEN_HEADER: &str = "x-denbrowser-token";
const ATTESTATION_HEADERS: [&str; 3] = [TS_HEADER, NONCE_HEADER, TOKEN_HEADER];

/// Appears in the audit log as `upstream error: UpstreamTlsProfile`.
const UPSTREAM_TLS_PROFILE_ERROR: pingora_core::ErrorType =
    pingora_core::ErrorType::Custom("UpstreamTlsProfile");

#[derive(Parser, Debug)]
#[command(about = "DenBrowser attestation proxy — verifies attestation tokens, strips headers, forwards")]
struct Args {
    /// DEV ONLY: skip TLS certificate and hostname verification of the
    /// upstream, allowing self-signed local upstreams.  Never enable in
    /// production — it removes the guarantee that the proxy is talking to the
    /// intended upstream and not a MITM.
    #[arg(long, env = "DENBROWSER_INSECURE_UPSTREAM", default_value_t = false)]
    insecure_upstream: bool,

    /// Path to the operational TOML config file (listener, upstream, TLS,
    /// health endpoint, attestation, rate limiting, mTLS, and proxy bypass).
    /// Required: the proxy loads this file on startup and exits if it cannot
    /// be read or parsed. Defaults to `proxy.toml` in the working directory.
    #[arg(long, env = "DENBROWSER_CONFIG", default_value = "proxy.toml")]
    config: String,
}

struct DenBrowserProxy {
    verifier: Arc<Verifier>,
    upstream_host: String,
    upstream_port: u16,
    upstream_tls: UpstreamTls,
    /// `None` when rate limiting is disabled (no config or `enabled = false`).
    rate_limiter: Option<RateLimiter>,
    /// Attestation-bypass policy (source-IP ranges + subject allowlist); `None`
    /// when bypass is disabled.  The client certificate it matches against is
    /// verified by baseline mTLS at the TLS layer and read here from the digest.
    bypass: Option<BypassPolicy>,
    /// Machine-identity verifier (workstation certificate + hostname); `None`
    /// when `[machine_identity]` is disabled.
    machine: Option<MachineIdentity>,
}

impl DenBrowserProxy {
    fn new(
        verifier: Verifier,
        upstream: &str,
        upstream_tls: UpstreamTls,
        rate_limiter: Option<RateLimiter>,
        bypass: Option<BypassPolicy>,
        machine: Option<MachineIdentity>,
    ) -> anyhow::Result<Self> {
        let (raw_host, port_str) = upstream
            .rsplit_once(':')
            .ok_or_else(|| anyhow::anyhow!("upstream must be host:port, got {upstream:?}"))?;
        let host = if let Some(inner) = raw_host.strip_prefix('[') {
            inner
                .strip_suffix(']')
                .ok_or_else(|| anyhow::anyhow!("unmatched '[' in upstream host {upstream:?}"))?
        } else if raw_host.contains('[') || raw_host.contains(']') {
            anyhow::bail!("malformed brackets in upstream host {upstream:?}");
        } else {
            raw_host
        };
        if host.is_empty() {
            anyhow::bail!("upstream host is empty in {upstream:?}");
        }
        upstream_tls.check_host(host)?;
        let port: u16 = port_str.parse()?;
        Ok(Self {
            verifier: Arc::new(verifier),
            upstream_host: host.to_owned(),
            upstream_port: port,
            upstream_tls,
            rate_limiter,
            bypass,
            machine,
        })
    }
}

#[async_trait]
impl ProxyHttp for DenBrowserProxy {
    // The audit record for this request.  No other per-request state is
    // needed: bound bodies are verified and captured in `request_filter`, and
    // pingora forwards them; unbound bodies stream through untouched.
    type CTX = RequestAudit;

    fn new_ctx(&self) -> Self::CTX {
        RequestAudit::new(self.machine.is_some())
    }

    /// The single upstream, over TLS.  Under `cnsa2` and `cnsa1` it speaks
    /// HTTP/1.1; under `legacy`, HTTP/2 if the upstream has it.
    ///
    /// Beyond the protocol preference, `idle_timeout`, `write_timeout`, and what
    /// `UpstreamTls::apply` installs (the upstream trust settings, the
    /// key-establishment groups of the TLS profile and, when configured, this
    /// proxy's client certificate), `PeerOptions` are left at pingora's
    /// defaults.  Two of those
    /// defaults changed in pingora 0.9.0 and were accepted deliberately:
    ///
    /// * `http_upstream_request_policy` strips hop-by-hop headers (`Connection`,
    ///   `TE`, `Keep-Alive`, `Upgrade`, …) and any header the client nominated
    ///   in `Connection:` before the request reaches `upstream_request_filter`,
    ///   and answers 400 to a `Connection` header that nominates a protected
    ///   name (`Host`, `X-Forwarded-*`), a non-token, or ten or more names.
    ///   That refusal comes *after* `request_filter` has accepted the request
    ///   and committed its nonce, so its audit record is the `forward` failing
    ///   with `request_malformed`; browsers never send such headers.  The
    ///   attestation headers are end-to-end headers this policy never touches —
    ///   `upstream_request_filter` below remains what strips them.
    /// * `error_while_proxy` (overridden below, with this rule kept) never retries a
    ///   request whose method is not idempotent: a POST that fails on a reused upstream
    ///   connection is answered 502 instead of being replayed from the retry
    ///   buffer.  A transparent replay could deliver a side-effecting request to
    ///   the backend twice, and the browser mints a fresh token per request, so
    ///   a user-level retry is never a nonce replay.  GET and the other
    ///   idempotent methods are still retried once on a fresh connection.
    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let addr = tokio::net::lookup_host((self.upstream_host.as_str(), self.upstream_port))
            .await
            .map_err(|e| {
                pingora_core::Error::because(
                    pingora_core::ErrorType::ConnectNoRoute,
                    format!(
                        "upstream DNS lookup failed for {}:{}",
                        self.upstream_host, self.upstream_port
                    ),
                    e,
                )
                .into_up()
            })?
            .next()
            .ok_or_else(|| {
                pingora_core::Error::explain(
                    pingora_core::ErrorType::ConnectNoRoute,
                    format!(
                        "upstream DNS returned no addresses for {}:{}",
                        self.upstream_host, self.upstream_port
                    ),
                )
                .into_up()
            })?;
        let mut peer = HttpPeer::new(addr, true, self.upstream_host.clone());
        // Every profile but `legacy` can reject a connection after its handshake.
        // Pingora 0.9.1 puts a rejected HTTP/2 connection back in its pool but
        // closes a rejected HTTP/1.1 one.
        if self.upstream_tls.profile() == config::UpstreamTlsProfile::Legacy {
            peer.options.set_http_version(2, 1);
        } else {
            peer.options.set_http_version(1, 1);
        }
        peer.options.idle_timeout = Some(Duration::from_secs(60));
        peer.options.write_timeout = Some(UPSTREAM_WRITE_TIMEOUT);
        self.upstream_tls.apply(&mut peer);
        Ok(Box::new(peer))
    }

    /// Verify the request completely — headers (phase 1) *and* body (phase 2) —
    /// before the upstream is ever contacted.  Any failure answers the client
    /// here and returns `Ok(true)`, so pingora never opens the upstream
    /// connection: the backend only ever sees requests that passed every check
    /// and needs no awareness of attestation at all.
    ///
    /// Bound requests: the whole body is buffered (into pingora's retry buffer)
    /// and hashed here, then verified, all before `upstream_peer`.  Once
    /// verification passes, pingora replays the retry-buffered body to the
    /// upstream on its own (on the first attempt only for a POST — see
    /// `upstream_peer`) — so there is no `request_body_filter` to override and
    /// no second copy of the body to carry.  The body is capped at
    /// `BOUND_BODY_MAX` (the retry buffer's own limit); larger bound bodies are
    /// rejected with 413.
    ///
    /// Unbound (large-upload) requests: the token carries no body hash, so there
    /// is nothing to verify or buffer.  We commit the nonce here and return
    /// without reading the body, letting pingora stream it straight to the
    /// upstream (memory bounded by `H2_WINDOW`, no size cap).  Origin, replay,
    /// timestamp, and method/host/path binding are still fully verified before
    /// the upstream is contacted; only per-body integrity is intentionally
    /// skipped for these uploads.
    ///
    /// Every exit records its decision in `ctx`; `logging` writes the audit line.
    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        // Origin IP, keyed on by both rate limiting and bypass.  Owned copy so
        // the immutable borrow of `session` ends before any `respond_error`.
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|s| s.ip());

        // Read once and recorded before any check can refuse the request.  The
        // host is port-stripped: the form the token binds and the rate-limit
        // globs match.
        let (host, machine_present) = {
            let req = session.req_header();
            let host = request_host(req);
            ctx.request(req.method.as_str(), host.as_deref());
            ctx.attestation_headers(
                header_str(&req.headers, TS_HEADER).as_deref(),
                header_str(&req.headers, NONCE_HEADER).as_deref(),
            );
            let machine_present = req.headers.contains_key(MACHINE_CERT_HEADER);
            if let Some(cert) = header_str(&req.headers, MACHINE_CERT_HEADER) {
                ctx.machine_cert_presented(cert);
            }
            (host, machine_present)
        };

        // Rate limiting runs *before* attestation so a flood from one IP is shed
        // cheaply here — it never reaches the crypto path or the upstream.  The
        // counter is keyed on the origin IP and the rule glob is matched against
        // `host + path`, so per-URL-pattern limits work even on requests that
        // would later fail attestation.  The path is used for matching only and
        // is never logged.
        // Enforce only when we have an IP to key on (always true for a TCP/TLS
        // client); otherwise fail open rather than throttle blindly.
        if let Some(limiter) = &self.rate_limiter
            && let Some(ip) = client_ip
        {
            let target = {
                let path = session
                    .req_header()
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/");
                let rl_host = host
                    .as_deref()
                    .unwrap_or_default()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                format!("{rl_host}{path}")
            };
            if !limiter.admit(&ip, &target) {
                ctx.reject(Reason::RateLimited, "request rate limit exceeded");
                let _ = session.respond_error(429).await;
                return Ok(true);
            }
        }

        // Attestation bypass: a request is forwarded straight upstream (skipping
        // all attestation) only if BOTH halves of the policy pass — its source IP
        // is in range AND the mTLS-verified client certificate's subject is on the
        // allowlist (the cert itself was already verified against the mTLS CA at
        // the handshake and recorded in the digest as a `ClientCert`).  Any miss
        // falls through to normal attestation, so bypass never weakens the path.
        if let Some(policy) = &self.bypass
            && let Some(ip) = client_ip
            && let Some(cert) = client_cert(session)
            && let Some(subject) = policy.authorizes(&ip, cert)
        {
            ctx.bypass(subject);
            return Ok(false);
        }

        let req = session.req_header();
        let ts = header_str(&req.headers, TS_HEADER);
        let nonce = header_str(&req.headers, NONCE_HEADER);
        let token = header_str(&req.headers, TOKEN_HEADER);

        // No DenBrowser headers at all is likely another browser (low risk);
        // a partial set is a client getting the protocol wrong.
        let (ts, nonce, token, host) = match (ts, nonce, token, host) {
            (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
            (_, _, _, host) => {
                let sent = ATTESTATION_HEADERS
                    .iter()
                    .filter(|h| req.headers.contains_key(**h))
                    .count();
                if sent == 0 && !machine_present {
                    ctx.reject(
                        Reason::NoAttestationHeaders,
                        "no DenBrowser attestation headers — not DenBrowser, or a \
                         DenBrowser not configured for this proxy",
                    );
                } else {
                    ctx.reject(
                        Reason::IncompleteAttestationHeaders,
                        describe_incomplete(&req.headers, host.is_some(), machine_present),
                    );
                }
                let _ = session.respond_error(403).await;
                return Ok(true);
            }
        };

        // Machine-identity preflight.  A required missing header is as cheap to
        // reject as a missing attestation header, but defer chain crypto and
        // DNS until the attestation token has passed.  This prevents a copied
        // public machine certificate from making bogus attestation traffic
        // consume the more expensive machine path.  (The audit record may still
        // parse a presented certificate for its DN, which is cheap.)
        if let Some(verifier) = &self.machine
            && !machine_present
        {
            // Absent.  Rejected unless the operator is mid-rollout and has
            // deliberately relaxed `required`.
            if verifier.required() {
                ctx.machine_rejected(&MachineError::Missing);
                let _ = session.respond_error(403).await;
                return Ok(true);
            }
            ctx.machine_absent();
        }

        let method = req.method.as_str().to_owned();
        let path = req
            .uri
            .path_and_query()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());

        // Phase 1 — every attestation field except the body hash.
        let p1 = {
            let inputs = AttestInputs {
                ts: &ts,
                nonce_b64: &nonce,
                token_b64: &token,
                host: &host,
                method: &method,
                path: &path,
            };
            match self.verifier.verify_headers(&inputs, client_ip) {
                Ok(p1) => p1,
                Err(e) => {
                    ctx.reject(e.reason(), e.to_string());
                    let _ = session.respond_error(403).await;
                    return Ok(true);
                }
            }
        };
        ctx.token_verified((&p1.body_binding).into(), p1.key.into());

        // Machine identity: which workstation this came from.  Attestation has
        // now passed, but no request body has been read and no upstream has been
        // contacted.  A machine failure therefore still fails closed without
        // paying the body-buffering cost, while malformed attestation never
        // reaches certificate chain verification or DNS.
        //
        // The verified identity is carried into the audit record; it grants
        // nothing on its own.  See `machine` for what this does and does not
        // prove.
        if let Some(verifier) = &self.machine
            && machine_present
        {
            let verified = match ctx.presented_machine_cert() {
                Some(cert_b64) => verifier.verify(cert_b64, client_ip).await,
                // Present but not visible ASCII, so not base64.
                None => Err(MachineError::NotBase64),
            };
            match verified {
                Ok(machine) => ctx.machine_verified(machine),
                Err(e) => {
                    ctx.machine_rejected(&e);
                    let _ = session.respond_error(403).await;
                    return Ok(true);
                }
            }
        }

        // Unbound upload: no body hash to verify.  Commit the nonce now (there is
        // no phase 2 to defer it to) and return without draining the body so
        // pingora streams it straight to the upstream.
        if matches!(p1.body_binding, BodyBinding::Unbound) {
            if let Err(e) = self.verifier.commit_nonce(&p1) {
                ctx.reject(e.reason(), e.to_string());
                let _ = session.respond_error(403).await;
                return Ok(true);
            }
            ctx.forward();
            return Ok(false);
        }

        // Phase 2 — buffer and hash the entire body, then verify it.  Enabling
        // retry buffering *before* the first read captures the body into
        // pingora's retry buffer; reading it here (before `upstream_peer`) drains
        // the downstream stream, and pingora replays the retry buffer to the
        // upstream once we return `Ok(false)`.
        session.enable_retry_buffering();
        let mut hasher = match Hasher::new(MessageDigest::sha384()) {
            Ok(h) => h,
            Err(e) => {
                error!("failed to initialize SHA-384 hasher: {e}");
                ctx.reject(Reason::InternalError, "failed to initialize body hasher");
                let _ = session.respond_error(500).await;
                return Ok(true);
            }
        };
        let mut total = 0usize;
        loop {
            match session.read_request_body().await {
                Ok(Some(chunk)) => {
                    total += chunk.len();
                    if total > BOUND_BODY_MAX {
                        ctx.reject(
                            Reason::BodyTooLarge,
                            format!(
                                "bound body exceeds {BOUND_BODY_MAX} bytes \
                                 (must be sent as an unbound upload)"
                            ),
                        );
                        let _ = session.respond_error(413).await;
                        return Ok(true);
                    }
                    if let Err(e) = hasher.update(&chunk) {
                        error!("failed to update SHA-384 hasher: {e}");
                        ctx.reject(Reason::InternalError, "failed to hash request body");
                        let _ = session.respond_error(500).await;
                        return Ok(true);
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    // The error type only: its context is free-form.
                    ctx.reject(
                        Reason::BodyReadFailed,
                        format!("could not read request body: {}", e.etype().as_str()),
                    );
                    let _ = session.respond_error(400).await;
                    return Ok(true);
                }
            }
        }

        let digest = match hasher.finish() {
            Ok(d) => d,
            Err(e) => {
                error!("failed to finalize SHA-384 hasher: {e}");
                ctx.reject(Reason::InternalError, "failed to finalize body hash");
                let _ = session.respond_error(500).await;
                return Ok(true);
            }
        };
        let actual: [u8; attest::BODY_HASH_LEN] = match digest.as_ref().try_into() {
            Ok(bytes) => bytes,
            Err(_) => {
                error!("unexpected SHA-384 digest length: {}", digest.len());
                ctx.reject(Reason::InternalError, "unexpected body hash length");
                let _ = session.respond_error(500).await;
                return Ok(true);
            }
        };
        if let Err(e) = self.verifier.verify_body_and_commit(&p1, &actual) {
            ctx.reject(e.reason(), e.to_string());
            let _ = session.respond_error(403).await;
            return Ok(true);
        }

        // Fully verified.  Pingora's retry buffer holds the body and replays it
        // to the upstream on its own.
        ctx.forward();
        Ok(false)
    }

    /// Check `[proxy].upstream_tls_profile` on every connection, new or reused,
    /// before any of the request is sent.  An error closes the connection and
    /// the client gets a 502.
    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        _reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        digest: Option<&Digest>,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        let tls = digest.and_then(|d| d.ssl_digest.as_deref());
        self.upstream_tls.check(tls).map_err(|why| {
            // The audit record keeps only the error type, so log the details here.
            warn!("{why} — the request was not sent");
            pingora_core::Error::explain(UPSTREAM_TLS_PROFILE_ERROR, why).into_up()
        })
    }

    /// Pingora's default, with one more case that is retried.
    ///
    /// An upstream can close an idle connection just as the proxy reuses it.  Pingora
    /// then sends an idempotent request again on another connection, unless the read
    /// failed with a TLS error.  Since OpenSSL 4, it does when the upstream closes
    /// without a `close_notify`, so that is treated like any other closed connection
    /// as long as the client hasn't been sent any of a response.  A client that goes
    /// away must not lead to a retry: the upstream already has its request.
    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<pingora_core::Error>,
        _ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<pingora_core::Error> {
        let mut e = e.more_context(format!("Peer: {peer}"));
        if upstream_tls::closed_without_notify(&e) && session.response_written().is_none() {
            e.retry = pingora_core::RetryType::ReusedOnly;
        }
        if !session.req_header().method.is_idempotent() || session.as_ref().retry_buffer_truncated()
        {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        e
    }

    /// Strip attestation headers from the request forwarded upstream.
    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        for header in ATTESTATION_HEADERS {
            upstream_request.remove_header(header);
        }
        upstream_request.remove_header(MACHINE_CERT_HEADER);
        Ok(())
    }

    /// Count response body bytes for the audit record.
    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        if let Some(chunk) = body {
            ctx.response_body(chunk.len());
        }
        Ok(None)
    }

    /// Write the request's audit record.  pingora calls this exactly once per
    /// request, including after a `request_filter` response or a fatal error.
    async fn logging(
        &self,
        session: &mut Session,
        e: Option<&pingora_core::Error>,
        ctx: &mut Self::CTX,
    ) {
        let conn = audit::Connection {
            proxy: session.server_addr().and_then(|a| a.as_inet()).copied(),
            client: session.client_addr().and_then(|a| a.as_inet()).copied(),
            tls_client_subject: client_cert(session).map(|c| c.subject_dn.clone()),
            status_code: session.response_written().map(|r| r.status.as_u16()),
            request_body_bytes: session.body_bytes_read(),
            response_body_bytes: ctx.response_body_bytes(),
        };
        ctx.finish(&conn, e.map(audit::classify_proxy_error));
    }

    /// The request description pingora appends to its own error lines.  Must
    /// not include the path or query (pingora's default does).
    fn request_summary(&self, session: &Session, _ctx: &Self::CTX) -> String {
        let req = session.req_header();
        let host = request_host(req);
        format!("{} {}", req.method, host.as_deref().unwrap_or("-"))
    }
}

fn header_str(headers: &http::HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(|s| s.to_owned())
}

/// The host the browser bound into its token, with any `:port` removed.
///
/// Over HTTP/1.1 that is the `Host` header.  Over HTTP/2 the browser sends the
/// `:authority` pseudo-header and no `Host` at all; pingora surfaces it as the
/// request URI's authority.  Both come from the same URL on the browser side
/// (patch 006 signs the URL's host), so the token's `host` field matches
/// whichever protocol was negotiated.  pingora refuses a request that carries
/// both with different values before `request_filter` runs, so taking `Host`
/// first is safe.
fn request_host(req: &RequestHeader) -> Option<String> {
    let authority = header_str(&req.headers, "host")
        .or_else(|| req.uri.authority().map(|a| a.as_str().to_owned()))?;
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let rest = &authority[end + 1..];
        if !rest.is_empty() && !rest.starts_with(':') {
            return None;
        }
        return Some(authority[..=end].to_owned());
    }
    if authority.contains('[') || authority.contains(']') {
        return None;
    }
    Some(authority.split(':').next().unwrap_or(&authority).to_owned())
}

/// Say what is wrong with a partial set of DenBrowser headers, for the audit
/// message.  Names headers only, never their values.
fn describe_incomplete(headers: &http::HeaderMap, has_host: bool, machine_present: bool) -> String {
    if machine_present && !ATTESTATION_HEADERS.iter().any(|h| headers.contains_key(*h)) {
        return "machine certificate sent without any attestation headers".to_owned();
    }
    let unusable: Vec<&str> = ATTESTATION_HEADERS
        .into_iter()
        .filter(|h| header_str(headers, h).is_none())
        .collect();
    let mut problems = Vec::new();
    if !unusable.is_empty() {
        problems.push(format!("missing or unreadable: {}", unusable.join(", ")));
    }
    if !has_host {
        problems.push("no Host header or :authority".to_owned());
    }
    format!("incomplete attestation headers ({})", problems.join("; "))
}

/// Read the mTLS client identity the TLS layer recorded on this connection's
/// digest (see `mtls::Recorder`).  `None` means mTLS is disabled or the peer
/// presented no certificate — with baseline mTLS enforced at the handshake, a
/// present value is an already-verified identity.
fn client_cert(session: &Session) -> Option<&ClientCert> {
    session
        .digest()?
        .ssl_digest
        .as_ref()?
        .extension
        .get::<ClientCert>()
}

/// Abort startup with a logged reason.
///
/// Startup failures used to `panic!`, which produced a backtrace-shaped message
/// on stderr and nothing in the log file.  Routing them through `error!` puts
/// them in the audit trail alongside everything else.  `process::exit` skips the
/// appender's flush-on-drop, but the stderr mirror is on by default, so the
/// message reaches the operator either way.
fn fatal(msg: impl std::fmt::Display) -> ! {
    error!("{msg}");
    std::process::exit(1);
}

fn main() {
    let args = Args::parse();

    // The config file is mandatory — fail loudly rather than fall back to
    // silent defaults, so a missing or unreadable config never starts a proxy
    // with unintended (e.g. mTLS-disabled) settings.  It is loaded first
    // because it carries the attestation private key path, and because it also
    // carries the logging settings: this one failure genuinely predates the
    // logger, so it reports itself on stderr rather than through `fatal`.
    let mut config = Config::load(&args.config).unwrap_or_else(|e| {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    });

    // Logging comes up next so every check below is recorded.  The guard owns
    // the background file-writer thread and must stay alive for the life of the
    // process; see `logging`'s module docs for why that is not quite the same
    // as being dropped cleanly.
    let _log_guard = logging::init(&config.logging).unwrap_or_else(|e| {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    });

    config
        .proxy
        .validate()
        .unwrap_or_else(|e| fatal(format!("invalid proxy config: {e}")));

    let health = HealthEndpoint::from_config(&config.health, &config.proxy.listen)
        .unwrap_or_else(|e| fatal(format!("invalid health config: {e}")));
    if health.is_none() {
        info!("health endpoint disabled");
    }

    // The listener's private key, read and — when encrypted — decrypted once
    // here (see `tls_key`).  It is loaded this early because it is also the key
    // of the client certificate `upstream_present_tls_cert` presents upstream.
    let listener_key = tls_key::load(&config.proxy).unwrap_or_else(|e| fatal(e));
    listener_tls::check_key(&listener_key, &config.proxy.tls_signature_algorithms)
        .unwrap_or_else(|e| fatal(e));
    config.proxy.tls_key_passphrase = config::Secret::default();

    let upstream_tls =
        UpstreamTls::from_config(&config.proxy, &listener_key, args.insecure_upstream)
            .unwrap_or_else(|e| fatal(e));
    if !config.proxy.upstream_ca.is_empty() {
        info!(
            "upstream CA bundle loaded from {}",
            config.proxy.upstream_ca
        );
    }
    if config.proxy.upstream_present_tls_cert {
        info!(
            "upstream client certificate enabled — presenting {} to the upstream",
            config.proxy.tls_cert
        );
    }
    // Anything weaker than the default gets a warning at every start.
    match upstream_tls.profile() {
        config::UpstreamTlsProfile::Cnsa2 => {
            info!("upstream TLS profile cnsa2 — TLS 1.3, AES-256-GCM, ML-KEM-1024")
        }
        config::UpstreamTlsProfile::Cnsa1 => warn!(
            "upstream TLS profile cnsa1 ([proxy].upstream_tls_profile) — an upstream without \
             ML-KEM-1024 is accepted with ECDH on P-384, which a quantum computer could break"
        ),
        config::UpstreamTlsProfile::Legacy => warn!(
            "upstream TLS profile legacy ([proxy].upstream_tls_profile) — the upstream connection \
             is held to no CNSA requirement: any protocol version, cipher suite and group \
             pingora offers is accepted"
        ),
    }
    // Said at every start, like --insecure-upstream below: the upstream is no
    // longer told apart from another holder of a certificate from the same CA.
    // Under --insecure-upstream that warning already covers this one.
    if config.proxy.upstream_skip_hostname_verification && !args.insecure_upstream {
        if config.proxy.upstream_ca.is_empty() {
            warn!(
                "upstream hostname verification disabled \
                 ([proxy].upstream_skip_hostname_verification) with the system trust store — \
                 a certificate from any public CA is accepted as the upstream; set \
                 [proxy].upstream_ca to the upstream's private CA"
            );
        } else {
            warn!(
                "upstream hostname verification disabled \
                 ([proxy].upstream_skip_hostname_verification) — any server certificate \
                 issued under [proxy].upstream_ca is accepted as the upstream"
            );
        }
    }

    // Attestation key: required, and validated here so a proxy that could
    // never decrypt a token refuses to start instead of 403-ing every request.
    let verifier = Verifier::from_config(&config.attestation).unwrap_or_else(|e| fatal(e));
    info!(
        "attestation key loaded from {}",
        config.attestation.private_key
    );
    if !config.attestation.previous_private_key.trim().is_empty() {
        info!(
            "previous attestation key loaded from {}",
            config.attestation.previous_private_key
        );
    }

    if args.insecure_upstream {
        warn!(
            "INSECURE: upstream TLS verification disabled (--insecure-upstream) — \
             for local testing only, never production"
        );
    }
    let rate_limiter = RateLimiter::from_config(&config.rate_limiting)
        .unwrap_or_else(|e| fatal(format!("invalid rate_limiting config: {e}")));
    match &rate_limiter {
        Some(_) => info!("rate limiting enabled"),
        None => info!("rate limiting disabled"),
    }

    // Baseline mTLS: when enabled, every client must present a certificate
    // chaining to the configured CA (enforced at the TLS handshake below).
    let mtls = mtls::Mtls::from_config(&config.mtls)
        .unwrap_or_else(|e| fatal(format!("invalid mtls config: {e}")));
    match &mtls {
        Some(_) => info!("mTLS enabled — client certificates required"),
        None => info!("mTLS disabled"),
    }

    // Machine identity: a separate CA and a per-request header naming the
    // workstation.  Independent of mTLS — it identifies the *machine*, where
    // mTLS identifies the *user* — so it is not gated on mTLS being enabled.
    let machine = MachineIdentity::from_config(&config.machine_identity)
        .unwrap_or_else(|e| fatal(format!("invalid machine_identity config: {e}")));
    match &machine {
        Some(m) if m.required() => {
            info!("machine identity enabled — machine certificates required")
        }
        Some(_) => info!("machine identity enabled — machine certificates verified when present"),
        None => info!("machine identity disabled"),
    }

    // The two client-identity CAs must be distinct.  The browser tells the user
    // certificate apart from the machine certificate by its issuer — that is
    // what the CertificateRequest CA list below relies on — and the proxy tells
    // the two layers apart the same way.  A shared CA would make client-cert
    // selection a coin flip and let a machine certificate satisfy mTLS (or vice
    // versa), so refuse to start rather than fail intermittently in the field.
    if let (Some(m), Some(mi)) = (&mtls, &machine) {
        for user_ca in m.ca_certs() {
            for machine_ca in mi.ca_certs() {
                if user_ca.subject_name().try_cmp(machine_ca.subject_name()).ok()
                    == Some(std::cmp::Ordering::Equal)
                    && user_ca
                        .public_key()
                        .and_then(|a| machine_ca.public_key().map(|b| a.public_eq(&b)))
                        .unwrap_or(false)
                {
                    fatal(
                        "[mtls].client_ca and [machine_identity].machine_ca share a certificate — \
                         the user and machine identities must be issued by different CAs so they \
                         can be told apart",
                    );
                }
            }
        }
    }

    // Attestation bypass builds on baseline mTLS and matches the mTLS-verified
    // identity against a subject allowlist plus a source-IP range.
    let bypass = passthrough::from_config(&config.proxy_bypass, mtls.is_some())
        .unwrap_or_else(|e| fatal(format!("invalid proxy_bypass config: {e}")));
    match &bypass {
        Some(_) => info!("attestation bypass enabled"),
        None => info!("attestation bypass disabled"),
    }

    let proxy = DenBrowserProxy::new(
        verifier,
        &config.proxy.upstream,
        upstream_tls,
        rate_limiter,
        bypass,
        machine,
    )
    .unwrap_or_else(|e| fatal(e));

    // The default leaves pingora's `daemon` flag false.  Keep it that way: the log
    // appender's writer thread would not survive a fork (see `logging`).
    let mut server = Server::new_with_opt_and_conf(
        None,
        ServerConf {
            threads: config.proxy.threads,
            ..ServerConf::default()
        },
    );
    server.bootstrap();

    let mut svc = proxy_service(&server.configuration, proxy);

    // TLS-only listener.  Browsers verify the SPKI of `tls_cert` matches
    // a pin baked into the build (the proxy table in DenBrowserAttest.cpp),
    // so a local sniffer on this machine sees ciphertext and a captured
    // attestation token cannot be replayed from outside this TLS channel.
    //
    // The listener offers HTTP/2 with HTTP/1.1 fallback (ALPN "h2, http/1.1").
    // The two legs negotiate independently and pingora translates between them.
    // Everything `request_filter` checks is protocol-agnostic apart from where
    // the host lives (`request_host`); the 64 KiB retry buffer applies to both.
    // Over HTTP/2 an error resets only its stream; over HTTP/1.1 it closes the
    // connection.
    //
    // The key was read and, when encrypted, decrypted above (see `tls_key`); it
    // is installed as a key rather than a path because OpenSSL's path-based
    // loader has no way to be given a passphrase.
    // `listener_tls::apply` below replaces the preset's versions, ciphers and groups.
    let mut tls = match &mtls {
        Some(m) => TlsSettings::with_callbacks(m.tls_callbacks())
            .unwrap_or_else(|e| fatal(format!("TLS callback setup failed: {e}"))),
        None => SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
            .map(TlsSettings::from)
            .unwrap_or_else(|e| fatal(format!("TLS acceptor setup failed: {e}"))),
    };
    tls.set_certificate_chain_file(&config.proxy.tls_cert)
        .unwrap_or_else(|e| {
            fatal(format!("TLS cert load failed ({}): {e}", config.proxy.tls_cert))
        });
    // Installed after the certificate, so OpenSSL checks the two belong
    // together; the explicit check also catches a key of a different type,
    // which OpenSSL would otherwise accept and leave the listener failing every
    // handshake.
    tls.set_private_key(&listener_key)
        .and_then(|()| tls.check_private_key())
        .unwrap_or_else(|e| {
            fatal(format!(
                "TLS key load failed ({}): {e} — is it the private key for {}?",
                config.proxy.tls_key, config.proxy.tls_cert
            ))
        });
    // mTLS on: hard-require a client cert — request one AND fail the handshake
    // if it is absent or does not chain to the configured CA.  A client without
    // a valid certificate never reaches the request path.  mTLS off: no client
    // certificate is requested.
    if let Some(m) = &mtls {
        tls.set_ca_file(m.ca_path())
            .unwrap_or_else(|e| fatal(format!("mTLS CA load failed ({}): {e}", m.ca_path())));
        // Advertise the acceptable issuer(s) in the CertificateRequest.  The
        // call above populates only the *verification* store
        // (SSL_CTX_load_verify_locations) and leaves `certificate_authorities`
        // empty, which tells the client "any certificate will do".  A browser
        // whose store holds more than one client certificate then either
        // prompts with a picker or offers the wrong one — and the wrong one
        // fails the verification below, surfacing as a bare TLS error with no
        // diagnostic.  Naming the CA lets the client filter to one identity.
        for ca in m.ca_certs() {
            tls.add_client_ca(ca)
                .unwrap_or_else(|e| fatal(format!("mTLS client CA list setup failed: {e}")));
        }
        tls.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    }
    // Last, so nothing above can override it.
    listener_tls::apply(&mut tls, &config.proxy.tls_signature_algorithms)
        .unwrap_or_else(|e| fatal(e));
    if !config.proxy.tls_signature_algorithms.trim().is_empty() {
        warn!(
            "listener signature algorithms overridden ([proxy].tls_signature_algorithms = {:?})",
            config.proxy.tls_signature_algorithms.trim()
        );
    }
    // A listener that checks client certificates cannot resume sessions unless
    // this is set.  Sessions are kept in memory for two hours, 20,480 at most,
    // and a restart drops them.  A resumed session keeps the client certificate
    // from its full handshake, and nothing checks again whether it has expired.
    tls.set_session_id_context(b"denbrowser-proxy")
        .unwrap_or_else(|e| fatal(format!("TLS session-ID context setup failed: {e}")));
    tls.enable_h2();
    // One pool holding all the handshake threads.
    tls.set_offload_threadpool(1, config.proxy.handshake_threads);
    svc.add_tls_with_settings(&config.proxy.listen, None, tls);

    info!(
        "listening TLS on {} → {}",
        config.proxy.listen, config.proxy.upstream
    );
    info!(
        "request threads: {}, TLS handshake threads: {}",
        config.proxy.threads, config.proxy.handshake_threads
    );
    server.add_service(svc);
    if let Some(ep) = health {
        ep.preflight_bind().unwrap_or_else(|e| fatal(e));
        info!("listening health HTTP on {} ({})", ep.listen(), ep.path());
        server.add_service(ep.into_service());
    }
    drop(config);
    server.run_forever();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(names: &[&'static str]) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        for name in names {
            h.insert(*name, http::HeaderValue::from_static("x"));
        }
        h
    }

    #[test]
    fn describe_incomplete_names_the_missing_headers() {
        let h = headers(&[TS_HEADER]);
        assert_eq!(
            describe_incomplete(&h, true, false),
            "incomplete attestation headers (missing or unreadable: \
             x-denbrowser-nonce, x-denbrowser-token)"
        );
    }

    #[test]
    fn describe_incomplete_reports_a_missing_host() {
        let h = headers(&ATTESTATION_HEADERS);
        assert_eq!(
            describe_incomplete(&h, false, false),
            "incomplete attestation headers (no Host header or :authority)"
        );
    }

    #[test]
    fn describe_incomplete_flags_a_machine_cert_without_attestation() {
        assert_eq!(
            describe_incomplete(&headers(&[MACHINE_CERT_HEADER]), true, true),
            "machine certificate sent without any attestation headers"
        );
    }

    #[test]
    fn describe_incomplete_does_not_call_unreadable_headers_absent() {
        let mut h = headers(&[MACHINE_CERT_HEADER]);
        for name in ATTESTATION_HEADERS {
            h.insert(name, http::HeaderValue::from_bytes(b"\xff").unwrap());
        }
        assert_eq!(
            describe_incomplete(&h, true, true),
            "incomplete attestation headers (missing or unreadable: \
             x-denbrowser-ts, x-denbrowser-nonce, x-denbrowser-token)"
        );
    }

    #[test]
    fn describe_incomplete_treats_an_unreadable_value_as_missing() {
        let mut h = headers(&[TS_HEADER, TOKEN_HEADER]);
        h.insert(NONCE_HEADER, http::HeaderValue::from_bytes(b"\xff\xfe").unwrap());
        assert!(
            describe_incomplete(&h, true, false).contains("x-denbrowser-nonce"),
            "a value that is not visible ASCII cannot be used, so it is reported"
        );
    }

    // ── Pins on the pingora behaviour the proxy depends on ──────────────────
    //
    // These exercise the real `ProxyHttp` impl over an in-memory HTTP/1.1
    // session, so a future pingora bump that moves any of them fails here
    // rather than in production.  Each one records a decision taken when
    // moving to pingora 0.9.0 (see docs/pingora-0.9.0-upgrade-review.md).

    use pingora_core::protocols::l4::stream::Stream as L4Stream;
    use pingora_core::protocols::l4::virt::{VirtualSockOpt, VirtualSocket, VirtualSocketStream};
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// A socket that serves one canned request and keeps whatever is written
    /// back, so the bytes a client would receive can be asserted on.
    #[derive(Debug)]
    struct MemSocket {
        request: Vec<u8>,
        read_pos: usize,
        written: Arc<Mutex<Vec<u8>>>,
        /// Stay open once `request` is read, instead of reporting EOF.
        hold_open: bool,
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
            } else if self.hold_open {
                return Poll::Pending;
            }
            // Exhausted: a clean EOF, as a client that has sent everything.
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

    /// An HTTP/1.1 downstream session with `request` already parsed, plus the
    /// buffer the proxy's response lands in.
    async fn h1_session(request: &str) -> (Session, Arc<Mutex<Vec<u8>>>) {
        let written = Arc::new(Mutex::new(Vec::new()));
        let socket = MemSocket {
            request: request.as_bytes().to_vec(),
            read_pos: 0,
            written: written.clone(),
            hold_open: false,
        };
        let stream = L4Stream::from(VirtualSocketStream::new(Box::new(socket)));
        let mut session = Session::new_h1(Box::new(stream));
        session.read_request().await.unwrap();
        (session, written)
    }

    /// Default upstream TLS: system CA store, verification on, no client
    /// certificate — so the key it is handed goes unused.
    fn default_upstream_tls() -> UpstreamTls {
        let key = test_support::any_key();
        UpstreamTls::from_config(&config::ProxyConfig::default(), &key, false).unwrap()
    }

    /// A proxy with attestation only: no rate limit, bypass or machine layer.
    /// The key is a throwaway — none of these tests presents a token.
    fn test_proxy() -> DenBrowserProxy {
        let verifier = Verifier::from_pem(&attest_key().0).unwrap();
        let upstream_tls = default_upstream_tls();
        DenBrowserProxy::new(verifier, "upstream.internal:443", upstream_tls, None, None, None)
            .unwrap()
    }

    #[tokio::test]
    async fn pingora_retries_idempotent_methods_only() {
        // Decision 1 of the 0.9.0 review: the rule of the default
        // `error_while_proxy` is kept.  A POST that fails on a reused upstream
        // connection must not be replayed; GET and PUT still get one retry on a
        // fresh connection.
        let proxy = test_proxy();
        let peer = HttpPeer::new("127.0.0.1:443", true, "upstream.internal".to_owned());
        for (method, retried) in [("GET", true), ("PUT", true), ("POST", false), ("PATCH", false)] {
            let request = format!(
                "{method} / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
            );
            let (mut session, _) = h1_session(&request).await;
            let mut error = pingora_core::Error::new_up(pingora_core::ErrorType::ReadError);
            error.retry = pingora_core::RetryType::Decided(true);
            let mut ctx = RequestAudit::new(false);
            let decided = proxy.error_while_proxy(&peer, &mut session, error, &mut ctx, true);
            assert_eq!(decided.retry(), retried, "{method}");
        }
    }

    #[tokio::test]
    async fn a_connection_closed_without_close_notify_is_retried_like_any_other() {
        let proxy = test_proxy();
        let peer = HttpPeer::new("127.0.0.1:443", true, "upstream.internal".to_owned());
        let closed = "error:0A000126:SSL routines::unexpected eof while reading";
        let other = "error:0A0000C6:SSL routines::packet length too long";
        let (upstream, client) =
            (pingora_core::ErrorSource::Upstream, pingora_core::ErrorSource::Downstream);
        for (method, reused, answered, side, cause, retried) in [
            ("GET", true, false, &upstream, closed, true),
            ("PUT", true, false, &upstream, closed, true),
            ("GET", true, false, &upstream, other, false),
            // A new connection that fails like this isn't a leftover idle one.
            ("GET", false, false, &upstream, closed, false),
            // The client already has part of a response.
            ("GET", true, true, &upstream, closed, false),
            // The client went away while the upstream was working on its request.
            ("GET", true, false, &client, closed, false),
            ("PUT", true, false, &client, closed, false),
            ("POST", true, false, &upstream, closed, false),
        ] {
            let request = format!(
                "{method} / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
            );
            let (mut session, _) = h1_session(&request).await;
            if answered {
                let header = pingora_http::ResponseHeader::build(200, None).unwrap();
                session.write_response_header(Box::new(header), false).await.unwrap();
            }
            let mut error = pingora_core::Error::because(
                pingora_core::ErrorType::ReadError,
                "while reading",
                std::io::Error::other(cause),
            );
            error.esource = side.clone();
            let mut ctx = RequestAudit::new(false);
            let decided = proxy.error_while_proxy(&peer, &mut session, error, &mut ctx, reused);
            assert_eq!(decided.retry(), retried, "{method} {reused} {answered} {side:?} {cause}");
        }
    }

    #[tokio::test]
    async fn a_body_larger_than_the_retry_buffer_is_not_retried() {
        // Pingora can only send again what it buffered, so the start would be missing.
        let proxy = test_proxy();
        let peer = HttpPeer::new("127.0.0.1:443", true, "upstream.internal".to_owned());
        for (length, retried) in [(BOUND_BODY_MAX, true), (BOUND_BODY_MAX + 1, false)] {
            let request = format!(
                "PUT / HTTP/1.1\r\nHost: example.com\r\nContent-Length: {length}\r\n\r\n{}",
                "a".repeat(length)
            );
            let (mut session, _) = h1_session(&request).await;
            session.enable_retry_buffering();
            while session.read_request_body().await.unwrap().is_some() {}
            let mut error = pingora_core::Error::new_up(pingora_core::ErrorType::ReadError);
            error.retry = pingora_core::RetryType::ReusedOnly;
            let mut ctx = RequestAudit::new(false);
            let decided = proxy.error_while_proxy(&peer, &mut session, error, &mut ctx, true);
            assert_eq!(decided.retry(), retried, "{length} bytes");
        }
    }

    #[tokio::test]
    async fn h2_connections_open_with_the_larger_window() {
        // The client preface and an empty SETTINGS frame.
        let written = Arc::new(Mutex::new(Vec::new()));
        let socket = MemSocket {
            request: b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec(),
            read_pos: 0,
            written: written.clone(),
            hold_open: true,
        };
        let stream = L4Stream::from(VirtualSocketStream::new(Box::new(socket)));
        // The options `proxy_service` installs, so this fails if they are missing.
        let svc = proxy_service(&Arc::new(ServerConf::default()), test_proxy());
        let mut conn = pingora_core::protocols::http::v2::server::handshake(
            Box::new(stream),
            svc.app_logic().unwrap().h2_options.clone(),
        )
        .await
        .unwrap();
        let waiting = tokio::time::timeout(Duration::from_millis(100), conn.accept()).await;
        assert!(waiting.is_err(), "no request was sent");

        let sent = written.lock().unwrap().clone();
        let has = |bytes: &[u8]| sent.windows(bytes.len()).any(|w| w == bytes);
        // SETTINGS_INITIAL_WINDOW_SIZE, then WINDOW_UPDATE on stream 0 for the
        // part above the protocol's 65,535-byte starting window.
        let mut setting = vec![0, 4];
        setting.extend(H2_WINDOW.to_be_bytes());
        let mut update = vec![0, 0, 4, 8, 0, 0, 0, 0, 0];
        update.extend((H2_WINDOW - 65_535).to_be_bytes());
        assert!(has(&setting), "stream window: {sent:02x?}");
        assert!(has(&update), "connection window: {sent:02x?}");
    }

    #[tokio::test]
    async fn upstream_peer_sets_write_timeout() {
        let mut proxy = test_proxy();
        proxy.upstream_host = "127.0.0.1".to_owned();
        let (mut session, _) = h1_session("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
        let mut ctx = RequestAudit::new(false);
        let peer = proxy.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!(peer.options.write_timeout, Some(UPSTREAM_WRITE_TIMEOUT));
    }

    #[test]
    fn request_target_forms_bind_path_and_query_only() {
        // Decision 2: `request_filter` binds `req.uri.path_and_query()` into
        // the token (and keys the rate limiter on it).  Since pingora 0.9.0 an
        // absolute-form target yields only its path and query, which is what
        // the browser signs; origin-form is unchanged and fragments are dropped.
        let bound = |target: &[u8]| -> String {
            let req = RequestHeader::build("GET", target, None).unwrap();
            req.uri
                .path_and_query()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_else(|| "/".to_owned())
        };
        assert_eq!(bound(b"/p?q=1"), "/p?q=1");
        assert_eq!(bound(b"https://proxy.example:8081/p?q=1"), "/p?q=1");
        assert_eq!(bound(b"http://proxy.example"), "/");
        assert_eq!(bound(b"/p?q=1#frag"), "/p?q=1");
    }

    #[test]
    fn request_host_reads_the_host_header_or_the_h2_authority() {
        // HTTP/1.1: the Host header, port stripped.
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("Host", "proxy.example:8081").unwrap();
        assert_eq!(request_host(&req).as_deref(), Some("proxy.example"));
        req.insert_header("Host", "proxy.example").unwrap();
        assert_eq!(request_host(&req).as_deref(), Some("proxy.example"));

        // HTTP/2: no Host header; the authority rides on the request URI.
        let mut req = RequestHeader::build("GET", b"/p?q=1", None).unwrap();
        req.set_uri("https://proxy.example:8081/p?q=1".parse().unwrap());
        assert!(req.headers.get("host").is_none());
        assert_eq!(request_host(&req).as_deref(), Some("proxy.example"));
        // The path binding is unaffected by where the host came from.
        assert_eq!(req.uri.path_and_query().unwrap().as_str(), "/p?q=1");

        // IPv6 literals keep their brackets and drop any trailing port.
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("Host", "[::1]:8081").unwrap();
        assert_eq!(request_host(&req).as_deref(), Some("[::1]"));
        req.insert_header("Host", "[::1]").unwrap();
        assert_eq!(request_host(&req).as_deref(), Some("[::1]"));
        req.insert_header("Host", "[::1").unwrap();
        assert_eq!(request_host(&req), None);

        // Neither: nothing to bind, so attestation fails closed.
        let req = RequestHeader::build("GET", b"/", None).unwrap();
        assert_eq!(request_host(&req), None);
    }

    #[tokio::test]
    async fn upstream_request_filter_strips_every_attestation_header() {
        // The one guarantee of `upstream_request_filter`: no attestation
        // material reaches the backend, whatever case the client used.
        let proxy = test_proxy();
        let (mut session, _) = h1_session("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
        let mut upstream = RequestHeader::build("GET", b"/", None).unwrap();
        for (name, value) in [
            ("X-DENBROWSER-TS", "1"),
            ("x-denbrowser-nonce", "n"),
            ("X-DenBrowser-Token", "t"),
            ("X-Denbrowser-Machine-Cert", "c"),
            ("X-Keep", "k"),
        ] {
            upstream.insert_header(name, value).unwrap();
        }
        let mut ctx = RequestAudit::new(false);
        proxy
            .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
            .await
            .unwrap();
        for name in [
            "x-denbrowser-ts",
            "x-denbrowser-nonce",
            "x-denbrowser-token",
            "x-denbrowser-machine-cert",
        ] {
            assert!(upstream.headers.get(name).is_none(), "{name} reached the upstream");
        }
        assert_eq!(upstream.headers.get("x-keep").unwrap(), "k");
    }

    /// A fresh ML-KEM-1024 private key as PKCS#8 PEM, and its public key.
    fn attest_key() -> (String, kem::EncapsulationKey) {
        let key = kem::DecapsulationKey::generate();
        (key.to_pem(), key.encapsulation_key().unwrap())
    }

    /// A proxy with a current and a previous attestation key, and their
    /// public keys.
    fn two_key_proxy() -> (DenBrowserProxy, kem::EncapsulationKey, kem::EncapsulationKey) {
        let (current_pem, current) = attest_key();
        let (previous_pem, previous) = attest_key();
        let verifier = Verifier::from_pems(&current_pem, Some(&previous_pem)).unwrap();
        let upstream_tls = default_upstream_tls();
        let proxy =
            DenBrowserProxy::new(verifier, "upstream.internal:443", upstream_tls, None, None, None)
                .unwrap();
        (proxy, current, previous)
    }

    /// Run `request_filter` on a `GET {path}` carrying a token for `public`
    /// that was signed for `signed_path`.  Returns whether the proxy answered
    /// the request itself, and the audit record.
    async fn attested_get(
        proxy: &DenBrowserProxy,
        public: &kem::EncapsulationKey,
        signed_path: &str,
        path: &str,
    ) -> (bool, serde_json::Value) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let mut nonce = [0u8; 16];
        openssl::rand::rand_bytes(&mut nonce).unwrap();
        let nonce = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, nonce);
        let token =
            attest::tests::make_token(public, &nonce, &ts, "example.com", "GET", signed_path, b"");
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\
             X-DenBrowser-Ts: {ts}\r\nX-DenBrowser-Nonce: {nonce}\r\n\
             X-DenBrowser-Token: {token}\r\n\r\n"
        );
        let (mut session, _) = h1_session(&request).await;
        let mut ctx = RequestAudit::new(false);
        let handled = proxy.request_filter(&mut session, &mut ctx).await.unwrap();
        let conn = audit::Connection {
            proxy: None,
            client: None,
            tls_client_subject: None,
            status_code: None,
            request_body_bytes: 0,
            response_body_bytes: 0,
        };
        let record = serde_json::to_value(ctx.test_record(&conn)).unwrap();
        (handled, record)
    }

    #[tokio::test]
    async fn a_token_for_either_key_is_forwarded_and_audited_with_its_key() {
        let (proxy, current, previous) = two_key_proxy();
        for (public, key) in [(&current, "current"), (&previous, "previous")] {
            let (handled, record) = attested_get(&proxy, public, "/p?q=1", "/p?q=1").await;
            assert!(!handled, "{key}: the request must be forwarded");
            assert_eq!(record["event"]["action"], "forward", "{key}");
            assert_eq!(record["attestation"]["status"], "verified", "{key}");
            assert_eq!(record["attestation"]["key"], key);
        }
    }

    #[tokio::test]
    async fn a_previous_key_token_for_another_path_is_refused_without_a_key() {
        let (proxy, _, previous) = two_key_proxy();
        let (handled, record) = attested_get(&proxy, &previous, "/p?q=1", "/other").await;
        assert!(handled, "the proxy must refuse the request itself");
        assert_eq!(record["event"]["action"], "reject");
        assert_eq!(record["event"]["reason"], "token_request_mismatch");
        assert_eq!(record["attestation"]["key"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn a_request_without_attestation_headers_gets_403_and_close() {
        // The error-response shape stress/README.md and the browser rely on:
        // answered by the proxy itself, with the connection closed.
        let proxy = test_proxy();
        let (mut session, written) =
            h1_session("GET /secret?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
        let mut ctx = RequestAudit::new(false);
        let handled = proxy.request_filter(&mut session, &mut ctx).await.unwrap();
        assert!(handled, "request_filter must answer the client itself");
        let response = String::from_utf8_lossy(&written.lock().unwrap()).to_ascii_lowercase();
        assert!(response.starts_with("http/1.1 403 "), "{response}");
        assert!(response.contains("connection: close"), "{response}");
        assert!(response.contains("content-length: 0"), "{response}");
    }

    #[test]
    fn upstream_tls_profile_error_classifies_as_upstream_error() {
        let err = pingora_core::Error::explain(UPSTREAM_TLS_PROFILE_ERROR, "bad cipher").into_up();
        let (reason, message) = audit::classify_proxy_error(&err);
        assert_eq!(reason, Reason::UpstreamError);
        assert_eq!(message, "upstream error: UpstreamTlsProfile");
    }

    #[tokio::test]
    async fn upstream_peer_uses_h1_for_enforced_profiles_and_h2_for_legacy() {
        let key = test_support::any_key();
        for (profile, expect_max) in [
            (config::UpstreamTlsProfile::Cnsa2, 1u8),
            (config::UpstreamTlsProfile::Cnsa1, 1u8),
            (config::UpstreamTlsProfile::Legacy, 2u8),
        ] {
            let cfg = config::ProxyConfig {
                upstream_tls_profile: profile.name().to_owned(),
                ..config::ProxyConfig::default()
            };
            let tls = UpstreamTls::from_config(&cfg, &key, false).unwrap();
            let verifier = Verifier::from_pem(&attest_key().0).unwrap();
            let proxy =
                DenBrowserProxy::new(verifier, "127.0.0.1:443", tls, None, None, None).unwrap();
            let (mut session, _) = h1_session("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
            let mut ctx = RequestAudit::new(false);
            let peer = proxy.upstream_peer(&mut session, &mut ctx).await.unwrap();
            assert_eq!(peer.options.alpn.get_max_http_version(), expect_max, "{profile:?}");
        }
    }

    async fn h1_session_with_ip(request: &str, ip: &str) -> Session {
        let (mut session, _) = h1_session(request).await;
        #[cfg(unix)]
        let sock_digest = pingora_core::protocols::SocketDigest::from_raw_fd(0);
        #[cfg(windows)]
        let sock_digest = pingora_core::protocols::SocketDigest::from_raw_socket(0);
        let addr: std::net::SocketAddr = ip.parse().unwrap();
        let _ = sock_digest
            .peer_addr
            .set(Some(pingora_core::protocols::l4::socket::SocketAddr::Inet(addr)));
        session.digest_mut().unwrap().socket_digest = Some(Arc::new(sock_digest));
        session
    }

    #[tokio::test]
    async fn rate_limit_normalizes_host_case_and_trailing_dot() {
        let rl = RateLimiter::from_config(&config::RateLimitConfig {
            enabled: true,
            window_secs: 0,
            max_requests: 0,
            rules: vec![config::RuleConfig {
                pattern: "app.example.com/expensive/*".into(),
                window_secs: 3600,
                max_requests: 1,
            }],
        })
        .unwrap();
        let verifier = Verifier::from_pem(&attest_key().0).unwrap();
        let proxy = DenBrowserProxy::new(
            verifier,
            "127.0.0.1:443",
            default_upstream_tls(),
            rl,
            None,
            None,
        )
        .unwrap();

        let mut s1 = h1_session_with_ip(
            "GET /expensive/a HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            "192.0.2.10:12345",
        )
        .await;
        let mut c1 = RequestAudit::new(false);
        assert!(proxy.request_filter(&mut s1, &mut c1).await.unwrap());
        assert_eq!(c1.test_record(&audit::Connection {
            proxy: None,
            client: None,
            tls_client_subject: None,
            status_code: Some(403),
            request_body_bytes: 0,
            response_body_bytes: 0,
        }).event.reason, Some(Reason::NoAttestationHeaders));

        for host in ["APP.EXAMPLE.COM", "app.example.com."] {
            let req = format!("GET /expensive/b HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let mut s = h1_session_with_ip(&req, "192.0.2.10:12345").await;
            let mut c = RequestAudit::new(false);
            assert!(proxy.request_filter(&mut s, &mut c).await.unwrap());
            assert_eq!(
                c.test_record(&audit::Connection {
                    proxy: None,
                    client: None,
                    tls_client_subject: None,
                    status_code: Some(429),
                    request_body_bytes: 0,
                    response_body_bytes: 0,
                })
                .event
                .reason,
                Some(Reason::RateLimited),
                "{host}"
            );
        }
    }

    #[test]
    fn ipv6_upstream_brackets_are_parsed_and_malformed_brackets_rejected() {
        let verifier = Verifier::from_pem(&attest_key().0).unwrap();
        // An IPv6 address needs the host name check off (see `check_host`).
        let cfg = config::ProxyConfig {
            upstream_skip_hostname_verification: true,
            ..config::ProxyConfig::default()
        };
        let unchecked = UpstreamTls::from_config(&cfg, &test_support::any_key(), false).unwrap();
        let p = DenBrowserProxy::new(verifier, "[::1]:8443", unchecked, None, None, None).unwrap();
        assert_eq!(p.upstream_host, "::1");
        assert_eq!(p.upstream_port, 8443);
        let verifier = Verifier::from_pem(&attest_key().0).unwrap();
        let checked =
            DenBrowserProxy::new(verifier, "[::1]:8443", default_upstream_tls(), None, None, None);
        assert_eq!(checked.is_err(), openssl::version::number() >= 0x4000_0000);

        for bad in ["[::1:8443", "::1]:8443", "[]:8443"] {
            let verifier = Verifier::from_pem(&attest_key().0).unwrap();
            assert!(
                DenBrowserProxy::new(verifier, bad, default_upstream_tls(), None, None, None)
                    .is_err(),
                "{bad}"
            );
        }
    }
}
