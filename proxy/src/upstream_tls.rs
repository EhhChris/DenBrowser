//! Outbound TLS, loaded once at startup and applied to each upstream peer:
//! which CAs authenticate the upstream, whether its hostname is checked,
//! whether this proxy presents a client certificate of its own, and what the
//! connection must negotiate before a request is sent over it.
//!
//! A configured PEM bundle replaces Pingora's default CA store for upstream
//! connections. An omitted bundle leaves the connector's system trust intact.
//! This is independent of the CAs used to authenticate incoming clients.
//!
//! `[proxy].upstream_skip_hostname_verification` drops the hostname check and
//! nothing else: the upstream's certificate must still chain to those CAs.
//!
//! By default the proxy offers the upstream no client certificate, and an
//! upstream that requires one refuses the connection.  With
//! `[proxy].upstream_present_tls_cert` it presents its listener certificate
//! (`tls_cert`), signing the handshake with `tls_key` to prove it holds that
//! certificate's key; the key itself is never sent.  The user's certificate is
//! never a candidate: it ends at the listener, and presenting it again would
//! take the user's private key.  So the upstream authenticates *this proxy* on
//! every request, and learns nothing from the handshake about which user is
//! behind it.
//!
//! # The TLS profile
//!
//! `[proxy].upstream_tls_profile` is enforced in two places because Pingora
//! 0.9.1 only lets callers override ClientHello groups per peer:
//!
//! - **Groups (`apply`)**: replaces the offered groups with the profile's.
//! - **Version and cipher (`check`)**: called in `connected_to_upstream`
//!   before any request bytes are written (new or pooled). Under `cnsa2` and
//!   `cnsa1`, `main` uses HTTP/1.1 upstream so rejected connections drop
//!   immediately instead of returning to Pingora 0.9.1's HTTP/2 idle pool.
//!   Because Pingora 0.9.1 does not expose pre-handshake `min_proto_version` or
//!   `cipher_list` per peer, an upstream trusted by `upstream_ca` (or any
//!   server under `--insecure-upstream`) that selects TLS 1.2 static RSA can
//!   still elicit a cleartext TLS 1.2 client certificate and `CertificateVerify`
//!   when `upstream_present_tls_cert = true` before rejection.
//!
//! Pingora's fixed upstream signature-algorithm list puts SHA-256 first and
//! omits ML-DSA, `rsa_pss_pss_*`, and Ed25519/Ed448, so RSA upstreams typically
//! sign over SHA-256 unless restricted on the upstream side.

use std::borrow::Cow;
use std::sync::Arc;

use openssl::nid::Nid;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::{X509PurposeId, X509StoreContext};
use pingora_core::protocols::tls::{CaType, SslDigest};
use pingora_core::tls::pkey::{Id, PKey, PKeyRef, Private};
use pingora_core::tls::x509::X509;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::utils::tls::CertKey;
use tracing::warn;

use crate::config::{ProxyConfig, UpstreamTlsProfile};
use crate::listener_tls;

/// `cnsa1` groups: ML-KEM-1024 first, then P-384 fallback.
const CNSA1_GROUPS: &str = "SecP384r1MLKEM1024:MLKEM1024:secp384r1";

/// CNSA 1.0 TLS 1.2 cipher suites (RFC 9151).
const CNSA1_TLS12_SUITES: [&str; 2] = [
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
];

const TLS13: &str = "TLSv1.3";
const TLS12: &str = "TLSv1.2";

/// Groups offered under `profile`; `None` keeps OpenSSL's default.
fn groups(profile: UpstreamTlsProfile) -> Option<&'static str> {
    match profile {
        UpstreamTlsProfile::Cnsa2 => Some(listener_tls::GROUPS),
        UpstreamTlsProfile::Cnsa1 => Some(CNSA1_GROUPS),
        UpstreamTlsProfile::Legacy => None,
    }
}

/// Whether `profile` allows `(version, cipher)`. Static RSA is rejected, so
/// every accepted connection negotiated a group offered by `apply`.
fn permits(profile: UpstreamTlsProfile, version: &str, cipher: &str) -> bool {
    let tls13 = version == TLS13 && cipher == listener_tls::CIPHERSUITE;
    match profile {
        UpstreamTlsProfile::Cnsa2 => tls13,
        UpstreamTlsProfile::Cnsa1 => {
            tls13 || (version == TLS12 && CNSA1_TLS12_SUITES.contains(&cipher))
        }
        UpstreamTlsProfile::Legacy => true,
    }
}

/// OpenSSL's `X509_V_ERR_INVALID_PURPOSE`, which the `openssl` crate does not
/// name: the certificate's own extensions rule out the requested use.
const INVALID_PURPOSE: i32 = 26;

#[derive(Debug)]
pub struct UpstreamTls {
    ca_certs: Option<Arc<CaType>>,
    client_cert: Option<Arc<CertKey>>,
    verify_hostname: bool,
    insecure: bool,
    profile: UpstreamTlsProfile,
}

impl UpstreamTls {
    /// Validate everything the config names even when verification is
    /// explicitly disabled, so a configuration error always fails at startup.
    ///
    /// `tls_key` is the already loaded `[proxy].tls_key` (see `tls_key`).  It
    /// is used only when `upstream_present_tls_cert` is set, and is taken as a
    /// key rather than read again here so the file is read, and any passphrase
    /// applied, exactly once for both of its uses.
    pub fn from_config(
        cfg: &ProxyConfig,
        tls_key: &PKey<Private>,
        insecure: bool,
    ) -> anyhow::Result<Self> {
        let profile = cfg.upstream_tls_profile()?;
        let ca_certs = if cfg.upstream_ca.is_empty() {
            None
        } else {
            let path = &cfg.upstream_ca;
            let pem = std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("cannot read [proxy].upstream_ca {path}: {e}"))?;
            let certs = X509::stack_from_pem(&pem)
                .map_err(|e| anyhow::anyhow!("cannot parse [proxy].upstream_ca {path}: {e}"))?;
            if certs.is_empty() {
                anyhow::bail!("[proxy].upstream_ca {path} contains no certificates");
            }
            Some(Arc::new(certs.into_boxed_slice()))
        };

        let client_cert = if cfg.upstream_present_tls_cert {
            if !upstream_sigalg_supports_key(tls_key) {
                anyhow::bail!(
                    "[proxy].upstream_present_tls_cert cannot use this [proxy].tls_key — \
                     Pingora's fixed upstream signature algorithm list supports only RSA and \
                     ECDSA P-256/P-384/P-521 keys (not ML-DSA, RSA-PSS-restricted, Ed25519, or Ed448)"
                );
            }
            let path = &cfg.tls_cert;
            let pem = std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("cannot read [proxy].tls_cert {path}: {e}"))?;
            // Leaf first, then any intermediates: the order the listener's own
            // chain loader expects of the same file.
            let chain = X509::stack_from_pem(&pem)
                .map_err(|e| anyhow::anyhow!("cannot parse [proxy].tls_cert {path}: {e}"))?;
            let Some(leaf) = chain.first() else {
                anyhow::bail!("[proxy].tls_cert {path} contains no certificates");
            };
            // A certificate issued only for server use is the common case here
            // (it is the listener's), and an upstream refuses it with nothing
            // more than a TLS alert on this side.  Not fatal: whether to
            // enforce the certificate's stated purpose is the upstream's call.
            if !permits_client_auth(leaf)? {
                warn!(
                    "[proxy].tls_cert {path} is not issued for TLS client authentication \
                     (its extendedKeyUsage or keyUsage excludes it) — an upstream that \
                     checks this will refuse the certificate \
                     [proxy].upstream_present_tls_cert presents"
                );
            }
            Some(Arc::new(CertKey::new(chain, tls_key.clone())))
        } else {
            None
        };

        Ok(Self {
            ca_certs,
            client_cert,
            verify_hostname: !cfg.upstream_skip_hostname_verification,
            insecure,
            profile,
        })
    }

    /// The configured `[proxy].upstream_tls_profile`.
    pub fn profile(&self) -> UpstreamTlsProfile {
        self.profile
    }

    /// Pingora installs `ca` as the connection's certificate verification store;
    /// it does not add these certificates to the connector's default roots.
    ///
    /// With `verify_cert` on and `verify_hostname` off, Pingora still verifies
    /// the chain and only leaves the name unchecked.  Pingora keys connection
    /// reuse on the client certificate, so a pooled connection is never shared
    /// between peers that present different ones.
    ///
    /// The profile's groups replace the ones pingora would offer.
    /// `--insecure-upstream` does not touch the profile: it stops verifying
    /// who the upstream is, not how the connection is protected.
    pub fn apply(&self, peer: &mut HttpPeer) {
        peer.options.ca = self.ca_certs.clone();
        peer.options.verify_cert = !self.insecure;
        peer.options.verify_hostname = !self.insecure && self.verify_hostname;
        peer.client_cert_key = self.client_cert.clone();
        peer.options.curves = groups(self.profile).map(Cow::Borrowed);
    }

    /// Check negotiated TLS parameters from `connected_to_upstream`. `None`
    /// (non-TLS) is rejected except under `legacy`.
    pub fn check(&self, tls: Option<&SslDigest>) -> Result<(), String> {
        let profile = self.profile;
        let negotiated = match tls {
            Some(tls) if permits(profile, &tls.version, &tls.cipher) => return Ok(()),
            Some(tls) => format!("{} with {}", tls.version, tls.cipher),
            None if profile == UpstreamTlsProfile::Legacy => return Ok(()),
            None => "no TLS".to_owned(),
        };
        Err(format!(
            "the upstream negotiated {negotiated}, which [proxy].upstream_tls_profile = \"{}\" \
             does not allow",
            profile.name()
        ))
    }
}

fn upstream_sigalg_supports_key(key: &PKeyRef<Private>) -> bool {
    match key.id() {
        Id::RSA => true,
        Id::EC => matches!(
            key.ec_key().ok().and_then(|ec| ec.group().curve_name()),
            Some(Nid::X9_62_PRIME256V1 | Nid::SECP384R1 | Nid::SECP521R1)
        ),
        _ => false,
    }
}

/// Whether `cert`'s own extensions (extendedKeyUsage, keyUsage, nsCertType)
/// allow it to authenticate a TLS client — the test an OpenSSL-based upstream
/// such as Apache applies to a client certificate, after chain verification.
///
/// OpenSSL exposes that test only as part of verification, so this verifies
/// the certificate against a store that trusts the certificate itself, with
/// the purpose set.  Trust, issuer and chain are thereby taken out of the
/// question — the proxy holds no CA for its own certificate — and every other
/// failure (an expired certificate, say) is for the listener to report.
fn permits_client_auth(cert: &X509) -> anyhow::Result<bool> {
    let failed = |e| anyhow::anyhow!("cannot check the purpose of [proxy].tls_cert: {e}");
    let mut store = X509StoreBuilder::new().map_err(failed)?;
    store.add_cert(cert.clone()).map_err(failed)?;
    store
        .set_flags(X509VerifyFlags::PARTIAL_CHAIN)
        .map_err(failed)?;
    store
        .set_purpose(X509PurposeId::SSL_CLIENT)
        .map_err(failed)?;
    let store = store.build();
    let untrusted = Stack::new().map_err(failed)?;
    let mut ctx = X509StoreContext::new().map_err(failed)?;
    let error = ctx
        .init(&store, cert, &untrusted, |c| {
            c.verify_cert()?;
            Ok(c.error().as_raw())
        })
        .map_err(failed)?;
    Ok(error != INVALID_PURPOSE)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use std::net::SocketAddr;

    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslVerifyMode, SslVersion};
    use openssl::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    };
    use openssl::x509::{X509Builder, X509NameBuilder};
    use pingora_core::connectors::{ConnectorOptions, TransportConnector};
    use pingora_core::protocols::Stream;
    use tokio::io::AsyncReadExt;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use crate::test_support;

    const HOSTNAME: &str = "upstream.test";
    const TIMEOUT: Duration = Duration::from_secs(5);
    type Certificate = (X509, PKey<Private>);

    /// What a leaf certificate's extendedKeyUsage allows.
    #[derive(Clone, Copy)]
    enum Eku {
        /// `serverAuth` only, as a web server's certificate usually carries.
        Server,
        ServerAndClient,
        /// No extendedKeyUsage extension at all, which restricts nothing.
        Absent,
    }

    #[derive(Clone, Copy)]
    enum Role {
        Ca,
        Leaf(Eku),
    }

    /// Every certificate gets its own serial, as a real CA's would.
    static SERIAL: AtomicU32 = AtomicU32::new(1);

    /// A self-signed root when `issuer` is absent, otherwise a `serverAuth`
    /// leaf for `cn`.
    fn certificate(cn: &str, issuer: Option<&Certificate>) -> Certificate {
        match issuer {
            Some(_) => build(cn, issuer, Role::Leaf(Eku::Server)),
            None => build(cn, None, Role::Ca),
        }
    }

    /// `Role::Ca` with an issuer is an intermediate CA.
    fn build(cn: &str, issuer: Option<&Certificate>, role: Role) -> Certificate {
        let key = test_support::rsa_key();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        b.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(issuer.map(|ca| ca.0.subject_name()).unwrap_or(&name))
            .unwrap();
        b.set_pubkey(&key).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        b.set_not_before(&Asn1Time::from_unix(now - 60).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::from_unix(now + 3600).unwrap())
            .unwrap();
        match role {
            Role::Ca => {
                b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                    .unwrap();
                b.append_extension(KeyUsage::new().key_cert_sign().crl_sign().build().unwrap())
                    .unwrap();
            }
            Role::Leaf(eku) => {
                b.append_extension(BasicConstraints::new().critical().build().unwrap())
                    .unwrap();
                b.append_extension(KeyUsage::new().digital_signature().build().unwrap())
                    .unwrap();
                let mut usage = ExtendedKeyUsage::new();
                let usage = match eku {
                    Eku::Server => Some(usage.server_auth()),
                    Eku::ServerAndClient => Some(usage.server_auth().client_auth()),
                    Eku::Absent => None,
                };
                if let Some(usage) = usage {
                    b.append_extension(usage.build().unwrap()).unwrap();
                }
                let san = SubjectAlternativeName::new()
                    .dns(cn)
                    .build(&b.x509v3_context(issuer.map(|ca| &*ca.0), None))
                    .unwrap();
                b.append_extension(san).unwrap();
            }
        }
        b.sign(issuer.map_or(&key, |ca| &ca.1), test_support::digest())
            .unwrap();
        (b.build(), key)
    }

    /// The `tls_key` argument for a config that presents no client certificate,
    /// where it goes unused.
    fn unused_key() -> PKey<Private> {
        test_support::any_key()
    }

    fn config(path: String) -> ProxyConfig {
        ProxyConfig {
            upstream_ca: path,
            ..ProxyConfig::default()
        }
    }

    fn write_bundle(dir: &tempfile::TempDir, name: &str, cas: &[&X509]) -> String {
        let path = dir.path().join(name);
        let pem: Vec<u8> = cas.iter().flat_map(|ca| ca.to_pem().unwrap()).collect();
        std::fs::write(&path, pem).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn trust(cas: &[&X509], insecure: bool) -> UpstreamTls {
        let dir = tempfile::tempdir().unwrap();
        let path = write_bundle(&dir, "upstream-ca.pem", cas);
        // The temporary bundle is removed before any connection is made: peers
        // must receive the already parsed certificates without reopening it.
        UpstreamTls::from_config(&config(path), &unused_key(), insecure).unwrap()
    }

    /// A config that trusts `upstream_ca` for the upstream and presents `chain`
    /// (leaf first) to it as the client certificate.
    fn presenting(dir: &tempfile::TempDir, chain: &[&X509], upstream_ca: &X509) -> ProxyConfig {
        ProxyConfig {
            upstream_ca: write_bundle(dir, "upstream-ca.pem", &[upstream_ca]),
            tls_cert: write_bundle(dir, "proxy-tls.crt", chain),
            upstream_present_tls_cert: true,
            ..ProxyConfig::default()
        }
    }

    #[test]
    fn omitted_ca_preserves_default_trust_and_verification() {
        let tls = UpstreamTls::from_config(&ProxyConfig::default(), &unused_key(), false).unwrap();
        let mut peer = HttpPeer::new("127.0.0.1:443", true, HOSTNAME.into());
        tls.apply(&mut peer);
        assert!(peer.options.ca.is_none());
        assert!(peer.options.verify_cert);
        assert!(peer.options.verify_hostname);
        assert!(peer.client_cert_key.is_none());
    }

    #[test]
    fn unreadable_ca_names_the_setting_and_path_even_when_insecure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.pem").to_str().unwrap().to_owned();
        for insecure in [false, true] {
            let error = UpstreamTls::from_config(&config(path.clone()), &unused_key(), insecure)
                .unwrap_err()
                .to_string();
            assert!(error.contains("cannot read [proxy].upstream_ca"), "{error}");
            assert!(error.contains(&path), "{error}");
        }
    }

    #[test]
    fn empty_and_invalid_bundles_fail_at_startup_even_when_insecure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invalid.pem").to_str().unwrap().to_owned();
        for pem in [
            "",
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----\n",
        ] {
            std::fs::write(&path, pem).unwrap();
            for insecure in [false, true] {
                let error =
                    UpstreamTls::from_config(&config(path.clone()), &unused_key(), insecure)
                        .unwrap_err()
                        .to_string();
                assert!(error.contains("[proxy].upstream_ca"), "{error}");
                assert!(error.contains(&path), "{error}");
            }
        }
    }

    #[test]
    fn parsed_bundle_is_shared_across_peers_and_insecure_disables_both_checks() {
        let ca = certificate("Test CA", None);
        let tls = trust(&[&ca.0], true);
        let mut a = HttpPeer::new("127.0.0.1:443", true, HOSTNAME.into());
        let mut b = a.clone();
        tls.apply(&mut a);
        tls.apply(&mut b);
        assert!(Arc::ptr_eq(
            a.options.ca.as_ref().unwrap(),
            b.options.ca.as_ref().unwrap()
        ));
        assert!(!a.options.verify_cert);
        assert!(!a.options.verify_hostname);
    }

    /// How a test upstream is set up beyond its certificate.
    type Shape = fn(&mut SslAcceptorBuilder);

    /// An upstream that meets the `cnsa2` profile: the parameters this proxy's
    /// own listener insists on.
    fn cnsa2_upstream(acceptor: &mut SslAcceptorBuilder) {
        listener_tls::apply(acceptor, "").unwrap();
    }

    /// Start a local TLS server presenting `server_cert`, set up by `shape`.
    /// With `client_ca`, it requires a client certificate chaining to it, as
    /// Apache's `SSLVerifyClient require` does.  It accepts one connection on
    /// an ephemeral port, with timeouts on the blocking OpenSSL handshake.
    ///
    /// Returns its address and its view of that connection: the client
    /// certificate it verified, or why it refused the handshake.
    async fn serve(
        server_cert: &Certificate,
        client_ca: Option<&X509>,
        shape: Shape,
    ) -> (SocketAddr, JoinHandle<Result<Option<X509>, String>>) {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        shape(&mut acceptor);
        acceptor.set_certificate(&server_cert.0).unwrap();
        acceptor.set_private_key(&server_cert.1).unwrap();
        acceptor.check_private_key().unwrap();
        if let Some(ca) = client_ca {
            acceptor.cert_store_mut().add_cert(ca.clone()).unwrap();
            acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        }
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = timeout(TIMEOUT, listener.accept()).await.unwrap().unwrap();
            let stream = stream.into_std().unwrap();
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            stream.set_write_timeout(Some(TIMEOUT)).unwrap();
            tokio::task::spawn_blocking(move || match acceptor.accept(stream) {
                Ok(mut stream) => {
                    let client_cert = stream.ssl().peer_certificate();
                    // close_notify, so the client's read below ends cleanly.
                    let _ = stream.shutdown();
                    Ok(client_cert)
                }
                Err(e) => Err(e.to_string()),
            })
            .await
            .unwrap()
        });
        (address, server)
    }

    /// The proxy's side of a connection to `address`, over the real Pingora
    /// connection path, with a timeout.
    async fn open(
        tls: &UpstreamTls,
        address: SocketAddr,
        connector_ca: Option<String>,
    ) -> pingora_core::Result<Stream> {
        let mut options = ConnectorOptions::new(1);
        options.ca_file = connector_ca;
        let connector = TransportConnector::new(Some(options));
        let mut peer = HttpPeer::new(address, true, HOSTNAME.into());
        peer.options.connection_timeout = Some(TIMEOUT);
        tls.apply(&mut peer);
        timeout(TIMEOUT, connector.new_stream(&peer))
            .await
            .expect("upstream handshake timed out")
    }

    /// Connect to a `cnsa2` upstream presenting `server_cert` (see [`serve`]).
    ///
    /// Returns each end's view: whether the proxy got a connection the server
    /// kept, and the client certificate the server verified — or why it refused
    /// the handshake.
    async fn connect(
        tls: &UpstreamTls,
        server_cert: &Certificate,
        connector_ca: Option<String>,
        client_ca: Option<&X509>,
    ) -> (pingora_core::Result<()>, Result<Option<X509>, String>) {
        let (address, server) = serve(server_cert, client_ca, cnsa2_upstream).await;
        let client = match open(tls, address, connector_ca).await {
            // A TLS 1.3 client completes its handshake before the server has
            // judged the client certificate, so a refusal only arrives with
            // the first read.  That is also where it reaches the proxy in
            // production: as a failed read of the response, answered 502.
            Ok(mut stream) => {
                let mut buf = [0u8; 1];
                timeout(TIMEOUT, stream.read(&mut buf))
                    .await
                    .expect("upstream read timed out")
                    .map(|_| ())
                    .map_err(|e| {
                        pingora_core::Error::because(
                            pingora_core::ErrorType::ReadError,
                            "the upstream closed the connection",
                            e,
                        )
                    })
            }
            Err(e) => Err(e),
        };
        let server = timeout(TIMEOUT + TIMEOUT, server)
            .await
            .expect("TLS server timed out")
            .unwrap();
        (client, server)
    }

    /// [`connect`] to a server that asks for no client certificate.
    async fn handshake(
        tls: &UpstreamTls,
        server_cert: &Certificate,
        connector_ca: Option<String>,
    ) -> pingora_core::Result<()> {
        let (client, server) = connect(tls, server_cert, connector_ca, None).await;
        if client.is_ok() {
            assert!(
                server.is_ok(),
                "TLS server rejected a successful connection: {server:?}"
            );
        }
        client
    }

    #[tokio::test]
    async fn configured_private_ca_accepts_matching_hostname() {
        let ca = certificate("Private CA", None);
        let leaf = certificate(HOSTNAME, Some(&ca));
        assert!(
            handshake(&trust(&[&ca.0], false), &leaf, None)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn trusted_ca_does_not_disable_hostname_verification() {
        let ca = certificate("Private CA", None);
        let leaf = certificate("another.test", Some(&ca));
        let error = handshake(&trust(&[&ca.0], false), &leaf, None)
            .await
            .unwrap_err();
        assert_eq!(
            error.etype(),
            &pingora_core::ErrorType::InvalidCert,
            "{error}"
        );
    }

    #[tokio::test]
    async fn unrelated_ca_rejects_matching_hostname() {
        let ca = certificate("Private CA", None);
        let unrelated = certificate("Unrelated CA", None);
        let leaf = certificate(HOSTNAME, Some(&ca));
        let error = handshake(&trust(&[&unrelated.0], false), &leaf, None)
            .await
            .unwrap_err();
        assert_eq!(
            error.etype(),
            &pingora_core::ErrorType::InvalidCert,
            "{error}"
        );
    }

    #[tokio::test]
    async fn every_root_in_a_bundle_can_authenticate_the_upstream() {
        let a = certificate("Private CA A", None);
        let b = certificate("Private CA B", None);
        let tls = trust(&[&a.0, &b.0], false);
        assert_eq!(tls.ca_certs.as_ref().unwrap().len(), 2);
        for ca in [&a, &b] {
            let leaf = certificate(HOSTNAME, Some(ca));
            assert!(handshake(&tls, &leaf, None).await.is_ok());
        }
    }

    #[tokio::test]
    async fn configured_bundle_replaces_the_connectors_default_roots() {
        let default_ca = certificate("Connector default CA", None);
        let custom_ca = certificate("Configured upstream CA", None);
        let default_leaf = certificate(HOSTNAME, Some(&default_ca));
        let custom_leaf = certificate(HOSTNAME, Some(&custom_ca));
        let dir = tempfile::tempdir().unwrap();
        let default_path = write_bundle(&dir, "connector-ca.pem", &[&default_ca.0]);
        let defaults =
            UpstreamTls::from_config(&ProxyConfig::default(), &unused_key(), false).unwrap();
        assert!(
            handshake(&defaults, &default_leaf, Some(default_path.clone()))
                .await
                .is_ok()
        );

        let custom = trust(&[&custom_ca.0], false);
        let error = handshake(&custom, &default_leaf, Some(default_path.clone()))
            .await
            .unwrap_err();
        assert_eq!(
            error.etype(),
            &pingora_core::ErrorType::InvalidCert,
            "{error}"
        );
        assert!(
            handshake(&custom, &custom_leaf, Some(default_path))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn insecure_override_accepts_untrusted_ca_and_wrong_hostname() {
        let ca = certificate("Private CA", None);
        let unrelated = certificate("Unrelated CA", None);
        let leaf = certificate("another.test", Some(&ca));
        assert!(
            handshake(&trust(&[&unrelated.0], true), &leaf, None)
                .await
                .is_ok()
        );
    }

    #[test]
    fn skipping_hostname_verification_keeps_certificate_verification() {
        let cfg = ProxyConfig {
            upstream_skip_hostname_verification: true,
            ..ProxyConfig::default()
        };
        let mut peer = HttpPeer::new("127.0.0.1:443", true, HOSTNAME.into());
        UpstreamTls::from_config(&cfg, &unused_key(), false)
            .unwrap()
            .apply(&mut peer);
        assert!(peer.options.verify_cert);
        assert!(!peer.options.verify_hostname);

        // --insecure-upstream still turns both off.
        UpstreamTls::from_config(&cfg, &unused_key(), true)
            .unwrap()
            .apply(&mut peer);
        assert!(!peer.options.verify_cert);
        assert!(!peer.options.verify_hostname);
    }

    #[tokio::test]
    async fn skipped_hostname_check_still_requires_a_trusted_ca() {
        let ca = certificate("Private CA", None);
        let unrelated = certificate("Unrelated CA", None);
        let dir = tempfile::tempdir().unwrap();
        let cfg = ProxyConfig {
            upstream_ca: write_bundle(&dir, "upstream-ca.pem", &[&ca.0]),
            upstream_skip_hostname_verification: true,
            ..ProxyConfig::default()
        };
        let tls = UpstreamTls::from_config(&cfg, &unused_key(), false).unwrap();

        // Trusted CA, another name: the pair
        // `trusted_ca_does_not_disable_hostname_verification` sees rejected.
        let renamed = certificate("another.test", Some(&ca));
        assert!(handshake(&tls, &renamed, None).await.is_ok());

        // The right name from a CA that is not trusted is still refused.
        let impostor = certificate(HOSTNAME, Some(&unrelated));
        let error = handshake(&tls, &impostor, None).await.unwrap_err();
        assert_eq!(
            error.etype(),
            &pingora_core::ErrorType::InvalidCert,
            "{error}"
        );
    }

    #[tokio::test]
    async fn no_client_certificate_is_offered_unless_configured() {
        let ca = certificate("Private CA", None);
        let upstream = certificate(HOSTNAME, Some(&ca));
        let tls = trust(&[&ca.0], false);
        let mut peer = HttpPeer::new("127.0.0.1:443", true, HOSTNAME.into());
        tls.apply(&mut peer);
        assert!(peer.client_cert_key.is_none());

        // So an upstream that requires one refuses the connection.
        let (connected, seen) = connect(&tls, &upstream, None, Some(&ca.0)).await;
        assert!(connected.is_err());
        let refusal = seen.unwrap_err();
        assert!(
            refusal.contains("peer did not return a certificate"),
            "{refusal}"
        );
    }

    #[tokio::test]
    async fn listener_certificate_is_presented_when_configured() {
        let ca = certificate("Private CA", None);
        let upstream = certificate(HOSTNAME, Some(&ca));
        let proxy = build("proxy.test", Some(&ca), Role::Leaf(Eku::ServerAndClient));
        let dir = tempfile::tempdir().unwrap();
        let cfg = presenting(&dir, &[&proxy.0], &ca.0);
        let tls = UpstreamTls::from_config(&cfg, &proxy.1, false).unwrap();
        // Loaded at startup, like the CA bundle: nothing is reopened per
        // connection.
        drop(dir);

        let (connected, seen) = connect(&tls, &upstream, None, Some(&ca.0)).await;
        connected.unwrap();
        let seen = seen
            .unwrap()
            .expect("the upstream saw no client certificate");
        assert_eq!(seen.to_der().unwrap(), proxy.0.to_der().unwrap());
    }

    #[tokio::test]
    async fn intermediates_in_tls_cert_are_sent_with_the_leaf() {
        let root = certificate("Root CA", None);
        let issuing = build("Issuing CA", Some(&root), Role::Ca);
        let upstream = certificate(HOSTNAME, Some(&root));
        let proxy = build(
            "proxy.test",
            Some(&issuing),
            Role::Leaf(Eku::ServerAndClient),
        );
        let dir = tempfile::tempdir().unwrap();

        // The upstream trusts the root alone, so the client certificate only
        // verifies there if the proxy sends the issuing CA along with it.
        let cfg = presenting(&dir, &[&proxy.0, &issuing.0], &root.0);
        let tls = UpstreamTls::from_config(&cfg, &proxy.1, false).unwrap();
        let (connected, seen) = connect(&tls, &upstream, None, Some(&root.0)).await;
        connected.unwrap();
        let seen = seen
            .unwrap()
            .expect("the upstream saw no client certificate");
        assert_eq!(seen.to_der().unwrap(), proxy.0.to_der().unwrap());

        let cfg = presenting(&dir, &[&proxy.0], &root.0);
        let tls = UpstreamTls::from_config(&cfg, &proxy.1, false).unwrap();
        let (connected, seen) = connect(&tls, &upstream, None, Some(&root.0)).await;
        assert!(connected.is_err());
        assert!(seen.is_err(), "{seen:?}");
    }

    #[test]
    fn presented_certificate_must_be_readable_and_parseable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join("proxy-tls.crt")
            .to_str()
            .unwrap()
            .to_owned();
        let cfg = ProxyConfig {
            tls_cert: path.clone(),
            upstream_present_tls_cert: true,
            ..ProxyConfig::default()
        };
        let error = UpstreamTls::from_config(&cfg, &unused_key(), false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot read [proxy].tls_cert"), "{error}");
        assert!(error.contains(&path), "{error}");

        for pem in [
            "",
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----\n",
        ] {
            std::fs::write(&path, pem).unwrap();
            let error = UpstreamTls::from_config(&cfg, &unused_key(), false)
                .unwrap_err()
                .to_string();
            assert!(error.contains("[proxy].tls_cert"), "{error}");
            assert!(error.contains(&path), "{error}");
        }

        // Without the setting the file is the listener's to load and report.
        let cfg = ProxyConfig {
            upstream_present_tls_cert: false,
            ..cfg
        };
        assert!(UpstreamTls::from_config(&cfg, &unused_key(), false).is_ok());
    }

    #[test]
    fn upstream_present_tls_cert_rejects_keys_outside_pingora_sigalg_list() {
        use openssl::pkey::KeyType;
        let dir = tempfile::tempdir().unwrap();
        let cert_path = write_bundle(&dir, "proxy-tls.crt", &[&certificate("proxy.test", None).0]);
        let ed25519 = PKey::generate_ed25519().unwrap();
        let mldsa87 = PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &[7; 32]).unwrap();
        let on = ProxyConfig {
            tls_cert: cert_path.clone(),
            upstream_present_tls_cert: true,
            ..ProxyConfig::default()
        };
        let off = ProxyConfig {
            tls_cert: cert_path,
            upstream_present_tls_cert: false,
            ..ProxyConfig::default()
        };
        for key in [&ed25519, &mldsa87] {
            let err = UpstreamTls::from_config(&on, key, false)
                .unwrap_err()
                .to_string();
            assert!(err.contains("[proxy].upstream_present_tls_cert"), "{err}");
            assert!(UpstreamTls::from_config(&off, key, false).is_ok());
        }
    }

    #[test]
    fn certificates_usable_for_client_authentication_are_not_flagged() {
        let ca = certificate("Private CA", None);
        for eku in [Eku::ServerAndClient, Eku::Absent] {
            let leaf = build("proxy.test", Some(&ca), Role::Leaf(eku));
            assert!(permits_client_auth(&leaf.0).unwrap());
        }
    }

    #[tokio::test]
    async fn server_only_certificate_is_flagged_and_refused_by_the_upstream() {
        let ca = certificate("Private CA", None);
        let upstream = certificate(HOSTNAME, Some(&ca));
        let proxy = build("proxy.test", Some(&ca), Role::Leaf(Eku::Server));
        assert!(!permits_client_auth(&proxy.0).unwrap());

        // The flag is a warning, not a refusal to start, and it predicts what
        // an OpenSSL-based upstream does with the certificate.
        let dir = tempfile::tempdir().unwrap();
        let cfg = presenting(&dir, &[&proxy.0], &ca.0);
        let tls = UpstreamTls::from_config(&cfg, &proxy.1, false).unwrap();
        let (connected, seen) = connect(&tls, &upstream, None, Some(&ca.0)).await;
        assert!(connected.is_err());
        let refusal = seen.unwrap_err();
        assert!(refusal.contains("certificate purpose"), "{refusal}");
    }
    // ── The TLS profile ─────────────────────────────────────────────────────

    use UpstreamTlsProfile::{Cnsa1, Cnsa2, Legacy};

    /// An `UpstreamTls` that trusts `ca` under `profile`.
    fn with_profile(ca: &X509, profile: UpstreamTlsProfile) -> UpstreamTls {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ProxyConfig {
            upstream_ca: write_bundle(&dir, "upstream-ca.pem", &[ca]),
            upstream_tls_profile: profile.name().to_owned(),
            ..ProxyConfig::default()
        };
        UpstreamTls::from_config(&cfg, &unused_key(), false).unwrap()
    }

    /// What became of a request for an upstream.
    #[derive(Debug, PartialEq)]
    enum Outcome {
        /// It would be sent, over this protocol version and cipher suite.
        Sent(String, String),
        /// The two ends had no parameters in common.
        NoHandshake,
        /// The handshake succeeded and [`UpstreamTls::check`] refused its result.
        Refused,
    }

    fn sent(version: &str, cipher: &str) -> Outcome {
        Outcome::Sent(version.to_owned(), cipher.to_owned())
    }

    /// Connect to an upstream set up by `shape` and apply the profile check,
    /// as `connected_to_upstream` does before a request is written.
    async fn request(tls: &UpstreamTls, server_cert: &Certificate, shape: Shape) -> Outcome {
        let (address, server) = serve(server_cert, None, shape).await;
        let outcome = match open(tls, address, None).await {
            Ok(stream) => {
                let digest = stream.get_ssl_digest();
                match tls.check(digest.as_deref()) {
                    Ok(()) => {
                        let digest = digest.expect("a TLS connection has a digest");
                        sent(&digest.version, &digest.cipher)
                    }
                    Err(why) => {
                        assert!(why.contains("[proxy].upstream_tls_profile"), "{why}");
                        assert!(why.contains(tls.profile().name()), "{why}");
                        Outcome::Refused
                    }
                }
            }
            Err(_) => Outcome::NoHandshake,
        };
        let _ = timeout(TIMEOUT + TIMEOUT, server).await;
        outcome
    }

    const AES256: &str = "TLS_AES_256_GCM_SHA384";

    #[test]
    fn each_profile_offers_its_own_groups() {
        let ca = certificate("Private CA", None);
        for (profile, offered) in [
            (Cnsa2, Some("SecP384r1MLKEM1024:MLKEM1024")),
            (Cnsa1, Some("SecP384r1MLKEM1024:MLKEM1024:secp384r1")),
            (Legacy, None),
        ] {
            let mut peer = HttpPeer::new("127.0.0.1:443", true, HOSTNAME.into());
            // Whatever the peer held before is replaced, not kept.
            peer.options.curves = Some(Cow::Borrowed("X25519"));
            with_profile(&ca.0, profile).apply(&mut peer);
            assert_eq!(peer.options.curves.as_deref(), offered, "{profile:?}");
        }
        // The default, and unaffected by --insecure-upstream.
        let cfg = ProxyConfig::default();
        for insecure in [false, true] {
            let tls = UpstreamTls::from_config(&cfg, &unused_key(), insecure).unwrap();
            assert_eq!(tls.profile(), Cnsa2);
            let mut peer = HttpPeer::new("127.0.0.1:443", true, HOSTNAME.into());
            tls.apply(&mut peer);
            assert_eq!(peer.options.curves.as_deref(), Some(listener_tls::GROUPS));
        }
    }

    #[test]
    fn the_check_names_what_was_negotiated_and_the_profile() {
        let ca = certificate("Private CA", None);
        let digest = |version: &'static str, cipher: &'static str| {
            SslDigest::new(version, cipher, None, None, Vec::new())
        };
        // `SslDigest::new` takes the cipher first.
        let tls12 = digest("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2");
        let tls13 = digest(AES256, "TLSv1.3");
        let aes128 = digest("TLS_AES_128_GCM_SHA256", "TLSv1.3");

        let strict = with_profile(&ca.0, Cnsa2);
        strict.check(Some(&tls13)).unwrap();
        assert_eq!(
            strict.check(Some(&tls12)).unwrap_err(),
            "the upstream negotiated TLSv1.2 with ECDHE-RSA-AES256-GCM-SHA384, which \
             [proxy].upstream_tls_profile = \"cnsa2\" does not allow"
        );
        assert!(strict.check(Some(&aes128)).is_err());
        assert!(strict.check(None).unwrap_err().contains("negotiated no TLS"));

        let transitional = with_profile(&ca.0, Cnsa1);
        transitional.check(Some(&tls13)).unwrap();
        transitional.check(Some(&tls12)).unwrap();
        assert!(transitional.check(Some(&aes128)).is_err());
        assert!(transitional.check(None).is_err());
        // TLS 1.2 without forward secrecy, with AES-128, or in CBC mode.
        for cipher in [
            "AES256-GCM-SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256",
            "ECDHE-RSA-AES256-SHA384",
        ] {
            let other = SslDigest::new(cipher, "TLSv1.2", None, None, Vec::new());
            assert!(transitional.check(Some(&other)).is_err(), "{cipher}");
        }
        // A TLS 1.3 suite name under an older version is not a TLS 1.3 session.
        let odd = SslDigest::new(AES256, "TLSv1.2", None, None, Vec::new());
        assert!(transitional.check(Some(&odd)).is_err());

        let legacy = with_profile(&ca.0, Legacy);
        for digest in [&tls12, &tls13, &aes128, &odd] {
            legacy.check(Some(digest)).unwrap();
        }
        legacy.check(None).unwrap();
    }

    #[tokio::test]
    async fn a_profile_decides_which_upstreams_are_sent_a_request() {
        let ca = certificate("Private CA", None);
        let leaf = certificate(HOSTNAME, Some(&ca));
        let cnsa2 = with_profile(&ca.0, Cnsa2);
        let cnsa1 = with_profile(&ca.0, Cnsa1);
        let legacy = with_profile(&ca.0, Legacy);

        use Outcome::{NoHandshake, Refused};
        let tls13 = || sent("TLSv1.3", AES256);
        // Each upstream, and what [cnsa2, cnsa1, legacy] make of it.
        let cases: [(&str, Shape, [Outcome; 3]); 9] = [
            (
                // pingora's default offer, which `legacy` leaves alone, has no
                // ML-KEM-1024 group, so it cannot reach a cnsa2-only upstream.
                "this proxy's own listener parameters",
                cnsa2_upstream,
                [tls13(), tls13(), NoHandshake],
            ),
            (
                "ML-KEM-1024 without the P-384 hybrid",
                |a| a.set_groups_list("MLKEM1024").unwrap(),
                [tls13(), tls13(), NoHandshake],
            ),
            (
                "ML-KEM-1024 among other groups",
                |a| a.set_groups_list("X25519:SecP384r1MLKEM1024:secp256r1").unwrap(),
                [tls13(), tls13(), sent("TLSv1.3", AES256)],
            ),
            (
                "TLS 1.3 with P-384 and no ML-KEM",
                |a| a.set_groups_list("secp384r1").unwrap(),
                [NoHandshake, tls13(), tls13()],
            ),
            (
                "TLS 1.3 with X25519 and P-256 only",
                |a| a.set_groups_list("X25519MLKEM768:X25519:secp256r1").unwrap(),
                [NoHandshake, NoHandshake, tls13()],
            ),
            (
                "ML-KEM-1024 with AES-128 only",
                |a| {
                    a.set_groups_list("SecP384r1MLKEM1024:X25519").unwrap();
                    a.set_ciphersuites("TLS_AES_128_GCM_SHA256").unwrap();
                },
                [Refused, Refused, sent("TLSv1.3", "TLS_AES_128_GCM_SHA256")],
            ),
            (
                "TLS 1.2 with ECDHE on P-384 and AES-256-GCM",
                |a| {
                    a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
                    a.set_groups_list("secp384r1").unwrap();
                    a.set_cipher_list("ECDHE-RSA-AES256-GCM-SHA384").unwrap();
                },
                [
                    NoHandshake,
                    sent("TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384"),
                    sent("TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384"),
                ],
            ),
            (
                "TLS 1.2 with ECDHE on P-384 and AES-128-GCM",
                |a| {
                    a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
                    a.set_groups_list("secp384r1").unwrap();
                    a.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256").unwrap();
                },
                [
                    NoHandshake,
                    Refused,
                    sent("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256"),
                ],
            ),
            (
                // Static RSA ignores offered groups; only post-handshake check rejects it.
                "TLS 1.2 with RSA key transport",
                |a| {
                    a.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
                    a.set_cipher_list("AES256-GCM-SHA384").unwrap();
                },
                [Refused, Refused, sent("TLSv1.2", "AES256-GCM-SHA384")],
            ),
        ];
        for (upstream, shape, expected) in cases {
            for (tls, expected) in [&cnsa2, &cnsa1, &legacy].into_iter().zip(expected) {
                assert_eq!(
                    request(tls, &leaf, shape).await,
                    expected,
                    "{upstream}, under {}",
                    tls.profile().name()
                );
            }
        }
    }
}
