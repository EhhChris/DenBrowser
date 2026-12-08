//! Outbound TLS, loaded once at startup and applied to each upstream peer:
//! which CAs authenticate the upstream, whether its hostname is checked, and
//! whether this proxy presents a client certificate of its own.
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

use std::sync::Arc;

use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::{X509PurposeId, X509StoreContext};
use pingora_core::protocols::tls::CaType;
use pingora_core::tls::pkey::{PKey, Private};
use pingora_core::tls::x509::X509;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::utils::tls::CertKey;
use tracing::warn;

use crate::config::ProxyConfig;

/// OpenSSL's `X509_V_ERR_INVALID_PURPOSE`, which the `openssl` crate does not
/// name: the certificate's own extensions rule out the requested use.
const INVALID_PURPOSE: i32 = 26;

#[derive(Debug)]
pub struct UpstreamTls {
    ca_certs: Option<Arc<CaType>>,
    client_cert: Option<Arc<CertKey>>,
    verify_hostname: bool,
    insecure: bool,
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
        })
    }

    /// Pingora installs `ca` as the connection's certificate verification store;
    /// it does not add these certificates to the connector's default roots.
    ///
    /// With `verify_cert` on and `verify_hostname` off, Pingora still verifies
    /// the chain and only leaves the name unchecked.  Pingora keys connection
    /// reuse on the client certificate, so a pooled connection is never shared
    /// between peers that present different ones.
    pub fn apply(&self, peer: &mut HttpPeer) {
        peer.options.ca = self.ca_certs.clone();
        peer.options.verify_cert = !self.insecure;
        peer.options.verify_hostname = !self.insecure && self.verify_hostname;
        peer.client_cert_key = self.client_cert.clone();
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

    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
    use openssl::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    };
    use openssl::x509::{X509Builder, X509NameBuilder};
    use pingora_core::connectors::{ConnectorOptions, TransportConnector};
    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;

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
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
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
        b.sign(issuer.map_or(&key, |ca| &ca.1), MessageDigest::sha256())
            .unwrap();
        (b.build(), key)
    }

    /// The `tls_key` argument for a config that presents no client certificate,
    /// where it goes unused.
    fn unused_key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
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

    /// Exercise the real Pingora connection path against a local TLS server
    /// presenting `server_cert`.  With `client_ca`, that server requires a
    /// client certificate chaining to it, as Apache's `SSLVerifyClient require`
    /// does.  Both the async connection and the blocking OpenSSL server
    /// handshake have timeouts, and every server accepts one connection on an
    /// ephemeral port.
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
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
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

        let mut options = ConnectorOptions::new(1);
        options.ca_file = connector_ca;
        let connector = TransportConnector::new(Some(options));
        let mut peer = HttpPeer::new(address, true, HOSTNAME.into());
        peer.options.connection_timeout = Some(TIMEOUT);
        tls.apply(&mut peer);
        let connected = timeout(TIMEOUT, connector.new_stream(&peer))
            .await
            .expect("upstream handshake timed out");
        let client = match connected {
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
}
