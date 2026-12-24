//! What the proxy's listener accepts (the CNSA 2.0 profile):
//!
//! - TLS 1.3 with `TLS_AES_256_GCM_SHA384`
//! - the `SecP384r1MLKEM1024` or `MLKEM1024` group
//! - handshake signatures from [`SIGNATURE_ALGORITHMS`], or from
//!   `[proxy].tls_signature_algorithms` when it is set
//!
//! Sessions resume from the proxy's memory.  OpenSSL's session tickets are off,
//! because it encrypts them with AES-256-CBC and HMAC-SHA-256.
//!
//! The listener sends no `signature_algorithms_cert`, so strict clients also hold
//! the CA signature on their own certificate to its list (RFC 8446 §4.2.3).

use openssl::nid::Nid;
use openssl::pkey::{Id, PKeyRef, Private};
use pingora_core::tls::ssl::{SslContextBuilder, SslOptions, SslVersion};

/// The one TLS 1.3 cipher suite the listener offers.
pub const CIPHERSUITE: &str = "TLS_AES_256_GCM_SHA384";

/// The key-establishment groups the listener offers, in its order of
/// preference.  Also what the `cnsa2` upstream profile offers its upstream.
pub const GROUPS: &str = "SecP384r1MLKEM1024:MLKEM1024";

/// The default `[proxy].tls_signature_algorithms`.  mTLS clients are held to it
/// too, which is why it has two that [`check_key`] refuses for the listener's own
/// key (`mldsa87` and `rsa_pss_pss_sha384`).  In TLS 1.3, `rsa_pkcs1_sha384` is
/// only for signatures on certificates.
pub const SIGNATURE_ALGORITHMS: &str =
    "mldsa87:ecdsa_secp384r1_sha384:rsa_pss_pss_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384";

/// Restrict `tls` to the profile.  Call this last, so nothing overrides it.  A
/// blank `signature_algorithms` means [`SIGNATURE_ALGORITHMS`].
pub fn apply(tls: &mut SslContextBuilder, signature_algorithms: &str) -> anyhow::Result<()> {
    let failed = |what: &str, e| anyhow::anyhow!("cannot restrict the listener to {what}: {e}");
    tls.set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| failed("TLS 1.3", e))?;
    tls.set_ciphersuites(CIPHERSUITE)
        .map_err(|e| failed(CIPHERSUITE, e))?;
    tls.set_groups_list(GROUPS)
        .map_err(|e| failed(GROUPS, e))?;

    let configured = signature_algorithms.trim();
    if configured.is_empty() {
        tls.set_sigalgs_list(SIGNATURE_ALGORITHMS)
            .map_err(|e| failed(SIGNATURE_ALGORITHMS, e))?;
    } else {
        tls.set_sigalgs_list(configured).map_err(|_| {
            anyhow::anyhow!(
                "[proxy].tls_signature_algorithms {configured:?} is not a list of TLS \
                 signature algorithms OpenSSL knows — names are separated by colons, \
                 as in rsa_pss_rsae_sha384:ecdsa_secp384r1_sha384"
            )
        })?;
    }

    tls.set_options(SslOptions::NO_TICKET);
    Ok(())
}

/// The signature scheme names [`check_key`] understands.  Some are only for TLS
/// 1.2, so a list made of those is known not to work.
const KNOWN_SCHEMES: &[&str] = &[
    "dsa_sha1",
    "dsa_sha224",
    "dsa_sha256",
    "dsa_sha384",
    "dsa_sha512",
    "ecdsa_secp256r1_sha256",
    "ecdsa_secp384r1_sha384",
    "ecdsa_secp521r1_sha512",
    "ecdsa_sha1",
    "ecdsa_sha224",
    "ed25519",
    "ed448",
    "mldsa44",
    "mldsa65",
    "mldsa87",
    "rsa_pkcs1_sha1",
    "rsa_pkcs1_sha224",
    "rsa_pkcs1_sha256",
    "rsa_pkcs1_sha384",
    "rsa_pkcs1_sha512",
    "rsa_pss_pss_sha256",
    "rsa_pss_pss_sha384",
    "rsa_pss_pss_sha512",
    "rsa_pss_rsae_sha256",
    "rsa_pss_rsae_sha384",
    "rsa_pss_rsae_sha512",
];

fn canonical_scheme(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "ml-dsa-87" => "mldsa87".to_owned(),
        "ml-dsa-65" => "mldsa65".to_owned(),
        "ml-dsa-44" => "mldsa44".to_owned(),
        _ => lower,
    }
}

/// The TLS 1.3 schemes that `key` can sign with and DenBrowser can verify, best
/// first.  `None` if there are none.  The browser's list is in
/// `security/manager/ssl/EnabledSignatureSchemes.h` in the Firefox tree.
fn browser_schemes(key: &PKeyRef<Private>) -> Option<&'static [&'static str]> {
    match key.id() {
        Id::RSA => Some(&[
            "rsa_pss_rsae_sha384",
            "rsa_pss_rsae_sha256",
            "rsa_pss_rsae_sha512",
        ]),
        Id::EC => match key.ec_key().ok()?.group().curve_name()? {
            Nid::SECP384R1 => Some(&["ecdsa_secp384r1_sha384"]),
            Nid::X9_62_PRIME256V1 => Some(&["ecdsa_secp256r1_sha256"]),
            Nid::SECP521R1 => Some(&["ecdsa_secp521r1_sha512"]),
            _ => None,
        },
        _ => None,
    }
}

/// Reject a listener key that would fail every browser handshake, either because
/// the browser can't verify that kind of key or because `signature_algorithms`
/// has no scheme for it.
///
/// Without this, the proxy starts and each connection fails with a TLS alert that
/// doesn't point to the key.  A list with a name not in [`KNOWN_SCHEMES`], such as
/// OpenSSL's older `ECDSA+SHA256` form, is let through unchecked.
pub fn check_key(key: &PKeyRef<Private>, signature_algorithms: &str) -> anyhow::Result<()> {
    let Some(schemes) = browser_schemes(key) else {
        anyhow::bail!(
            "DenBrowser cannot verify the kind of key in [proxy].tls_key, so every browser \
             connection would fail — use an RSA or ECDSA P-384 key, or ECDSA P-256 or P-521 \
             with [proxy].tls_signature_algorithms set to allow it"
        );
    };

    let configured = signature_algorithms.trim();
    let list = if configured.is_empty() { SIGNATURE_ALGORITHMS } else { configured };
    let mut names = Vec::new();
    let mut all_known = true;
    for raw in list.split(':') {
        let trimmed = raw.trim();
        if let Some(optional) = trimmed.strip_prefix('?') {
            if optional.contains('+') {
                all_known = false;
                continue;
            }
            let name = canonical_scheme(optional);
            if KNOWN_SCHEMES.contains(&name.as_str()) {
                names.push(name);
            }
        } else {
            let name = canonical_scheme(trimmed);
            if KNOWN_SCHEMES.contains(&name.as_str()) {
                names.push(name);
            } else {
                all_known = false;
            }
        }
    }
    if !all_known || schemes.iter().any(|scheme| names.iter().any(|name| name == scheme)) {
        return Ok(());
    }

    if configured.is_empty() {
        anyhow::bail!(
            "the key in [proxy].tls_key cannot sign with any of the default handshake signature \
             algorithms ({SIGNATURE_ALGORITHMS}), so every handshake would fail — an RSA or ECDSA \
             P-384 key can; to keep this key, set [proxy].tls_signature_algorithms to a list that \
             includes {}",
            schemes[0]
        );
    }
    anyhow::bail!(
        "the key in [proxy].tls_key cannot sign with any algorithm in \
         [proxy].tls_signature_algorithms ({configured}), so every handshake would fail — \
         add {} to the list",
        schemes[0]
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::pkey::{KeyType, PKey, Private};
    use openssl::pkey_ctx::PkeyCtx;
    use openssl::ssl::{
        SslAcceptor, SslAcceptorBuilder, SslConnector, SslConnectorBuilder, SslMethod,
        SslVerifyMode,
    };
    use openssl::x509::extension::BasicConstraints;
    use openssl::x509::{X509Builder, X509NameBuilder, X509};

    use crate::test_support;

    const TIMEOUT: Duration = Duration::from_secs(10);

    fn ec_key(curve: Nid) -> PKey<Private> {
        let group = EcGroup::from_curve_name(curve).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    /// A certificate for `key`: a root when `issuer` is absent, otherwise a
    /// leaf that `issuer` signed.
    fn certificate(cn: &str, key: &PKey<Private>, issuer: Option<(&X509, &PKey<Private>)>) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let mut serial = [0u8; 8];
        openssl::rand::rand_bytes(&mut serial).unwrap();
        b.set_serial_number(&BigNum::from_slice(&serial).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(issuer.map_or(&name, |(cert, _)| cert.subject_name()))
            .unwrap();
        b.set_pubkey(key).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        b.set_not_before(&Asn1Time::from_unix(now - 60).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::from_unix(now + 3600).unwrap())
            .unwrap();
        let mut constraints = BasicConstraints::new();
        constraints.critical();
        if issuer.is_none() {
            constraints.ca();
        }
        b.append_extension(constraints.build().unwrap()).unwrap();
        b.sign(issuer.map_or(key, |(_, key)| key), test_support::digest())
            .unwrap();
        b.build()
    }

    /// An acceptor built the way `main` builds the listener's: pingora's
    /// preset first, then [`apply`].
    pub(crate) fn acceptor(
        key: &PKey<Private>,
        cert: &X509,
        signature_algorithms: &str,
    ) -> SslAcceptorBuilder {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        apply(&mut acceptor, signature_algorithms).unwrap();
        acceptor.set_certificate(cert).unwrap();
        acceptor.set_private_key(key).unwrap();
        acceptor.check_private_key().unwrap();
        acceptor
    }

    /// A client that accepts any server certificate and offers `groups`.
    fn client(groups: &str) -> SslConnectorBuilder {
        let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        connector.set_groups_list(groups).unwrap();
        connector
    }

    /// One connection.  `Ok` is the protocol version and cipher suite the
    /// client ended up with, once the server has also accepted the handshake;
    /// `Err` is whichever end refused it, the server's reason first.
    fn connect(
        acceptor: SslAcceptorBuilder,
        connector: SslConnectorBuilder,
    ) -> Result<(String, String), String> {
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            stream.set_write_timeout(Some(TIMEOUT)).unwrap();
            let mut stream = acceptor.accept(stream).map_err(|e| e.to_string())?;
            let _ = stream.write_all(b"k"); // The client reads this to learn that its certificate was accepted.
            let _ = stream.shutdown();
            Ok::<(), String>(())
        });

        let stream = TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        let mut config = connector.build().configure().unwrap();
        config.set_verify_hostname(false);
        let client = config
            .connect("proxy.test", stream)
            .map_err(|e| e.to_string())
            .and_then(|mut stream| {
                let version = stream.ssl().version_str().to_owned();
                let cipher = stream.ssl().current_cipher().unwrap().name().to_owned();
                let mut byte = [0u8; 1];
                match stream.read(&mut byte) {
                    Ok(1) => Ok((version, cipher)),
                    Ok(_) => Err("the server closed the connection".to_owned()),
                    Err(e) => Err(e.to_string()),
                }
            });
        server.join().unwrap()?;
        client
    }

    fn cnsa() -> Result<(String, String), String> {
        Ok(("TLSv1.3".to_owned(), CIPHERSUITE.to_owned()))
    }

    #[test]
    fn a_client_with_either_ml_kem_1024_group_connects() {
        let key = test_support::rsa_key();
        let cert = certificate("proxy.test", &key, None);
        // A client may offer more than the profile; the listener picks from it.
        for groups in [
            "SecP384r1MLKEM1024",
            "SecP384r1MLKEM1024:secp384r1",
            "X25519MLKEM768:X25519:secp256r1:secp384r1:SecP384r1MLKEM1024",
            "MLKEM1024",
        ] {
            assert_eq!(connect(acceptor(&key, &cert, ""), client(groups)), cnsa(), "{groups}");
        }
    }

    #[test]
    fn a_client_without_an_ml_kem_1024_group_is_refused() {
        let key = test_support::rsa_key();
        let cert = certificate("proxy.test", &key, None);
        for groups in [
            "X25519MLKEM768:X25519:secp256r1:secp384r1",
            "secp384r1",
            "X25519",
            "MLKEM768",
        ] {
            let refused = connect(acceptor(&key, &cert, ""), client(groups));
            assert!(refused.is_err(), "{groups}: {refused:?}");
        }
        let mut stock = SslConnector::builder(SslMethod::tls()).unwrap();
        stock.set_verify(SslVerifyMode::NONE);
        assert!(connect(acceptor(&key, &cert, ""), stock).is_err());
    }

    #[test]
    fn older_protocol_versions_and_other_cipher_suites_are_refused() {
        let key = test_support::rsa_key();
        let cert = certificate("proxy.test", &key, None);

        let mut tls12 = client(GROUPS);
        tls12.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        let refused = connect(acceptor(&key, &cert, ""), tls12);
        assert!(refused.is_err(), "TLS 1.2: {refused:?}");

        for suite in ["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"] {
            let mut other = client(GROUPS);
            other.set_ciphersuites(suite).unwrap();
            let refused = connect(acceptor(&key, &cert, ""), other);
            assert!(refused.is_err(), "{suite}: {refused:?}");
        }

        let mut prefers_128 = client(GROUPS);
        prefers_128
            .set_ciphersuites("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384")
            .unwrap();
        assert_eq!(connect(acceptor(&key, &cert, ""), prefers_128), cnsa());
    }

    #[test]
    fn the_listener_certificate_needs_a_key_the_signature_algorithms_cover() {
        let p384 = ec_key(Nid::SECP384R1);
        let cert = certificate("proxy.test", &p384, None);
        assert_eq!(connect(acceptor(&p384, &cert, ""), client(GROUPS)), cnsa());

        let p256 = ec_key(Nid::X9_62_PRIME256V1);
        let cert = certificate("proxy.test", &p256, None);
        let refused = connect(acceptor(&p256, &cert, ""), client(GROUPS));
        assert!(refused.is_err(), "{refused:?}");
        let named = format!("{SIGNATURE_ALGORITHMS}:ecdsa_secp256r1_sha256");
        assert_eq!(connect(acceptor(&p256, &cert, &named), client(GROUPS)), cnsa());
    }

    #[test]
    fn a_client_certificate_needs_a_key_the_signature_algorithms_cover() {
        let server_key = test_support::rsa_key();
        let server_cert = certificate("proxy.test", &server_key, None);
        let ca_key = test_support::rsa_key();
        let ca = certificate("User CA", &ca_key, None);

        let attempt = |key: &PKey<Private>, signature_algorithms: &str| {
            let leaf = certificate("alice", key, Some((&ca, &ca_key)));
            let mut acceptor = acceptor(&server_key, &server_cert, signature_algorithms);
            acceptor.cert_store_mut().add_cert(ca.clone()).unwrap();
            acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
            let mut connector = client(GROUPS);
            connector.set_certificate(&leaf).unwrap();
            connector.set_private_key(key).unwrap();
            connect(acceptor, connector)
        };

        assert_eq!(attempt(&test_support::rsa_key(), ""), cnsa());
        assert_eq!(attempt(&ec_key(Nid::SECP384R1), ""), cnsa());

        let p256 = ec_key(Nid::X9_62_PRIME256V1);
        let refused = attempt(&p256, "");
        assert!(refused.is_err(), "{refused:?}");
        let named = format!("{SIGNATURE_ALGORITHMS}:ecdsa_secp256r1_sha256");
        assert_eq!(attempt(&p256, &named), cnsa());
    }

    #[test]
    fn a_blank_setting_selects_the_default_signature_algorithms() {
        let key = test_support::rsa_key();
        let cert = certificate("proxy.test", &key, None);
        for blank in ["", "  ", "\t\n"] {
            assert_eq!(connect(acceptor(&key, &cert, blank), client(GROUPS)), cnsa());
        }
    }

    #[test]
    fn an_unknown_signature_algorithm_names_the_setting() {
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        for list in ["rsa_pss_rsae_sha384:not_an_algorithm", "sha384", ":"] {
            let error = apply(&mut tls, list).unwrap_err().to_string();
            assert!(error.contains("[proxy].tls_signature_algorithms"), "{list}: {error}");
        }
    }

    #[test]
    fn a_listener_key_the_default_algorithms_cannot_use_is_refused_at_startup() {
        for key in [&test_support::any_key(), &ec_key(Nid::SECP384R1)] {
            check_key(key, "").unwrap();
        }

        let p256 = ec_key(Nid::X9_62_PRIME256V1);
        let p521 = ec_key(Nid::SECP521R1);
        for (key, needs) in [
            (&p256, "ecdsa_secp256r1_sha256"),
            (&p521, "ecdsa_secp521r1_sha512"),
        ] {
            let error = check_key(key, "").unwrap_err().to_string();
            assert!(error.contains("[proxy].tls_signature_algorithms"), "{error}");
            assert!(error.contains(&format!("includes {needs}")), "{error}");
            check_key(key, needs).unwrap();
        }

        let cert = certificate("proxy.test", &p256, None);
        assert!(connect(acceptor(&p256, &cert, ""), client(GROUPS)).is_err());
    }

    /// The TLS 1.3 handshake schemes the browser offers (see [`browser_schemes`]).
    const BROWSER_SCHEMES: &str = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:\
        ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512";

    fn browser() -> SslConnectorBuilder {
        let mut connector = client("SecP384r1MLKEM1024");
        connector.set_sigalgs_list(BROWSER_SCHEMES).unwrap();
        connector
    }

    #[test]
    fn a_listener_key_the_browser_cannot_verify_is_refused_whatever_the_list() {
        let seeded = |kind| PKey::private_key_from_seed(None, kind, None, &[7; 32]).unwrap();
        let mut pss = PkeyCtx::new_id(Id::RSA_PSS).unwrap();
        pss.keygen_init().unwrap();
        pss.set_rsa_keygen_bits(2048).unwrap();

        let ca_key = test_support::rsa_key();
        let ca = certificate("Proxy CA", &ca_key, None);
        for (key, scheme) in [
            (seeded(KeyType::ML_DSA_87), "mldsa87"),
            (seeded(KeyType::ML_DSA_65), "mldsa65"),
            (PKey::generate_ed25519().unwrap(), "ed25519"),
            (PKey::generate_ed448().unwrap(), "ed448"),
            (pss.keygen().unwrap(), "rsa_pss_pss_sha384"),
        ] {
            for list in ["", scheme, "ECDSA+SHA256"] {
                let error = check_key(&key, list).unwrap_err().to_string();
                assert!(error.contains("DenBrowser cannot verify"), "{scheme} {list:?}: {error}");
            }
            // Another client can connect to a listener with this key.
            let cert = certificate("proxy.test", &key, Some((&ca, &ca_key)));
            assert_eq!(connect(acceptor(&key, &cert, scheme), client(GROUPS)), cnsa(), "{scheme}");
            let refused = connect(acceptor(&key, &cert, scheme), browser());
            assert!(refused.is_err(), "{scheme}: {refused:?}");
        }
        assert!(check_key(&ec_key(Nid::SECP256K1), "").is_err());

        // The browser can connect with each kind of key the check accepts.
        for (key, list) in [
            (test_support::rsa_key(), ""),
            (ec_key(Nid::SECP384R1), ""),
            (ec_key(Nid::X9_62_PRIME256V1), "ecdsa_secp256r1_sha256"),
            (ec_key(Nid::SECP521R1), "ecdsa_secp521r1_sha512"),
        ] {
            check_key(&key, list).unwrap();
            let cert = certificate("proxy.test", &key, None);
            assert_eq!(connect(acceptor(&key, &cert, list), browser()), cnsa(), "{list}");
        }
    }

    #[test]
    fn a_listener_key_the_configured_algorithms_cannot_use_is_refused_at_startup() {
        let rsa = test_support::rsa_key();
        let p256 = ec_key(Nid::X9_62_PRIME256V1);
        let p384 = ec_key(Nid::SECP384R1);
        let p521 = ec_key(Nid::SECP521R1);

        let cases: [(&PKey<Private>, &str, Option<&str>); 9] = [
            (&p256, "rsa_pss_rsae_sha384", Some("ecdsa_secp256r1_sha256")),
            (&p256, "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384", Some("ecdsa_secp256r1_sha256")),
            (&p256, "rsa_pss_rsae_sha384:ecdsa_secp256r1_sha256", None),
            (&p384, "ecdsa_secp256r1_sha256", Some("ecdsa_secp384r1_sha384")),
            (&p521, "ecdsa_secp384r1_sha384", Some("ecdsa_secp521r1_sha512")),
            (&p521, "ecdsa_secp521r1_sha512", None),
            (&rsa, "ecdsa_secp384r1_sha384", Some("rsa_pss_rsae_sha384")),
            // TLS 1.3 never signs a handshake with PKCS #1 v1.5.
            (&rsa, "rsa_pkcs1_sha384", Some("rsa_pss_rsae_sha384")),
            (&rsa, "rsa_pss_rsae_sha256", None),
        ];
        for (key, list, wants) in cases {
            let verdict = check_key(key, list);
            match wants {
                Some(scheme) => {
                    let error = verdict.unwrap_err().to_string();
                    assert!(error.contains("[proxy].tls_signature_algorithms"), "{list}: {error}");
                    let asks = format!("add {scheme} to the list");
                    assert!(error.contains(&asks), "{list}: {error}");
                }
                None => verdict.unwrap_or_else(|e| panic!("{list}: {e}")),
            }
            // OpenSSL agrees with every verdict.
            let cert = certificate("proxy.test", key, None);
            let handshake = connect(acceptor(key, &cert, list), client(GROUPS));
            assert_eq!(handshake.is_ok(), wants.is_none(), "{list}: {handshake:?}");
        }

        // Legacy OpenSSL `+` syntax is left unjudged.
        let legacy = "ECDSA+SHA256:RSA-PSS+SHA384";
        check_key(&p256, legacy).unwrap();
        let cert = certificate("proxy.test", &p256, None);
        assert_eq!(connect(acceptor(&p256, &cert, legacy), client(GROUPS)), cnsa());

        // A leading '?' or a TLS 1.2-only scheme does not get a key past the check.
        assert!(check_key(&p256, "?mldsa87:rsa_pss_rsae_sha384").is_err());
        assert!(check_key(&p256, "?:rsa_pss_rsae_sha384").is_err());
        assert!(check_key(&p256, "?future_alg:rsa_pss_rsae_sha384").is_err());
        assert!(check_key(&p256, "? ecdsa_secp256r1_sha256").is_err());
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        assert!(apply(&mut tls, "? ecdsa_secp256r1_sha256").is_err());
        check_key(&p256, "?ECDSA+SHA256").unwrap();
        assert!(check_key(&rsa, "rsa_pkcs1_sha1").is_err());
        assert!(check_key(&rsa, "rsa_pkcs1_sha384:ecdsa_sha1").is_err());
        assert!(check_key(&rsa, "ML-DSA-87").is_err());
    }

    #[test]
    fn session_tickets_are_replaced_by_server_side_sessions() {
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        assert!(!tls.options().contains(SslOptions::NO_TICKET));
        apply(&mut tls, "").unwrap();
        assert!(tls.options().contains(SslOptions::NO_TICKET));

        // Resume a real session, with client certificates on.
        let server_key = test_support::rsa_key();
        let server_cert = certificate("proxy.test", &server_key, None);
        let ca_key = test_support::rsa_key();
        let ca = certificate("User CA", &ca_key, None);
        let leaf_key = test_support::rsa_key();
        let leaf = certificate("alice", &leaf_key, Some((&ca, &ca_key)));

        let mut acc = acceptor(&server_key, &server_cert, "");
        acc.cert_store_mut().add_cert(ca.clone()).unwrap();
        acc.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        acc.set_session_id_context(b"denbrowser-proxy").unwrap();
        let acc = acc.build();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(TIMEOUT)).unwrap();
                stream.set_write_timeout(Some(TIMEOUT)).unwrap();
                let mut stream = acc.accept(stream).unwrap();
                let _ = stream.write_all(b"k");
                let _ = stream.shutdown();
            }
        });

        let mut connector = client(GROUPS);
        connector.set_certificate(&leaf).unwrap();
        connector.set_private_key(&leaf_key).unwrap();
        let (session_tx, session_rx) = std::sync::mpsc::channel();
        connector.set_new_session_callback(move |_, sess| {
            let _ = session_tx.send(sess.to_der().unwrap());
        });
        connector.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::CLIENT);
        let connector = connector.build();

        // The first connection creates the session.
        let s1 = TcpStream::connect(address).unwrap();
        s1.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut c1 = connector.configure().unwrap();
        c1.set_verify_hostname(false);
        let mut tls1 = c1.connect("proxy.test", s1).unwrap();
        let mut buf = [0u8; 1];
        tls1.read_exact(&mut buf).unwrap();
        let saved_der = session_rx.recv_timeout(TIMEOUT).unwrap();
        assert!(!tls1.ssl().session_reused());

        // The second resumes it.
        let s2 = TcpStream::connect(address).unwrap();
        s2.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut c2 = connector.configure().unwrap();
        c2.set_verify_hostname(false);
        let saved = openssl::ssl::SslSession::from_der(&saved_der).unwrap();
        unsafe {
            c2.set_session(&saved).unwrap();
        }
        let mut tls2 = c2.connect("proxy.test", s2).unwrap();
        tls2.read_exact(&mut buf).unwrap();
        assert!(tls2.ssl().session_reused(), "expected TLS 1.3 session resumption");
        server.join().unwrap();
    }
}
