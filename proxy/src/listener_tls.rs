//! Listener TLS parameters (CNSA 2.0 profile):
//!
//! - TLS 1.3 only, `TLS_AES_256_GCM_SHA384` only.
//! - Key exchange: `SecP384r1MLKEM1024` or `MLKEM1024` only (no classical fallback).
//! - Handshake signatures: [`SIGNATURE_ALGORITHMS`] (SHA-384), overridable via
//!   `[proxy].tls_signature_algorithms`.
//! - `NO_TICKET`: stateful in-memory resumption instead of OpenSSL's
//!   AES-256-CBC/HMAC-SHA-256 session tickets.
//!
//! Without `signature_algorithms_cert`, strict RFC 8446 §4.2.3 clients also
//! filter their mTLS client certificate chain signatures against this list.

use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, KeyType, PKeyRef, Private};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Signer};
use pingora_core::tls::ssl::{SslContextBuilder, SslOptions, SslVersion};

/// The one TLS 1.3 cipher suite the listener offers.
pub const CIPHERSUITE: &str = "TLS_AES_256_GCM_SHA384";

/// The key-establishment groups the listener offers, in its order of
/// preference.  Also what the `cnsa2` upstream profile offers its upstream.
pub const GROUPS: &str = "SecP384r1MLKEM1024:MLKEM1024";

/// Default `[proxy].tls_signature_algorithms` (SHA-384 CNSA set).
/// `rsa_pkcs1_sha384` applies to certificate signatures only under TLS 1.3;
/// P-256 and Ed25519 keys require overriding the setting.
pub const SIGNATURE_ALGORITHMS: &str =
    "mldsa87:ecdsa_secp384r1_sha384:rsa_pss_pss_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384";

/// Apply listener TLS restrictions (blank `signature_algorithms` selects
/// [`SIGNATURE_ALGORITHMS`]). Call last on `tls`.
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

/// TLS signature scheme names [`check_key`] evaluates (including TLS 1.2-only
/// names such as `rsa_pkcs1_*`, `ecdsa_sha1`, `ecdsa_sha224`, and `dsa_*`).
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

/// Reject a listener key incompatible with the configured signature algorithms.
///
/// Without this check, OpenSSL starts up and then fails every handshake with a
/// misleading `protocol_version` alert. Handles [`KNOWN_SCHEMES`], `ML-DSA-*`
/// aliases, and OpenSSL's `?`-prefix ignore-unknown syntax; legacy `+` syntax
/// is left to OpenSSL.
pub fn check_key(key: &PKeyRef<Private>, signature_algorithms: &str) -> anyhow::Result<()> {
    // Preferred TLS 1.3 signing scheme first (SHA-384 when supported).
    let signs_with: Option<Vec<&'static str>> = match key.id() {
        Id::RSA => Some(vec![
            "rsa_pss_rsae_sha384",
            "rsa_pss_rsae_sha256",
            "rsa_pss_rsae_sha512",
        ]),
        Id::RSA_PSS => {
            let candidates = [
                ("rsa_pss_pss_sha384", MessageDigest::sha384()),
                ("rsa_pss_pss_sha256", MessageDigest::sha256()),
                ("rsa_pss_pss_sha512", MessageDigest::sha512()),
            ];
            let supported: Vec<&'static str> = candidates
                .into_iter()
                .filter(|(_, md)| {
                    Signer::new(*md, key)
                        .and_then(|mut s| {
                            s.set_rsa_padding(Padding::PKCS1_PSS)?;
                            s.set_rsa_mgf1_md(*md)?;
                            s.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
                            s.sign_oneshot_to_vec(b"")
                        })
                        .is_ok()
                })
                .map(|(name, _)| name)
                .collect();
            if supported.is_empty() {
                anyhow::bail!(
                    "the RSA-PSS key in [proxy].tls_key cannot sign with any TLS 1.3 \
                     rsa_pss_pss_* scheme (sha256, sha384, or sha512), so every handshake \
                     would fail"
                );
            }
            Some(supported)
        }
        Id::EC => match key.ec_key().ok().and_then(|ec| ec.group().curve_name()) {
            Some(Nid::SECP384R1) => Some(vec!["ecdsa_secp384r1_sha384"]),
            Some(Nid::X9_62_PRIME256V1) => Some(vec!["ecdsa_secp256r1_sha256"]),
            Some(Nid::SECP521R1) => Some(vec!["ecdsa_secp521r1_sha512"]),
            _ => None,
        },
        Id::ED25519 => Some(vec!["ed25519"]),
        Id::ED448 => Some(vec!["ed448"]),
        _ if key.is_a(KeyType::ML_DSA_87) => Some(vec!["mldsa87"]),
        _ if key.is_a(KeyType::ML_DSA_65) => Some(vec!["mldsa65"]),
        _ if key.is_a(KeyType::ML_DSA_44) => Some(vec!["mldsa44"]),
        _ => None,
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
    let covered = |schemes: &[&str]| {
        schemes.iter().any(|scheme| names.iter().any(|name| name == scheme))
    };

    if configured.is_empty() {
        let needs = match signs_with.as_deref() {
            Some(schemes) if covered(schemes) => return Ok(()),
            Some(schemes) => schemes[0],
            None if key.id() == Id::EC => "the algorithm for its curve",
            None => "the algorithm for its key type",
        };
        anyhow::bail!(
            "the key in [proxy].tls_key cannot sign with any of the default handshake signature \
             algorithms ({SIGNATURE_ALGORITHMS}), so every handshake would fail — an RSA, ECDSA \
             P-384 or ML-DSA-87 key can; to keep this key, set [proxy].tls_signature_algorithms \
             to a list that includes {needs}"
        )
    }

    let Some(schemes) = signs_with.as_deref() else {
        return Ok(());
    };
    if covered(schemes) || !all_known {
        return Ok(());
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
    use openssl::pkey::{PKey, Private};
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
            let _ = stream.write_all(b"k"); // Forces wait for TLS 1.3 post-handshake cert check.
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
        // Verify the listener enforces the profile even when clients offer other groups/versions.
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
        let rsa = test_support::any_key();
        let p384 = ec_key(Nid::SECP384R1);
        let mldsa87 = PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &[7; 32]).unwrap();
        for key in [&rsa, &p384, &mldsa87] {
            check_key(key, "").unwrap();
        }

        let p256 = ec_key(Nid::X9_62_PRIME256V1);
        let p521 = ec_key(Nid::SECP521R1);
        let ed25519 = PKey::generate_ed25519().unwrap();
        let mldsa65 = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32]).unwrap();
        for (key, needs) in [
            (&p256, "ecdsa_secp256r1_sha256"),
            (&p521, "ecdsa_secp521r1_sha512"),
            (&ed25519, "ed25519"),
            (&mldsa65, "mldsa65"),
        ] {
            let error = check_key(key, "").unwrap_err().to_string();
            assert!(error.contains("[proxy].tls_signature_algorithms"), "{error}");
            assert!(error.contains(&format!("includes {needs}")), "{error}");
            check_key(key, needs).unwrap();
        }

        let cert = certificate("proxy.test", &p256, None);
        assert!(connect(acceptor(&p256, &cert, ""), client(GROUPS)).is_err());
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

        // Kinds of key the handshake helper has no certificate for.
        let ed25519 = PKey::generate_ed25519().unwrap();
        let mldsa87 = PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &[7; 32]).unwrap();
        assert!(check_key(&ed25519, "rsa_pss_rsae_sha384").is_err());
        check_key(&ed25519, "rsa_pss_rsae_sha384:ed25519").unwrap();
        assert!(check_key(&mldsa87, "rsa_pss_rsae_sha384:ecdsa_secp384r1_sha384").is_err());
        check_key(&mldsa87, "MLDSA87").unwrap();
        check_key(&mldsa87, "ML-DSA-87").unwrap();

        // Leading '?' (ignore-unknown) and TLS 1.2-only schemes must not bypass check_key.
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

        // A SHA-256-restricted RSA-PSS key cannot satisfy the SHA-384 default list.
        let mut pss_ctx = openssl::pkey_ctx::PkeyCtx::new_id(Id::RSA_PSS).unwrap();
        pss_ctx.keygen_init().unwrap();
        pss_ctx.set_rsa_keygen_bits(2048).unwrap();
        unsafe {
            use foreign_types::{ForeignType, ForeignTypeRef};
            let md = openssl::md::Md::sha256().as_ptr() as *mut std::ffi::c_void;
            assert!(
                openssl_sys::EVP_PKEY_CTX_ctrl(
                    pss_ctx.as_ptr(),
                    openssl_sys::EVP_PKEY_RSA_PSS,
                    openssl_sys::EVP_PKEY_OP_KEYGEN,
                    openssl_sys::EVP_PKEY_CTRL_MD,
                    0,
                    md,
                ) > 0
            );
            assert!(
                openssl_sys::EVP_PKEY_CTX_ctrl(
                    pss_ctx.as_ptr(),
                    openssl_sys::EVP_PKEY_RSA_PSS,
                    openssl_sys::EVP_PKEY_OP_KEYGEN,
                    openssl_sys::EVP_PKEY_CTRL_RSA_MGF1_MD,
                    0,
                    md,
                ) > 0
            );
        }
        let pss_sha256 = pss_ctx.keygen().unwrap();
        let err = check_key(&pss_sha256, "").unwrap_err().to_string();
        assert!(err.contains("rsa_pss_pss_sha256"), "{err}");
        check_key(&pss_sha256, "rsa_pss_pss_sha256").unwrap();

        // An RSA-PSS key whose MGF1 digest mismatches its signing digest cannot
        // satisfy any TLS 1.3 rsa_pss_pss_* scheme.
        let mut mismatch_ctx = openssl::pkey_ctx::PkeyCtx::new_id(Id::RSA_PSS).unwrap();
        mismatch_ctx.keygen_init().unwrap();
        mismatch_ctx.set_rsa_keygen_bits(2048).unwrap();
        unsafe {
            use foreign_types::{ForeignType, ForeignTypeRef};
            let md256 = openssl::md::Md::sha256().as_ptr() as *mut std::ffi::c_void;
            let md384 = openssl::md::Md::sha384().as_ptr() as *mut std::ffi::c_void;
            assert!(
                openssl_sys::EVP_PKEY_CTX_ctrl(
                    mismatch_ctx.as_ptr(),
                    openssl_sys::EVP_PKEY_RSA_PSS,
                    openssl_sys::EVP_PKEY_OP_KEYGEN,
                    openssl_sys::EVP_PKEY_CTRL_MD,
                    0,
                    md256,
                ) > 0
            );
            assert!(
                openssl_sys::EVP_PKEY_CTX_ctrl(
                    mismatch_ctx.as_ptr(),
                    openssl_sys::EVP_PKEY_RSA_PSS,
                    openssl_sys::EVP_PKEY_OP_KEYGEN,
                    openssl_sys::EVP_PKEY_CTRL_RSA_MGF1_MD,
                    0,
                    md384,
                ) > 0
            );
        }
        let pss_mismatch = mismatch_ctx.keygen().unwrap();
        assert!(check_key(&pss_mismatch, "").is_err());
        assert!(
            check_key(
                &pss_mismatch,
                "rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512"
            )
            .is_err()
        );
    }

    #[test]
    fn session_tickets_are_replaced_by_server_side_sessions() {
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        assert!(!tls.options().contains(SslOptions::NO_TICKET));
        apply(&mut tls, "").unwrap();
        assert!(tls.options().contains(SslOptions::NO_TICKET));

        // End-to-end TLS 1.3 stateful resumption with mTLS enabled.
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

        // First connection establishes and caches a stateful session.
        let s1 = TcpStream::connect(address).unwrap();
        s1.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut c1 = connector.configure().unwrap();
        c1.set_verify_hostname(false);
        let mut tls1 = c1.connect("proxy.test", s1).unwrap();
        let mut buf = [0u8; 1];
        tls1.read_exact(&mut buf).unwrap();
        let saved_der = session_rx.recv_timeout(TIMEOUT).unwrap();
        assert!(!tls1.ssl().session_reused());

        // Second connection resumes that stateful session.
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
