//! The TLS parameters of the listener: what a browser, or any other client,
//! must negotiate to reach this proxy.
//!
//! There is one set, the CNSA 2.0 algorithms as far as TLS 1.3 carries them
//! today, and no setting relaxes the first three:
//!
//! - **TLS 1.3** only.
//! - **`TLS_AES_256_GCM_SHA384`** only, which also makes SHA-384 the hash of
//!   the handshake's key schedule.
//! - **ML-KEM-1024** for key establishment: `SecP384r1MLKEM1024`, its hybrid
//!   with ECDH on P-384, which is the group DenBrowser offers (patch 027), or
//!   `MLKEM1024` on its own for a client that has it.  There is no classical
//!   group to fall back to, so a client without ML-KEM-1024 cannot connect.
//! - **Handshake signatures over SHA-384**, from [`SIGNATURE_ALGORITHMS`]: the
//!   algorithms this proxy signs its own handshake with and accepts from a
//!   client certificate.  Which one applies follows from the key in the
//!   certificate, and certificates come from a CA the operator may not
//!   control, so this is the one parameter with a setting:
//!   `[proxy].tls_signature_algorithms`.
//! - **Resumption from server-side state**, not session tickets.  OpenSSL
//!   protects a ticket with AES-256-CBC and HMAC-SHA-256 under a key of its
//!   own, which would put a session's secrets behind SHA-256; with tickets off
//!   the client is handed a reference to a session this process keeps in
//!   memory.  A resumed TLS 1.3 handshake still runs a fresh key exchange in
//!   one of the groups above.
//!
//! What a certificate's own key and its CA's signature may be is not decided
//! here.  The list restricts the signatures made *during the handshake*; the
//! chains are verified as before (see `mtls`).

use openssl::nid::Nid;
use openssl::pkey::{Id, KeyType, PKeyRef, Private};
use pingora_core::tls::ssl::{SslContextBuilder, SslOptions, SslVersion};

/// The one TLS 1.3 cipher suite the listener offers.
pub const CIPHERSUITE: &str = "TLS_AES_256_GCM_SHA384";

/// The key-establishment groups the listener offers, in its order of
/// preference.  Also what the `cnsa2` upstream profile offers its upstream.
pub const GROUPS: &str = "SecP384r1MLKEM1024:MLKEM1024";

/// The default for `[proxy].tls_signature_algorithms`: ML-DSA-87, and the
/// CNSA 1.0 algorithms of RFC 9151 for the certificates in use until then
/// (ECDSA on P-384, and RSA of any size as RSASSA-PSS), all over SHA-384.
/// `rsa_pkcs1_sha384` can only sign certificates under TLS 1.3, never a
/// handshake; it is listed for a client that reads this list as the
/// certificate signatures the server accepts.
///
/// A P-256 or Ed25519 key can produce none of these, so a certificate with
/// such a key needs its algorithm named in the setting.
pub const SIGNATURE_ALGORITHMS: &str =
    "mldsa87:ecdsa_secp384r1_sha384:rsa_pss_pss_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384";

/// Restrict `tls` to the parameters above.  `signature_algorithms` is
/// `[proxy].tls_signature_algorithms`; blank selects [`SIGNATURE_ALGORITHMS`].
///
/// Call it after anything else that sets a protocol version, cipher suite,
/// group or signature algorithm on `tls`, since the last call wins.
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
        // OpenSSL says no more than that it failed, so its error adds nothing.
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

/// The TLS signature scheme names [`check_key`] can reason about: for each one
/// it knows which kind of key signs a TLS 1.3 handshake with it.  `rsa_pkcs1_*`
/// is here because no key does; TLS 1.3 keeps it for the signatures inside
/// certificates.
const KNOWN_SCHEMES: &[&str] = &[
    "ecdsa_secp256r1_sha256",
    "ecdsa_secp384r1_sha384",
    "ecdsa_secp521r1_sha512",
    "ed25519",
    "ed448",
    "mldsa44",
    "mldsa65",
    "mldsa87",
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

/// Refuse a listener key that the signature algorithms in force cannot sign a
/// handshake with.
///
/// OpenSSL accepts such a key and then fails every handshake, without saying
/// why.  Left with no key it can sign a TLS 1.3 handshake with, it counts
/// TLS 1.3 as unavailable on this TLS 1.3-only listener: the log says
/// "unsupported protocol" and the client is sent a `protocol_version` alert.
/// Nothing in that points at the key or at the setting, so the mismatch is
/// caught here, when the proxy starts.
///
/// Against the default list the answer is always known.  Against a list from
/// `[proxy].tls_signature_algorithms` it is known when every name in the list
/// is one of [`KNOWN_SCHEMES`] and the key is of a kind listed below.  A list
/// in OpenSSL's other notation (`ECDSA+SHA256`), or a key of another kind, is
/// left for OpenSSL to judge.
pub fn check_key(key: &PKeyRef<Private>, signature_algorithms: &str) -> anyhow::Result<()> {
    // The schemes this key can sign a TLS 1.3 handshake with, the one of the
    // SHA-384 profile first.  TLS 1.3 ties an ECDSA key to the hash of its
    // curve, and an RSA key to RSASSA-PSS.
    let signs_with: Option<&[&str]> = match key.id() {
        Id::RSA => Some(&["rsa_pss_rsae_sha384", "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha512"]),
        Id::RSA_PSS => Some(&["rsa_pss_pss_sha384", "rsa_pss_pss_sha256", "rsa_pss_pss_sha512"]),
        Id::EC => match key.ec_key().ok().and_then(|ec| ec.group().curve_name()) {
            Some(Nid::SECP384R1) => Some(&["ecdsa_secp384r1_sha384"]),
            Some(Nid::X9_62_PRIME256V1) => Some(&["ecdsa_secp256r1_sha256"]),
            Some(Nid::SECP521R1) => Some(&["ecdsa_secp521r1_sha512"]),
            _ => None,
        },
        Id::ED25519 => Some(&["ed25519"]),
        Id::ED448 => Some(&["ed448"]),
        _ if key.is_a(KeyType::ML_DSA_87) => Some(&["mldsa87"]),
        _ if key.is_a(KeyType::ML_DSA_65) => Some(&["mldsa65"]),
        _ if key.is_a(KeyType::ML_DSA_44) => Some(&["mldsa44"]),
        _ => None,
    };

    let configured = signature_algorithms.trim();
    let list = if configured.is_empty() { SIGNATURE_ALGORITHMS } else { configured };
    let names: Vec<String> = list.split(':').map(|name| name.trim().to_ascii_lowercase()).collect();
    let covered = |schemes: &[&str]| {
        schemes.iter().any(|scheme| names.iter().any(|name| name == scheme))
    };

    if configured.is_empty() {
        let needs = match signs_with {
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

    let Some(schemes) = signs_with else {
        return Ok(());
    };
    if covered(schemes) || !names.iter().all(|name| KNOWN_SCHEMES.contains(&name.as_str())) {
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
            // One byte, so the client can tell an accepted handshake from one
            // refused after its own side had finished (a TLS 1.3 server judges
            // a client certificate only then).
            let _ = stream.write_all(b"k");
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
        // The hybrid alone is what DenBrowser offers a proxy (patch 027).  The
        // two lists after it add groups the listener never selects: a
        // classical one beside the hybrid, then a stock browser's whole list
        // with the hybrid last, which costs a HelloRetryRequest and changes
        // nothing else.  Each of these clients also offers TLS 1.2 and the
        // other TLS 1.3 cipher suites, and still ends up on the profile: the
        // listener is what enforces it, not what the client leaves out.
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
            // What Firefox and Chrome offer today, and CNSA 1.0's group.
            "X25519MLKEM768:X25519:secp256r1:secp384r1",
            "secp384r1",
            "X25519",
            "MLKEM768",
        ] {
            let refused = connect(acceptor(&key, &cert, ""), client(groups));
            assert!(refused.is_err(), "{groups}: {refused:?}");
        }
        // OpenSSL's own default list has no ML-KEM-1024 group either.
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

        // The suite is the server's choice even when the client prefers another.
        let mut prefers_128 = client(GROUPS);
        prefers_128
            .set_ciphersuites("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384")
            .unwrap();
        assert_eq!(connect(acceptor(&key, &cert, ""), prefers_128), cnsa());
    }

    #[test]
    fn the_listener_certificate_needs_a_key_the_signature_algorithms_cover() {
        // RSA is covered by `a_client_with_either_ml_kem_1024_group_connects`.
        let p384 = ec_key(Nid::SECP384R1);
        let cert = certificate("proxy.test", &p384, None);
        assert_eq!(connect(acceptor(&p384, &cert, ""), client(GROUPS)), cnsa());

        // A P-256 key can only sign as ecdsa_secp256r1_sha256, which the
        // default list leaves out: every handshake fails until it is named.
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

        // What the browser does with a certificate: present it when asked.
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
            // Naming algorithms is taking responsibility for them.
            check_key(key, needs).unwrap();
        }

        // The check and OpenSSL agree on the case that matters most: the
        // default list really does leave a P-256 listener unable to answer.
        let cert = certificate("proxy.test", &p256, None);
        assert!(connect(acceptor(&p256, &cert, ""), client(GROUPS)).is_err());
    }

    #[test]
    fn a_listener_key_the_configured_algorithms_cannot_use_is_refused_at_startup() {
        let rsa = test_support::rsa_key();
        let p256 = ec_key(Nid::X9_62_PRIME256V1);
        let p384 = ec_key(Nid::SECP384R1);
        let p521 = ec_key(Nid::SECP521R1);

        // Key, configured list, and the algorithm the refusal should ask for;
        // `None` where the list covers the key.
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
            // OpenSSL has the last word, and it agrees with every verdict:
            // the handshake fails exactly where the check refuses.
            let cert = certificate("proxy.test", key, None);
            let handshake = connect(acceptor(key, &cert, list), client(GROUPS));
            assert_eq!(handshake.is_ok(), wants.is_none(), "{list}: {handshake:?}");
        }

        // A list the check cannot read is not judged.  This one is in
        // OpenSSL's other notation and does cover the key.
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
    }

    #[test]
    fn session_tickets_are_replaced_by_server_side_sessions() {
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        assert!(!tls.options().contains(SslOptions::NO_TICKET));
        apply(&mut tls, "").unwrap();
        assert!(tls.options().contains(SslOptions::NO_TICKET));
    }
}
