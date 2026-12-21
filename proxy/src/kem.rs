//! ML-KEM-1024 (FIPS 203), the key establishment behind attestation tokens.
//!
//! For every request the browser encapsulates a fresh shared secret to this
//! proxy's public key and puts the resulting ciphertext at the front of its
//! token; the proxy recovers the secret with the private key (see `attest`).
//! ML-KEM-1024 is the key-establishment algorithm of CNSA 2.0.
//!
//! Keys are parsed by OpenSSL, so `[attestation] private_key` is the PKCS#8 PEM
//! that `openssl genpkey -algorithm ML-KEM-1024` writes, in any of the
//! encodings OpenSSL reads: the 64-byte seed, the expanded key, or both.
//!
//! The `openssl` crate wraps key parsing but not the KEM operations
//! themselves, so [`decapsulate`](DecapsulationKey::decapsulate) and
//! [`encapsulate`](EncapsulationKey::encapsulate) call `EVP_PKEY_decapsulate`
//! and `EVP_PKEY_encapsulate` through `openssl-sys`.  They are the proxy's only
//! `unsafe` code.

use std::ptr;

use foreign_types::ForeignType;
use openssl::error::ErrorStack;
use openssl::pkey::{KeyType, PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;

/// Bytes in an ML-KEM-1024 ciphertext (FIPS 203, table 3).
pub const CIPHERTEXT_LEN: usize = 1568;

/// Bytes in the shared secret, the same for every ML-KEM parameter set.
pub const SHARED_SECRET_LEN: usize = 32;

/// The secret both sides hold after one encapsulation.
pub type SharedSecret = [u8; SHARED_SECRET_LEN];

/// `Err` with OpenSSL's queued errors unless `ret`, the return value of an EVP
/// call, reports success.
fn cvt(ret: std::ffi::c_int) -> Result<(), ErrorStack> {
    if ret > 0 {
        Ok(())
    } else {
        Err(ErrorStack::get())
    }
}

/// An ML-KEM-1024 private key: what `[attestation] private_key` holds.
pub struct DecapsulationKey(PKey<Private>);

impl DecapsulationKey {
    /// Parse an unencrypted PKCS#8 PEM and check that the key can do its job.
    ///
    /// The last step is a round trip through the key's own public half.  It
    /// costs well under a millisecond and turns an OpenSSL without a working
    /// ML-KEM into a startup failure rather than a 403 for every request.
    pub fn from_pem(pem: &[u8]) -> anyhow::Result<Self> {
        // OpenSSL calls this only for an encrypted key.  Answering it, rather
        // than passing no callback, keeps OpenSSL from prompting on the
        // terminal, where a foreground run would block (see `tls_key`).
        let mut encrypted = false;
        let parsed = PKey::private_key_from_pem_callback(pem, |_| {
            encrypted = true;
            Ok(0)
        });
        let key = match parsed {
            Ok(key) => key,
            Err(_) if encrypted => anyhow::bail!(
                "the key is encrypted — an attestation key has no passphrase setting, \
                 so store it unencrypted and protect the file itself"
            ),
            Err(e) => return Err(e.into()),
        };
        if !key.is_a(KeyType::ML_KEM_1024) {
            anyhow::bail!(
                "not an ML-KEM-1024 private key — generate one with \
                 scripts/gen-attest-key.sh and build the browser with its public key"
            );
        }
        let key = Self(key);
        key.check_round_trip()
            .map_err(|e| anyhow::anyhow!("the key failed an ML-KEM-1024 round trip: {e}"))?;
        Ok(key)
    }

    /// Encapsulate to this key's public half and decapsulate the result.
    fn check_round_trip(&self) -> anyhow::Result<()> {
        let (ciphertext, sent) = self.encapsulation_key()?.encapsulate()?;
        let received = self.decapsulate(&ciphertext)?;
        if !openssl::memcmp::eq(&sent, &received) {
            anyhow::bail!("decapsulation returned a different secret than encapsulation");
        }
        Ok(())
    }

    /// The public half, as the browser build embeds it.
    pub fn encapsulation_key(&self) -> Result<EncapsulationKey, ErrorStack> {
        let spki = self.0.public_key_to_der()?;
        PKey::public_key_from_der(&spki).map(EncapsulationKey)
    }

    /// Whether `other` is the same key pair, however its file is encoded.
    pub fn same_key(&self, other: &Self) -> bool {
        self.0.public_eq(&other.0)
    }

    /// Recover the shared secret `ciphertext` was encapsulated with.
    ///
    /// ML-KEM rejects implicitly: a ciphertext that was not made for this key
    /// still yields a secret, one that is pseudorandom and unknown to whoever
    /// made the ciphertext.  So for a well-sized input this returns `Ok`
    /// either way, and the caller learns of a wrong key only when the secret
    /// fails to authenticate what it was meant to protect.  `Err` is a
    /// ciphertext of the wrong length or a failure inside OpenSSL.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, ErrorStack> {
        let ctx = PkeyCtx::new(&self.0)?;
        let mut secret = [0u8; SHARED_SECRET_LEN];
        let mut secret_len = secret.len();
        // SAFETY: `ctx` is a valid EVP_PKEY_CTX for the whole block.  `secret`
        // is writable for `secret_len` bytes, which is what OpenSSL is told,
        // and `ciphertext` is readable for the length passed with it.  OpenSSL
        // keeps none of these pointers past the call.
        unsafe {
            cvt(openssl_sys::EVP_PKEY_decapsulate_init(
                ctx.as_ptr(),
                ptr::null(),
            ))?;
            cvt(openssl_sys::EVP_PKEY_decapsulate(
                ctx.as_ptr(),
                secret.as_mut_ptr(),
                &mut secret_len,
                ciphertext.as_ptr(),
                ciphertext.len(),
            ))?;
        }
        if secret_len != SHARED_SECRET_LEN {
            // Not ML-KEM, then; `from_pem` rules that out.
            return Err(ErrorStack::get());
        }
        Ok(secret)
    }
}

/// An ML-KEM-1024 public key: what the browser build embeds for its proxy.
pub struct EncapsulationKey(PKey<Public>);

impl EncapsulationKey {
    /// A fresh shared secret and the ciphertext that carries it to the holder
    /// of the private key.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SharedSecret), ErrorStack> {
        let ctx = PkeyCtx::new(&self.0)?;
        let mut ciphertext = vec![0u8; CIPHERTEXT_LEN];
        let mut ciphertext_len = ciphertext.len();
        let mut secret = [0u8; SHARED_SECRET_LEN];
        let mut secret_len = secret.len();
        // SAFETY: as in `decapsulate`: `ctx` is valid for the whole block, and
        // each buffer is writable for the length OpenSSL is given for it.
        unsafe {
            cvt(openssl_sys::EVP_PKEY_encapsulate_init(
                ctx.as_ptr(),
                ptr::null(),
            ))?;
            cvt(openssl_sys::EVP_PKEY_encapsulate(
                ctx.as_ptr(),
                ciphertext.as_mut_ptr(),
                &mut ciphertext_len,
                secret.as_mut_ptr(),
                &mut secret_len,
            ))?;
        }
        if ciphertext_len != CIPHERTEXT_LEN || secret_len != SHARED_SECRET_LEN {
            return Err(ErrorStack::get());
        }
        Ok((ciphertext, secret))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    impl DecapsulationKey {
        /// A fresh key pair.
        pub(crate) fn generate() -> Self {
            let mut seed = [0u8; 64];
            openssl::rand::rand_bytes(&mut seed).unwrap();
            Self(PKey::private_key_from_seed(None, KeyType::ML_KEM_1024, None, &seed).unwrap())
        }

        /// PKCS#8 PEM, the form `[attestation] private_key` names.
        pub(crate) fn to_pem(&self) -> String {
            String::from_utf8(self.0.private_key_to_pem_pkcs8().unwrap()).unwrap()
        }
    }

    impl EncapsulationKey {
        /// SubjectPublicKeyInfo DER, the form `build.sh` embeds in the browser.
        pub(crate) fn to_spki_der(&self) -> Vec<u8> {
            self.0.public_key_to_der().unwrap()
        }
    }

    #[test]
    fn a_round_trip_yields_the_same_secret() {
        let key = DecapsulationKey::generate();
        let (ciphertext, sent) = key.encapsulation_key().unwrap().encapsulate().unwrap();
        assert_eq!(ciphertext.len(), CIPHERTEXT_LEN);
        assert_eq!(key.decapsulate(&ciphertext).unwrap(), sent);
    }

    #[test]
    fn two_encapsulations_differ() {
        let public = DecapsulationKey::generate().encapsulation_key().unwrap();
        let (first_ct, first) = public.encapsulate().unwrap();
        let (second_ct, second) = public.encapsulate().unwrap();
        assert_ne!(first_ct, second_ct);
        assert_ne!(first, second);
    }

    #[test]
    fn another_keys_ciphertext_yields_an_unrelated_secret() {
        // Implicit rejection: no error, and nothing the sender could predict.
        let key = DecapsulationKey::generate();
        let other = DecapsulationKey::generate();
        let (ciphertext, sent) = other.encapsulation_key().unwrap().encapsulate().unwrap();
        let received = key.decapsulate(&ciphertext).unwrap();
        assert_ne!(received, sent);
        // Deterministic, as FIPS 203 requires, so a retry learns nothing new.
        assert_eq!(key.decapsulate(&ciphertext).unwrap(), received);
    }

    #[test]
    fn a_ciphertext_of_the_wrong_length_is_an_error() {
        let key = DecapsulationKey::generate();
        for len in [0, 1, CIPHERTEXT_LEN - 1, CIPHERTEXT_LEN + 1] {
            assert!(key.decapsulate(&vec![0u8; len]).is_err(), "{len} bytes");
        }
    }

    #[test]
    fn the_public_key_is_a_1590_byte_spki() {
        // The size `build.sh` checks before it embeds the key in a browser.
        let public = DecapsulationKey::generate().encapsulation_key().unwrap();
        assert_eq!(public.to_spki_der().len(), 1590);
    }

    #[test]
    fn pem_round_trips_and_identifies_the_key() {
        let key = DecapsulationKey::generate();
        let pem = key.to_pem();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"), "{pem}");
        let reloaded = DecapsulationKey::from_pem(pem.as_bytes()).unwrap();
        assert!(reloaded.same_key(&key));
        assert!(!reloaded.same_key(&DecapsulationKey::generate()));
        // Line endings are not part of the key.
        let crlf = pem.replace('\n', "\r\n");
        assert!(DecapsulationKey::from_pem(crlf.as_bytes()).unwrap().same_key(&key));
    }

    #[test]
    fn keys_of_other_algorithms_are_refused() {
        let ec = {
            let group =
                openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).unwrap();
            let key = openssl::ec::EcKey::generate(&group).unwrap();
            PKey::from_ec_key(key).unwrap()
        };
        let smaller = {
            let mut seed = [0u8; 64];
            openssl::rand::rand_bytes(&mut seed).unwrap();
            PKey::private_key_from_seed(None, KeyType::ML_KEM_768, None, &seed).unwrap()
        };
        for key in [ec, smaller] {
            let pem = key.private_key_to_pem_pkcs8().unwrap();
            let error = DecapsulationKey::from_pem(&pem).err().unwrap().to_string();
            assert!(error.contains("not an ML-KEM-1024 private key"), "{error}");
        }
    }

    #[test]
    fn an_encrypted_key_is_refused_without_prompting() {
        let key = DecapsulationKey::generate();
        let pem = key
            .0
            .private_key_to_pem_pkcs8_passphrase(openssl::symm::Cipher::aes_256_cbc(), b"secret")
            .unwrap();
        let error = DecapsulationKey::from_pem(&pem).err().unwrap().to_string();
        assert!(error.contains("the key is encrypted"), "{error}");
    }

    #[test]
    fn text_that_is_not_a_key_is_refused() {
        for pem in ["", "nope", "-----BEGIN PRIVATE KEY-----\nnope\n"] {
            assert!(DecapsulationKey::from_pem(pem.as_bytes()).is_err(), "{pem:?}");
        }
    }
}
