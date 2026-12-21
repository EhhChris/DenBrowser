//! ML-KEM-1024 (FIPS 203), which sets up the key for each attestation token.
//!
//! OpenSSL does the work.  The `openssl` crate has no KEM functions, so this
//! calls `EVP_PKEY_encapsulate` and `EVP_PKEY_decapsulate` through
//! `openssl-sys`.  Private keys are PKCS#8 PEM and may hold the seed, the
//! expanded key or both.

use std::ptr;

use foreign_types::ForeignType;
use openssl::error::ErrorStack;
use openssl::pkey::{KeyType, PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use zeroize::Zeroizing;

/// Bytes in an ML-KEM-1024 ciphertext (FIPS 203, table 3).
pub const CIPHERTEXT_LEN: usize = 1568;

/// Bytes in the shared secret, the same for every ML-KEM parameter set.
pub const SHARED_SECRET_LEN: usize = 32;

/// The secret both sides hold after one encapsulation; zeroized on drop.
pub struct SharedSecret(Zeroizing<[u8; SHARED_SECRET_LEN]>);

impl SharedSecret {
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }
}

impl AsRef<[u8]> for SharedSecret {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

#[cfg(test)]
impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        openssl::memcmp::eq(self.as_bytes(), other.as_bytes())
    }
}

#[cfg(test)]
impl Eq for SharedSecret {}

#[cfg(test)]
impl std::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// The `EVP_PKEY_*` functions return a positive number on success.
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
    /// Parse an unencrypted PKCS#8 PEM key and check that it recovers a secret
    /// encapsulated to its own public half.
    pub fn from_pem(pem: &[u8]) -> anyhow::Result<Self> {
        // Without a callback, OpenSSL asks for a passphrase on the terminal.
        let mut encrypted = false;
        let parsed = PKey::private_key_from_pem_callback(pem, |_| {
            encrypted = true;
            Ok(0)
        });
        let key = match (parsed, encrypted) {
            (_, true) => anyhow::bail!(
                "the key is encrypted — an attestation key has no passphrase setting, \
                 so store it unencrypted and protect the file itself"
            ),
            (Ok(key), false) => key,
            (Err(e), false) => return Err(e.into()),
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
        if !openssl::memcmp::eq(sent.as_bytes(), received.as_bytes()) {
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

    /// Recover the shared secret for `ciphertext`.
    ///
    /// A ciphertext made for another key is not an error here.  ML-KEM returns a
    /// random-looking secret for it, and decrypting the token then fails.  `Err`
    /// means the ciphertext has the wrong length or OpenSSL failed.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> anyhow::Result<SharedSecret> {
        if ciphertext.len() != CIPHERTEXT_LEN {
            anyhow::bail!(
                "invalid ML-KEM-1024 ciphertext length: got {} bytes, expected {CIPHERTEXT_LEN}",
                ciphertext.len()
            );
        }
        let ctx = PkeyCtx::new(&self.0)?;
        let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        let mut secret_len = secret.len();
        // SAFETY: `ctx` is valid; `secret` is writable for `secret_len` and
        // `ciphertext` is readable for `ciphertext.len()`. OpenSSL retains neither.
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
            anyhow::bail!(
                "unexpected ML-KEM-1024 shared secret length: got {secret_len}, expected {SHARED_SECRET_LEN}"
            );
        }
        Ok(SharedSecret(secret))
    }
}

/// An ML-KEM-1024 public key: what the browser build embeds for its proxy.
pub struct EncapsulationKey(PKey<Public>);

impl EncapsulationKey {
    /// A fresh shared secret and the ciphertext that carries it to the holder
    /// of the private key.
    pub fn encapsulate(&self) -> anyhow::Result<(Vec<u8>, SharedSecret)> {
        let ctx = PkeyCtx::new(&self.0)?;
        let mut ciphertext = vec![0u8; CIPHERTEXT_LEN];
        let mut ciphertext_len = ciphertext.len();
        let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        let mut secret_len = secret.len();
        // SAFETY: `ctx` is valid; `ciphertext` and `secret` are writable for
        // the lengths passed to OpenSSL, which retains neither pointer.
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
            anyhow::bail!(
                "unexpected ML-KEM-1024 encapsulate output lengths: ciphertext={ciphertext_len} \
                 (expected {CIPHERTEXT_LEN}), secret={secret_len} (expected {SHARED_SECRET_LEN})"
            );
        }
        Ok((ciphertext, SharedSecret(secret)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    impl DecapsulationKey {
        pub(crate) fn generate() -> Self {
            let mut seed = Zeroizing::new([0u8; 64]);
            openssl::rand::rand_bytes(&mut *seed).unwrap();
            Self(PKey::private_key_from_seed(None, KeyType::ML_KEM_1024, None, &*seed).unwrap())
        }

        pub(crate) fn to_pem(&self) -> String {
            String::from_utf8(self.0.private_key_to_pem_pkcs8().unwrap()).unwrap()
        }
    }

    impl EncapsulationKey {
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
        let key = DecapsulationKey::generate();
        let other = DecapsulationKey::generate();
        let (ciphertext, sent) = other.encapsulation_key().unwrap().encapsulate().unwrap();
        let received = key.decapsulate(&ciphertext).unwrap();
        assert_ne!(received, sent);
        // Implicit rejection must be deterministic (FIPS 203).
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
        for pass in [b"secret".as_slice(), b"".as_slice()] {
            let pem = key
                .0
                .private_key_to_pem_pkcs8_passphrase(openssl::symm::Cipher::aes_256_cbc(), pass)
                .unwrap();
            let error = DecapsulationKey::from_pem(&pem).err().unwrap().to_string();
            assert!(error.contains("the key is encrypted"), "{error}");
        }
    }

    #[test]
    fn text_that_is_not_a_key_is_refused() {
        for pem in ["", "nope", "-----BEGIN PRIVATE KEY-----\nnope\n"] {
            assert!(DecapsulationKey::from_pem(pem.as_bytes()).is_err(), "{pem:?}");
        }
    }
}
