//! Key material shared by the unit tests.
//!
//! Test certificates use what `scripts/gen-*.sh` issue: RSA-4096 keys, signed
//! over SHA-384.  Generating such a key takes around a second, and the tests
//! need a few hundred, so they draw from a small pool that is filled once per
//! test run instead.

use std::cell::Cell;
use std::sync::OnceLock;

use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;

/// Bits in a test RSA key, as in the keys the scripts generate.
const RSA_BITS: u32 = 4096;

/// How many distinct keys one test can draw.  Raise it if a test needs more;
/// each slot is only ever generated if some test reaches it.
const POOL: usize = 7;

/// The slot behind [`any_key`], after the ones tests draw from.
const SPARE: usize = POOL;

static KEYS: [OnceLock<PKey<Private>>; POOL + 1] = [const { OnceLock::new() }; POOL + 1];

thread_local! {
    /// The next slot this test draws from.  The harness runs every test on a
    /// thread of its own, so each test starts at slot 0.
    static NEXT: Cell<usize> = const { Cell::new(0) };
}

fn slot(index: usize) -> PKey<Private> {
    KEYS[index]
        .get_or_init(|| PKey::from_rsa(Rsa::generate(RSA_BITS).unwrap()).unwrap())
        .clone()
}

/// An RSA-4096 key that this test has not been given before.
///
/// Distinct within one test, which is all a test can rely on: the same keys
/// are handed to every other test.  Call it from the test's own thread.
pub fn rsa_key() -> PKey<Private> {
    let index = NEXT.with(|next| next.replace(next.get() + 1));
    assert!(
        index < POOL,
        "this test draws more than {POOL} keys; raise test_support::POOL"
    );
    slot(index)
}

/// An RSA-4096 key for a place where it does not matter which key it is, such
/// as a leaf certificate that is only ever verified.  Always the same one,
/// never one [`rsa_key`] returns, and it does not count against the test's
/// draws.
pub fn any_key() -> PKey<Private> {
    slot(SPARE)
}

/// The digest test certificates are signed over.
pub fn digest() -> MessageDigest {
    MessageDigest::sha384()
}

#[test]
fn keys_are_distinct_within_a_test_and_shared_between_tests() {
    let first = rsa_key();
    let second = rsa_key();
    assert_eq!(first.bits(), RSA_BITS);
    assert!(!first.public_eq(&second));
    assert!(!any_key().public_eq(&first) && !any_key().public_eq(&second));
    assert!(any_key().public_eq(&any_key()));
    // Another test, on another thread, starts from the same first key.
    let elsewhere = std::thread::spawn(rsa_key).join().unwrap();
    assert!(first.public_eq(&elsewhere));
}
