//! RSA-4096 keys shared by the unit tests, because generating one is slow.

use std::cell::Cell;
use std::sync::OnceLock;

use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;

const RSA_BITS: u32 = 4096;
const POOL: usize = 16;
const SPARE: usize = POOL;

static KEYS: [OnceLock<PKey<Private>>; POOL + 1] = [const { OnceLock::new() }; POOL + 1];

thread_local! {
    /// The next slot this thread draws from; wraps around so serial test runs
    /// (`--test-threads=1`) never exhaust the pool.
    static NEXT: Cell<usize> = const { Cell::new(0) };
}

fn slot(index: usize) -> PKey<Private> {
    KEYS[index]
        .get_or_init(|| PKey::from_rsa(Rsa::generate(RSA_BITS).unwrap()).unwrap())
        .clone()
}

/// Returns a distinct RSA-4096 key per draw within a test (wraps after [`POOL`]).
pub fn rsa_key() -> PKey<Private> {
    let index = NEXT.with(|next| {
        let i = next.get();
        next.set((i + 1) % POOL);
        i
    });
    slot(index)
}

/// Returns a fixed spare RSA-4096 key disjoint from [`rsa_key`].
pub fn any_key() -> PKey<Private> {
    slot(SPARE)
}

pub fn digest() -> MessageDigest {
    MessageDigest::sha384()
}

#[test]
fn keys_are_distinct_within_a_test_and_shared_between_tests() {
    let (first, second) = std::thread::spawn(|| (rsa_key(), rsa_key()))
        .join()
        .unwrap();
    assert_eq!(first.bits(), RSA_BITS);
    assert!(!first.public_eq(&second));
    assert!(!any_key().public_eq(&first) && !any_key().public_eq(&second));
    assert!(any_key().public_eq(&any_key()));
    let elsewhere = std::thread::spawn(rsa_key).join().unwrap();
    assert!(first.public_eq(&elsewhere));
}
