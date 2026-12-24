use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};
use openssl::md::Md;
use openssl::pkey::Id;
use openssl::pkey_ctx::PkeyCtx;
use openssl::symm::{decrypt_aead, Cipher};
use tracing::error;
use zeroize::Zeroizing;

use crate::audit::Reason;
use crate::config::AttestationConfig;
use crate::kem::{self, DecapsulationKey};

const MAX_TS_DRIFT_SECS: i64 = 30;

/// How long past its timestamp window a token may still have its nonce
/// committed: the budget for a bound body to arrive, and for the checks that
/// precede forwarding (machine identity's DNS lookup included), once phase 1
/// has accepted the request.  Phase 1 may pass as late as ts + 31 s, so the
/// budget is at least this long and at most 31 s more.
const COMMIT_GRACE_SECS: i64 = 60;

/// How long a committed nonce is remembered.  Must exceed the whole span in
/// which one token can be accepted, [ts − 30, ts + 31 + grace), so that no
/// second acceptance can outlive the first one's entry; the check below pins
/// that, and what is left over is the tolerance to a backwards step of the
/// wall clock.
const NONCE_TTL: Duration = Duration::from_secs(180);
const _: () = assert!(
    NONCE_TTL.as_secs() as i64 > 2 * MAX_TS_DRIFT_SECS + 1 + COMMIT_GRACE_SECS,
    "NONCE_TTL must outlive the span in which a token can be accepted"
);

const NONCE_LEN: usize = 16;

/// Bytes in the SHA-384 digest that binds a request body to its token.
pub const BODY_HASH_LEN: usize = 48;
const HEX_HASH_LEN: usize = 2 * BODY_HASH_LEN;

/// Upper bound on expired nonces one commit removes, so a commit after a long
/// idle gap never turns into a full drain.  Total eviction work is bounded by
/// total insertions (each entry is popped once), so the cost stays amortised
/// O(1) per commit; after a burst followed by a trickle the backlog drains at
/// this rate per commit and is bounded by that burst.
const MAX_EVICTIONS_PER_COMMIT: usize = 256;

/// How long a client IP stays recorded as using the previous key.
const PREVIOUS_KEY_CLIENT_TTL: Duration = Duration::from_secs(60 * 60);

/// Most client IPs recorded as using the previous key at once.
const MAX_PREVIOUS_KEY_CLIENTS: usize = 65_536;

/// Upper bound on stale or expired entries one insertion removes.
const MAX_EVICTIONS_PER_INSERT: usize = 256;

// Token layout: kem_ct(1568) || IV(12) || ct || GCM-tag(16).
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
const IV_OFFSET: usize = kem::CIPHERTEXT_LEN;
const CT_OFFSET: usize = IV_OFFSET + IV_LEN;
const TOKEN_MIN_LEN: usize = CT_OFFSET + 1 + TAG_LEN;

const AES_KEY_LEN: usize = 32;

/// HKDF `info` for the token key.  The browser (patch 006) uses the same bytes.
const KDF_INFO: &[u8] = b"denbrowser-attest:v3 aes-256-gcm key";

const PLAINTEXT_PREFIX: &[u8] = b"denbrowser-attest:v3";

/// Sentinel that replaces the body-hash field when the DenBrowser client
/// declines to bind the body (large uploads).  It can never collide with a
/// real hash: a hex SHA-384 is always 96 chars, and this is not.
const UNBOUND_SENTINEL: &[u8] = b"unbound";

/// Header values + URL fields the verifier compares against the decrypted
/// plaintext.  The body is handled separately by `verify_body_and_commit`
/// because it streams in after the head has been parsed.
pub struct AttestInputs<'a> {
    pub ts: &'a str,
    pub nonce_b64: &'a str,
    pub token_b64: &'a str,
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
}

/// How the request body is (or isn't) cryptographically bound to the token.
///
/// `Hash` is the normal case: the token commits to `sha384(body)` and the proxy
/// buffers + verifies the body before forwarding.  `Unbound` is the large-upload
/// escape hatch: the DenBrowser client omits the body hash for uploads too large
/// to hash up front, so the proxy streams the body straight through without
/// buffering.  Origin attestation, nonce replay, timestamp, and method/host/path
/// binding still apply — only per-body integrity is dropped for these requests.
pub enum BodyBinding {
    Hash([u8; BODY_HASH_LEN]),
    Unbound,
}

/// Which configured private key decrypted a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptionKey {
    /// `[attestation] private_key`.
    Current,
    /// `[attestation] previous_private_key`.
    Previous,
}

/// State carried from phase 1 (header verify) into phase 2 (body verify).
pub struct PhaseOne {
    pub nonce: [u8; NONCE_LEN],
    pub body_binding: BodyBinding,
    /// The key that decrypted the token.
    pub key: DecryptionKey,
    /// The token's timestamp, checked again when the nonce is committed.
    ts: i64,
}

/// The proxy clock as whole Unix seconds, the form `X-DenBrowser-Ts` uses.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Phase 1's timestamp check: `ts` must be within [`MAX_TS_DRIFT_SECS`] of
/// `now`.  Whole seconds, so a token passes for the 61 s of wall time in
/// [ts − 30, ts + 31).
fn check_drift(ts: i64, now: i64) -> Result<(), AttestError> {
    // Saturating: a timestamp near `i64::MIN` must be refused, not overflow.
    let drift = now.saturating_sub(ts).saturating_abs();
    if drift > MAX_TS_DRIFT_SECS {
        return Err(AttestError::TimestampDrift(drift));
    }
    Ok(())
}

/// The commit-time check: the same lower bound as phase 1, and an upper bound
/// extended by [`COMMIT_GRACE_SECS`], so a nonce is committed only in
/// [ts − 30, ts + 31 + grace).
///
/// Phase 1 runs before a bound body streams in, and the client controls how
/// long that takes.  Without a check here, copies of one captured request
/// could all pass phase 1 inside the window, then each finish its body one
/// TTL apart, each finding the previous copy's nonce already expired.
fn check_commit_window(ts: i64, now: i64) -> Result<(), AttestError> {
    let elapsed = now.saturating_sub(ts);
    if elapsed < -MAX_TS_DRIFT_SECS {
        return Err(AttestError::TimestampDrift(elapsed.saturating_abs()));
    }
    if elapsed > MAX_TS_DRIFT_SECS + COMMIT_GRACE_SECS {
        return Err(AttestError::CommitTooLate(elapsed));
    }
    Ok(())
}

/// The token's AES-256-GCM key: HKDF-SHA-384 (RFC 5869) over the ML-KEM shared
/// secret, with no salt and [`KDF_INFO`] as the info.
fn derive_aes_key(
    shared: &[u8; kem::SHARED_SECRET_LEN],
) -> anyhow::Result<Zeroizing<[u8; AES_KEY_LEN]>> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(Md::sha384())?;
    ctx.set_hkdf_key(shared)?;
    ctx.add_hkdf_info(KDF_INFO)?;
    let mut key = Zeroizing::new([0u8; AES_KEY_LEN]);
    let derived = ctx.derive(Some(&mut *key))?;
    if derived != AES_KEY_LEN {
        anyhow::bail!("unexpected HKDF-SHA-384 output length: got {derived}, expected {AES_KEY_LEN}");
    }
    Ok(key)
}

/// Decrypt a token with `key`.  `None` when that fails, as it does for a token
/// made for another key.
fn decrypt(
    key: &DecapsulationKey,
    kem_ct: &[u8; kem::CIPHERTEXT_LEN],
    iv: &[u8; IV_LEN],
    ct_tag: &[u8],
) -> Option<Vec<u8>> {
    // 5. ML-KEM-1024 decapsulate + HKDF-SHA-384 → AES-256 key.
    let shared = match key.decapsulate(kem_ct) {
        Ok(s) => s,
        Err(e) => {
            error!("internal attestation crypto failure (decapsulate): {e}");
            return None;
        }
    };
    let aes_key = match derive_aes_key(shared.as_bytes()) {
        Ok(k) => k,
        Err(e) => {
            error!("internal attestation crypto failure (HKDF): {e}");
            return None;
        }
    };

    // 6. AES-256-GCM decrypt
    let (ct, tag) = ct_tag.split_at(ct_tag.len().checked_sub(TAG_LEN)?);
    decrypt_aead(Cipher::aes_256_gcm(), &*aes_key, Some(iv), &[], ct, tag).ok()
}

/// Steps 7 and 8 of phase 1: compare `plaintext` with the request and return
/// its body binding.
fn check_plaintext(plaintext: &[u8], i: &AttestInputs<'_>) -> Result<BodyBinding, AttestError> {
    // 7. Parse \n-separated plaintext and compare every non-body field.
    //    Layout: prefix\nnonce\nts\nhost\nmethod\npath\nbody_hash_hex
    let parts: Vec<&[u8]> = plaintext.split(|b| *b == b'\n').collect();
    if parts.len() != 7
        || parts[0] != PLAINTEXT_PREFIX
        || parts[1] != i.nonce_b64.as_bytes()
        || parts[2] != i.ts.as_bytes()
        || parts[3] != i.host.as_bytes()
        || parts[4] != i.method.as_bytes()
        || parts[5] != i.path.as_bytes()
    {
        return Err(AttestError::PlaintextMismatch);
    }

    // 8. Body binding.  Either the `unbound` sentinel (large upload, streamed
    //    through without a body check) or a hex SHA-384 that phase 2 compares
    //    against the actual body.
    let body_binding = if parts[6] == UNBOUND_SENTINEL {
        BodyBinding::Unbound
    } else {
        if parts[6].len() != HEX_HASH_LEN {
            return Err(AttestError::PlaintextMismatch);
        }
        let mut expected_body_hash = [0u8; BODY_HASH_LEN];
        for (idx, pair) in parts[6].chunks(2).enumerate() {
            if !pair[0].is_ascii_hexdigit() || !pair[1].is_ascii_hexdigit() {
                return Err(AttestError::PlaintextMismatch);
            }
            let s = std::str::from_utf8(pair).map_err(|_| AttestError::PlaintextMismatch)?;
            expected_body_hash[idx] =
                u8::from_str_radix(s, 16).map_err(|_| AttestError::PlaintextMismatch)?;
        }
        BodyBinding::Hash(expected_body_hash)
    };
    Ok(body_binding)
}

/// The first key in `attempts` whose plaintext decrypted and passes `check`,
/// with `check`'s result.  `PlaintextMismatch` when some key decrypted but none
/// passed, `DecryptFailed` when none decrypted.
fn select_key<T>(
    attempts: impl IntoIterator<Item = (DecryptionKey, Option<Vec<u8>>)>,
    mut check: impl FnMut(&[u8]) -> Result<T, AttestError>,
) -> Result<(DecryptionKey, T), AttestError> {
    let mut decrypted = false;
    for (key, plaintext) in attempts {
        let Some(plaintext) = plaintext else {
            continue;
        };
        decrypted = true;
        if let Ok(value) = check(&plaintext) {
            return Ok((key, value));
        }
    }
    Err(if decrypted {
        AttestError::PlaintextMismatch
    } else {
        AttestError::DecryptFailed
    })
}

/// The replay cache: every nonce committed in the last [`NONCE_TTL`].
///
/// A nonce has to stay here until its token can no longer be accepted.  Phase
/// 1 accepts a token only in [ts − 30, ts + 31) of proxy wall time, and
/// [`Verifier::commit_nonce`] commits its nonce only in
/// [ts − 30, ts + 31 + [`COMMIT_GRACE_SECS`]), so every acceptance of one
/// token falls inside that 121 s span.  An entry that lives 180 s from its
/// commit outlives the span with 59 s to spare, which is also the tolerance to
/// a backwards step of the wall clock: a larger step could reopen the window
/// for tokens whose nonces have aged out.  Eviction is by age and never by
/// size: a cache that dropped entries under load would reopen replay inside
/// the span.
///
/// Expiry costs amortised O(1) per commit.  The clock is read under the lock,
/// so commits land in `expiry` in time order and the oldest entry is always at
/// its front; each commit pops the ones that have aged out instead of scanning
/// the whole set.  An earlier version swept the whole map on every commit,
/// which cost O(live nonces) per accepted request and so grew with the request
/// rate.
#[derive(Default)]
struct NonceCache {
    seen: HashSet<[u8; NONCE_LEN]>,
    /// Commit order, oldest first, with when each entry was committed.
    expiry: VecDeque<([u8; NONCE_LEN], Instant)>,
}

impl NonceCache {
    /// Whether `nonce` has been committed and not yet dropped.  An entry past
    /// its TTL but not yet popped still counts as seen.  That can only add a
    /// rejection, never an acceptance: the request refused would be a fresh
    /// token reusing a nonce from at least three minutes earlier, which a
    /// browser minting 128-bit random nonces never does.
    fn contains(&self, nonce: &[u8; NONCE_LEN]) -> bool {
        self.seen.contains(nonce)
    }

    /// Atomically record `nonce`, failing if it is already present, after
    /// dropping entries that have aged out as of `now`.  Callers pass a
    /// non-decreasing `now`, which keeps `expiry` ordered.
    fn commit(&mut self, nonce: [u8; NONCE_LEN], now: Instant) -> Result<(), AttestError> {
        self.evict_expired(now);
        if !self.seen.insert(nonce) {
            return Err(AttestError::NonceReplay); // lost a parallel race
        }
        self.expiry.push_back((nonce, now));
        Ok(())
    }

    fn evict_expired(&mut self, now: Instant) {
        let mut evicted = 0;
        while let Some(&(nonce, committed)) = self.expiry.front() {
            if evicted == MAX_EVICTIONS_PER_COMMIT
                || now.saturating_duration_since(committed) < NONCE_TTL
            {
                break;
            }
            self.expiry.pop_front();
            self.seen.remove(&nonce);
            evicted += 1;
        }
    }
}

/// Client IPs recently seen using the previous key, and whether each still
/// prefers it, so that key is tried first for them.  Affects only the order of
/// decryption attempts.
#[derive(Default)]
struct PreviousKeyClients {
    entries: HashMap<IpAddr, ClientEntry>,
    /// Insertion order, oldest first.  Entries whose sequence number no longer
    /// matches `entries` are stale and skipped.
    order: VecDeque<(IpAddr, u64)>,
    next_seq: u64,
}

/// One recorded client IP.
struct ClientEntry {
    inserted: Instant,
    seq: u64,
    /// Whether the IP's last accepted token used the previous key.
    prefers_previous: bool,
}

impl PreviousKeyClients {
    /// Whether `ip` has a live entry that prefers the previous key.
    fn contains(&self, ip: &IpAddr, now: Instant) -> bool {
        self.entries
            .get(ip)
            .is_some_and(|e| e.prefers_previous && !expired(e.inserted, now))
    }

    /// Record that `ip` prefers the previous key as of `now`.  A live entry is
    /// updated in place; an expired one is replaced.
    fn insert(&mut self, ip: IpAddr, now: Instant) {
        if let Some(e) = self.entries.get_mut(&ip)
            && !expired(e.inserted, now)
        {
            e.prefers_previous = true;
            return;
        }
        self.evict(now);
        if self.order.len() >= MAX_PREVIOUS_KEY_CLIENTS {
            self.pop_front();
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let entry = ClientEntry {
            inserted: now,
            seq,
            prefers_previous: true,
        };
        self.entries.insert(ip, entry);
        self.order.push_back((ip, seq));
    }

    /// Record that `ip` no longer prefers the previous key, keeping its slot.
    fn clear(&mut self, ip: &IpAddr) {
        if let Some(e) = self.entries.get_mut(ip) {
            e.prefers_previous = false;
        }
    }

    /// Drop stale and expired entries from the front, at most
    /// [`MAX_EVICTIONS_PER_INSERT`] of them.
    fn evict(&mut self, now: Instant) {
        for _ in 0..MAX_EVICTIONS_PER_INSERT {
            let Some(&(ip, seq)) = self.order.front() else {
                break;
            };
            match self.entries.get(&ip) {
                Some(e) if e.seq == seq && !expired(e.inserted, now) => break,
                _ => self.pop_front(),
            }
        }
    }

    /// Drop the oldest queue entry, and its map entry if that is still live.
    fn pop_front(&mut self) {
        if let Some((ip, seq)) = self.order.pop_front()
            && self.entries.get(&ip).is_some_and(|e| e.seq == seq)
        {
            self.entries.remove(&ip);
        }
    }
}

fn expired(inserted: Instant, now: Instant) -> bool {
    now.saturating_duration_since(inserted) >= PREVIOUS_KEY_CLIENT_TTL
}

/// `[attestation] previous_private_key` and the clients seen using it.
struct PreviousKey {
    key: DecapsulationKey,
    clients: Mutex<PreviousKeyClients>,
}

const CURRENT_ONLY: &[DecryptionKey] = &[DecryptionKey::Current];
const CURRENT_FIRST: &[DecryptionKey] = &[DecryptionKey::Current, DecryptionKey::Previous];
const PREVIOUS_FIRST: &[DecryptionKey] = &[DecryptionKey::Previous, DecryptionKey::Current];

pub struct Verifier {
    private_key: DecapsulationKey,
    previous: Option<PreviousKey>,
    nonce_cache: Mutex<NonceCache>,
}

#[derive(Debug)]
pub enum AttestError {
    BadTimestamp,
    TimestampDrift(i64),
    /// The nonce was committed too long after the token's timestamp: the body,
    /// or the checks before forwarding, took longer than the commit window.
    CommitTooLate(i64),
    InvalidNonce(&'static str),
    NonceReplay,
    InvalidToken(&'static str),
    DecryptFailed,
    PlaintextMismatch,
    BodyHashMismatch,
}

impl std::fmt::Display for AttestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadTimestamp => write!(f, "X-DenBrowser-Ts is not a valid integer"),
            Self::TimestampDrift(d) => {
                write!(f, "timestamp drift {d}s exceeds {MAX_TS_DRIFT_SECS}s window")
            }
            Self::CommitTooLate(d) => {
                let limit = MAX_TS_DRIFT_SECS + COMMIT_GRACE_SECS;
                write!(
                    f,
                    "nonce committed {d}s after X-DenBrowser-Ts, past the {limit}s commit \
                     window — the body or the checks before forwarding took too long"
                )
            }
            Self::InvalidNonce(r) => write!(f, "invalid X-DenBrowser-Nonce: {r}"),
            Self::NonceReplay => write!(f, "nonce already seen — replay rejected"),
            Self::InvalidToken(r) => write!(f, "invalid token: {r}"),
            Self::DecryptFailed => write!(f, "AES-256-GCM authentication failed"),
            Self::PlaintextMismatch => write!(f, "plaintext mismatch"),
            Self::BodyHashMismatch => write!(f, "body hash mismatch"),
        }
    }
}

impl AttestError {
    /// The audit reason this failure is recorded under.
    pub fn reason(&self) -> Reason {
        match self {
            Self::BadTimestamp => Reason::TimestampInvalid,
            Self::TimestampDrift(_) | Self::CommitTooLate(_) => Reason::TimestampOutOfWindow,
            Self::InvalidNonce(_) => Reason::NonceInvalid,
            Self::NonceReplay => Reason::NonceReplay,
            Self::InvalidToken(_) => Reason::TokenMalformed,
            Self::DecryptFailed => Reason::TokenDecryptFailed,
            Self::PlaintextMismatch => Reason::TokenRequestMismatch,
            Self::BodyHashMismatch => Reason::BodyHashMismatch,
        }
    }
}

impl Verifier {
    /// Load the attestation private key named by `[attestation] private_key`.
    ///
    /// Every failure here aborts startup: a proxy that cannot decrypt tokens
    /// would reject every attested request, so coming up at all would be worse
    /// than not starting.  Mirrors [`crate::mtls::Mtls::from_config`], except
    /// that this key is mandatory rather than gated on an `enabled` switch.
    pub fn from_config(cfg: &AttestationConfig) -> anyhow::Result<Self> {
        if cfg.private_key.is_empty() {
            anyhow::bail!(
                "attestation.private_key is not set — point it at this proxy's \
                 ML-KEM-1024 private key (scripts/gen-attest-key.sh --name <proxy>)"
            );
        }
        let pem = Zeroizing::new(std::fs::read_to_string(&cfg.private_key).map_err(|e| {
            anyhow::anyhow!(
                "cannot read attestation private_key {}: {e}",
                cfg.private_key
            )
        })?);
        let verifier = Self::from_pem(&pem).map_err(|e| {
            anyhow::anyhow!(
                "cannot parse attestation private_key {}: {e}",
                cfg.private_key
            )
        })?;
        if cfg.previous_private_key.trim().is_empty() {
            return Ok(verifier);
        }
        let path = &cfg.previous_private_key;
        let pem = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
            anyhow::anyhow!("cannot read attestation previous_private_key {path}: {e}")
        })?);
        let key = DecapsulationKey::from_pem(pem.as_bytes()).map_err(|e| {
            anyhow::anyhow!("cannot parse attestation previous_private_key {path}: {e}")
        })?;
        verifier.with_previous(key).map_err(|e| {
            anyhow::anyhow!(
                "attestation previous_private_key {path} and private_key {}: {e}",
                cfg.private_key
            )
        })
    }

    pub fn from_pem(pem: &str) -> anyhow::Result<Self> {
        Self::from_pems(pem, None)
    }

    /// A verifier for the current key in `pem` and, optionally, the previous
    /// key in `previous_pem`.
    pub fn from_pems(pem: &str, previous_pem: Option<&str>) -> anyhow::Result<Self> {
        let verifier = Self {
            private_key: DecapsulationKey::from_pem(pem.as_bytes())?,
            previous: None,
            nonce_cache: Mutex::new(NonceCache::default()),
        };
        match previous_pem {
            Some(previous_pem) => {
                verifier.with_previous(DecapsulationKey::from_pem(previous_pem.as_bytes())?)
            }
            None => Ok(verifier),
        }
    }

    /// Add `key` as the previous key; refused if it is the current key.
    fn with_previous(mut self, key: DecapsulationKey) -> anyhow::Result<Self> {
        if key.same_key(&self.private_key) {
            anyhow::bail!("both settings name the same key");
        }
        self.previous = Some(PreviousKey {
            key,
            clients: Mutex::new(PreviousKeyClients::default()),
        });
        Ok(self)
    }

    /// The decryption order for a token from `client_ip`.
    fn attempt_order(&self, client_ip: Option<IpAddr>, now: Instant) -> &'static [DecryptionKey] {
        let Some(previous) = &self.previous else {
            return CURRENT_ONLY;
        };
        match client_ip {
            Some(ip) if previous.clients.lock().unwrap().contains(&ip, now) => PREVIOUS_FIRST,
            _ => CURRENT_FIRST,
        }
    }

    fn secret_key(&self, key: DecryptionKey) -> Option<&DecapsulationKey> {
        match key {
            DecryptionKey::Current => Some(&self.private_key),
            DecryptionKey::Previous => self.previous.as_ref().map(|p| &p.key),
        }
    }

    /// Update the previous-key clients after phase 1 accepted a token from
    /// `client_ip` under `key`, given the order it was tried in.
    fn record_client(
        &self,
        client_ip: Option<IpAddr>,
        key: DecryptionKey,
        order: &[DecryptionKey],
        now: Instant,
    ) {
        let (Some(previous), Some(ip)) = (&self.previous, client_ip) else {
            return;
        };
        let preferred_previous = order.first() == Some(&DecryptionKey::Previous);
        match key {
            DecryptionKey::Previous if !preferred_previous => {
                previous.clients.lock().unwrap().insert(ip, now)
            }
            DecryptionKey::Current if preferred_previous => {
                previous.clients.lock().unwrap().clear(&ip)
            }
            _ => {}
        }
    }

    /// Phase 1.  Validate the three attestation headers and decrypt the token.
    /// Compares every plaintext field except the body hash, which is returned
    /// in `PhaseOne` so the caller can compare it once the body has streamed in.
    ///
    /// `client_ip` only picks which key is tried first.
    pub fn verify_headers(
        &self,
        i: &AttestInputs<'_>,
        client_ip: Option<IpAddr>,
    ) -> Result<PhaseOne, AttestError> {
        self.verify_headers_at(i, client_ip, Instant::now())
    }

    /// [`Self::verify_headers`] with the previous-key client cache read and
    /// updated as of `now`.
    fn verify_headers_at(
        &self,
        i: &AttestInputs<'_>,
        client_ip: Option<IpAddr>,
        now: Instant,
    ) -> Result<PhaseOne, AttestError> {
        // 1. Timestamp window
        let ts: i64 = i.ts.parse().map_err(|_| AttestError::BadTimestamp)?;
        check_drift(ts, unix_now())?;

        // 2. Nonce decode + format
        let nonce_raw = STANDARD
            .decode(i.nonce_b64)
            .map_err(|_| AttestError::InvalidNonce("not base64"))?;
        if nonce_raw.len() != NONCE_LEN {
            return Err(AttestError::InvalidNonce("wrong length"));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&nonce_raw);

        // 3. Fast-path replay rejection.  Committed atomically in phase 2 so an
        //    attacker spamming garbage tokens can't fill the cache without
        //    also passing GCM authentication.
        {
            let cache = self.nonce_cache.lock().unwrap();
            if cache.contains(&nonce) {
                return Err(AttestError::NonceReplay);
            }
        }

        // 4. Token decode + split: kem_ct(1568) || IV(12) || ct+tag
        let raw = STANDARD
            .decode(i.token_b64)
            .map_err(|_| AttestError::InvalidToken("invalid base64"))?;
        if raw.len() < TOKEN_MIN_LEN {
            return Err(AttestError::InvalidToken("token too short"));
        }
        let kem_ct: &[u8; kem::CIPHERTEXT_LEN] = raw[..IV_OFFSET]
            .try_into()
            .map_err(|_| AttestError::InvalidToken("token too short"))?;
        let iv: &[u8; IV_LEN] = raw[IV_OFFSET..CT_OFFSET]
            .try_into()
            .map_err(|_| AttestError::InvalidToken("token too short"))?;
        let ct_tag = &raw[CT_OFFSET..];

        // Steps 5 and 6 with each configured key in turn; the first whose
        // plaintext matches the request is the result.
        let order = self.attempt_order(client_ip, now);
        let attempts = order.iter().filter_map(|&k| {
            let secret = self.secret_key(k)?;
            Some((k, decrypt(secret, kem_ct, iv, ct_tag)))
        });
        let (key, body_binding) = select_key(attempts, |plaintext| check_plaintext(plaintext, i))?;

        self.record_client(client_ip, key, order, now);
        Ok(PhaseOne {
            nonce,
            body_binding,
            key,
            ts,
        })
    }

    /// Atomically insert the request's nonce into the replay cache, rejecting
    /// if it is already present (so a TOCTOU race with a parallel replay still
    /// loses).  Expired entries are dropped on the way through; see
    /// [`NonceCache`].
    ///
    /// The token's timestamp is checked again here, against the commit window
    /// of [`check_commit_window`], not only in phase 1: for a bound body the
    /// two are separated by the body upload, which the client controls.  Every
    /// acceptance of one token therefore falls in a single span that
    /// [`NONCE_TTL`] outlives.
    pub fn commit_nonce(&self, p1: &PhaseOne) -> Result<(), AttestError> {
        let mut cache = self.nonce_cache.lock().unwrap();
        // Replay first, so a late copy of an already accepted request is
        // recorded as the replay it is rather than as a slow upload.
        if cache.contains(&p1.nonce) {
            return Err(AttestError::NonceReplay);
        }
        check_commit_window(p1.ts, unix_now())?;
        // The clock is read under the lock, so commits are queued in time
        // order (which `NonceCache` relies on) rather than in lock-acquisition
        // order.
        cache.commit(p1.nonce, Instant::now())
    }

    /// Commit a bare nonce at a supplied time, skipping the timestamp re-check,
    /// so tests can age the cache without sleeping.
    #[cfg(test)]
    fn commit_nonce_at(&self, nonce: &[u8; NONCE_LEN], now: Instant) -> Result<(), AttestError> {
        self.nonce_cache.lock().unwrap().commit(*nonce, now)
    }

    /// Phase 2.  For a bound body, compare the actual body hash to the expected
    /// one; then atomically commit the nonce.  Unbound requests have their
    /// nonce committed in phase 1 by the caller (there is no body hash to wait
    /// for) and are not routed here; if one ever were, the commit below either
    /// protects it or fails loudly with `NonceReplay`, rather than silently
    /// skipping replay protection.
    pub fn verify_body_and_commit(
        &self,
        p1: &PhaseOne,
        actual_body_hash: &[u8; BODY_HASH_LEN],
    ) -> Result<(), AttestError> {
        if let BodyBinding::Hash(expected) = &p1.body_binding
            && !openssl::memcmp::eq(expected, actual_body_hash)
        {
            return Err(AttestError::BodyHashMismatch);
        }
        self.commit_nonce(p1)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::kem::EncapsulationKey;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::sign::Signer;
    use openssl::symm::encrypt_aead;

    #[test]
    fn from_config_requires_private_key() {
        let err = Verifier::from_config(&AttestationConfig::default())
            .err()
            .expect("empty private_key must be rejected");
        assert!(err.to_string().contains("private_key is not set"));
    }

    #[test]
    fn from_config_rejects_missing_key_file() {
        let cfg = AttestationConfig {
            private_key: "/nonexistent/partner-a-private.pem".into(),
            ..Default::default()
        };
        let err = Verifier::from_config(&cfg)
            .err()
            .expect("missing key file must be rejected");
        assert!(err.to_string().contains("cannot read attestation private_key"));
    }

    #[test]
    fn from_config_rejects_unparseable_key_file() {
        let path = std::env::temp_dir().join("denbrowser-not-a-key.pem");
        std::fs::write(&path, b"-----BEGIN PRIVATE KEY-----\nnope\n").unwrap();
        let cfg = AttestationConfig {
            private_key: path.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let err = Verifier::from_config(&cfg)
            .err()
            .expect("unparseable key file must be rejected");
        let _ = std::fs::remove_file(&path);
        assert!(err.to_string().contains("cannot parse attestation private_key"));
    }

    fn sha384_hex(data: &[u8]) -> String {
        let mut s = String::with_capacity(HEX_HASH_LEN);
        for b in body_hash(data) {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn body_hash(body: &[u8]) -> [u8; BODY_HASH_LEN] {
        openssl::sha::sha384(body)
    }

    fn random_bytes<const N: usize>() -> [u8; N] {
        let mut buf = [0u8; N];
        openssl::rand::rand_bytes(&mut buf).unwrap();
        buf
    }

    /// RFC 5869 written out over plain HMAC, to check [`derive_aes_key`] against.
    fn kdf(shared: &[u8; kem::SHARED_SECRET_LEN]) -> [u8; AES_KEY_LEN] {
        let hmac = |key: &[u8], parts: &[&[u8]]| -> Vec<u8> {
            let key = PKey::hmac(key).unwrap();
            let mut signer = Signer::new(MessageDigest::sha384(), &key).unwrap();
            for part in parts {
                signer.update(part).unwrap();
            }
            signer.sign_to_vec().unwrap()
        };
        let prk = hmac(&[0u8; 48], &[shared]);
        let okm = hmac(&prk, &[b"denbrowser-attest:v3 aes-256-gcm key", &[1]]);
        okm[..AES_KEY_LEN].try_into().unwrap()
    }

    /// Build a token the way `AddAttestHeaders` in DenBrowserAttest.cpp does.
    pub(crate) fn make_token(
        proxy_pub: &EncapsulationKey,
        nonce_b64: &str,
        ts: &str,
        host: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> String {
        make_token_with_body_field(
            proxy_pub,
            nonce_b64,
            ts,
            host,
            method,
            path,
            &sha384_hex(body),
        )
    }

    /// Like `make_token` but takes the raw body-binding field so tests can
    /// build the `unbound` sentinel (or malformed values) directly.
    fn make_token_with_body_field(
        proxy_pub: &EncapsulationKey,
        nonce_b64: &str,
        ts: &str,
        host: &str,
        method: &str,
        path: &str,
        body_field: &str,
    ) -> String {
        let plaintext = format!(
            "denbrowser-attest:v3\n{nonce_b64}\n{ts}\n{host}\n{method}\n{path}\n{body_field}"
        );
        seal(proxy_pub, plaintext.as_bytes())
    }

    /// A token for `proxy_pub` with `plaintext` inside.
    fn seal(proxy_pub: &EncapsulationKey, plaintext: &[u8]) -> String {
        let (kem_ct, shared) = proxy_pub.encapsulate().unwrap();
        let iv = [0u8; IV_LEN]; // fixed IV is fine for unit tests
        let mut tag = [0u8; TAG_LEN];
        let ct = encrypt_aead(
            Cipher::aes_256_gcm(),
            &kdf(shared.as_bytes()),
            Some(&iv),
            &[],
            plaintext,
            &mut tag,
        )
        .unwrap();

        let mut token = kem_ct;
        token.extend_from_slice(&iv);
        token.extend_from_slice(&ct);
        token.extend_from_slice(&tag);
        STANDARD.encode(token)
    }

    fn fresh_verifier() -> (Verifier, EncapsulationKey) {
        let priv_key = DecapsulationKey::generate();
        let pub_key = priv_key.encapsulation_key().unwrap();
        (
            Verifier {
                private_key: priv_key,
                previous: None,
                nonce_cache: Mutex::new(NonceCache::default()),
            },
            pub_key,
        )
    }

    fn fresh_nonce_b64() -> String {
        // Random per call so tests don't collide on retries; the verifier under
        // test has a per-test cache so distinctness within a test is enough.
        STANDARD.encode(random_bytes::<NONCE_LEN>())
    }

    fn now_ts() -> String {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string()
    }

    #[test]
    fn valid_token_accepted_and_replay_caught() {
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        let body: &[u8] = b"";
        let token = make_token(&pk, &nonce, &ts, "example.com", "GET", "/foo", body);
        let inputs = AttestInputs {
            ts: &ts,
            nonce_b64: &nonce,
            token_b64: &token,
            host: "example.com",
            method: "GET",
            path: "/foo",
        };

        let p1 = v.verify_headers(&inputs, None).expect("first call passes");
        v.verify_body_and_commit(&p1, &body_hash(body))
            .expect("body matches");

        // Replay attempt with the same nonce is caught by the fast path.
        assert!(matches!(
            v.verify_headers(&inputs, None),
            Err(AttestError::NonceReplay)
        ));
    }

    #[test]
    fn unbound_token_yields_unbound_binding_and_commits_nonce() {
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        // Client declined to bind the body (large upload): body field == sentinel.
        let token = make_token_with_body_field(
            &pk, &nonce, &ts, "example.com", "POST", "/upload", "unbound",
        );
        let inputs = AttestInputs {
            ts: &ts,
            nonce_b64: &nonce,
            token_b64: &token,
            host: "example.com",
            method: "POST",
            path: "/upload",
        };

        let p1 = v.verify_headers(&inputs, None).expect("headers verify");
        assert!(matches!(p1.body_binding, BodyBinding::Unbound));

        // Unbound requests commit the nonce in phase 1 (no body hash to await).
        v.commit_nonce(&p1).expect("first commit succeeds");

        // A replay of the same nonce is now rejected on the fast path.
        assert!(matches!(
            v.verify_headers(&inputs, None),
            Err(AttestError::NonceReplay)
        ));
    }

    #[test]
    fn wrong_method_rejected() {
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        let token = make_token(&pk, &nonce, &ts, "example.com", "GET", "/foo", b"");
        let inputs = AttestInputs {
            ts: &ts,
            nonce_b64: &nonce,
            token_b64: &token,
            host: "example.com",
            method: "POST", // token was issued for GET
            path: "/foo",
        };
        assert!(matches!(
            v.verify_headers(&inputs, None),
            Err(AttestError::PlaintextMismatch)
        ));
    }

    #[test]
    fn wrong_path_rejected() {
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        let token = make_token(&pk, &nonce, &ts, "example.com", "GET", "/foo", b"");
        let inputs = AttestInputs {
            ts: &ts,
            nonce_b64: &nonce,
            token_b64: &token,
            host: "example.com",
            method: "GET",
            path: "/bar", // token was issued for /foo
        };
        assert!(matches!(
            v.verify_headers(&inputs, None),
            Err(AttestError::PlaintextMismatch)
        ));
    }

    #[test]
    fn tampered_body_rejected() {
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        let token = make_token(&pk, &nonce, &ts, "example.com", "POST", "/api", b"original");
        let inputs = AttestInputs {
            ts: &ts,
            nonce_b64: &nonce,
            token_b64: &token,
            host: "example.com",
            method: "POST",
            path: "/api",
        };
        let p1 = v.verify_headers(&inputs, None).expect("phase one ok");
        assert!(matches!(
            v.verify_body_and_commit(&p1, &body_hash(b"tampered")),
            Err(AttestError::BodyHashMismatch)
        ));
    }

    #[test]
    fn stale_timestamp_rejected() {
        let (v, pk) = fresh_verifier();
        let ts = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 120)
            .to_string();
        let nonce = fresh_nonce_b64();
        let token = make_token(&pk, &nonce, &ts, "example.com", "GET", "/x", b"");
        let inputs = AttestInputs {
            ts: &ts,
            nonce_b64: &nonce,
            token_b64: &token,
            host: "example.com",
            method: "GET",
            path: "/x",
        };
        assert!(matches!(
            v.verify_headers(&inputs, None),
            Err(AttestError::TimestampDrift(_))
        ));
    }

    #[test]
    fn bad_nonce_length_rejected() {
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let bad_nonce = STANDARD.encode(b"only12bytes!");
        let token = make_token(&pk, &bad_nonce, &ts, "example.com", "GET", "/x", b"");
        let inputs = AttestInputs {
            ts: &ts,
            nonce_b64: &bad_nonce,
            token_b64: &token,
            host: "example.com",
            method: "GET",
            path: "/x",
        };
        assert!(matches!(
            v.verify_headers(&inputs, None),
            Err(AttestError::InvalidNonce(_))
        ));
    }

    #[test]
    fn wrong_key_rejected() {
        let (v, _) = fresh_verifier();
        let (_, other_pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        let token = make_token(&other_pk, &nonce, &ts, "example.com", "GET", "/x", b"");
        let inputs = AttestInputs {
            ts: &ts,
            nonce_b64: &nonce,
            token_b64: &token,
            host: "example.com",
            method: "GET",
            path: "/x",
        };
        // Either GCM auth or plaintext-prefix mismatch — both are rejections.
        assert!(v.verify_headers(&inputs, None).is_err());
    }

    // ── Token format ────────────────────────────────────────────────────────

    /// Inputs for a `GET example.com/x` carrying `token`.
    fn inputs_for<'a>(ts: &'a str, nonce: &'a str, token: &'a str) -> AttestInputs<'a> {
        AttestInputs {
            ts,
            nonce_b64: nonce,
            token_b64: token,
            host: "example.com",
            method: "GET",
            path: "/x",
        }
    }

    #[test]
    fn a_token_shorter_than_the_format_allows_is_malformed() {
        // Including the length of a token in the earlier P-256 format, which
        // is what a browser built before this format sends.
        let (v, _) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        for len in [0, 1, 94, 300, TOKEN_MIN_LEN - 1] {
            let token = STANDARD.encode(vec![0u8; len]);
            let err = v
                .verify_headers(&inputs_for(&ts, &nonce, &token), None)
                .err()
                .expect("a short token must be refused");
            assert!(matches!(err, AttestError::InvalidToken("token too short")), "{len}: {err}");
            assert_eq!(err.reason(), Reason::TokenMalformed);
        }
        let err = v
            .verify_headers(&inputs_for(&ts, &nonce, "not base64!"), None)
            .err()
            .unwrap();
        assert!(matches!(err, AttestError::InvalidToken("invalid base64")), "{err}");
    }

    #[test]
    fn a_token_of_the_minimum_length_is_decrypted() {
        // One byte of plaintext: long enough to be a token, so it reaches the
        // decryption, and then says nothing the request could match.
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        let token = seal(&pk, b"x");
        assert_eq!(STANDARD.decode(&token).unwrap().len(), TOKEN_MIN_LEN);
        assert!(matches!(
            v.verify_headers(&inputs_for(&ts, &nonce, &token), None),
            Err(AttestError::PlaintextMismatch)
        ));
    }

    #[test]
    fn any_altered_byte_of_a_token_fails_authentication() {
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        let token = make_token(&pk, &nonce, &ts, "example.com", "GET", "/x", b"");
        let raw = STANDARD.decode(&token).unwrap();
        // The KEM ciphertext, the IV, the encrypted request and the tag.
        for at in [0, IV_OFFSET - 1, IV_OFFSET, CT_OFFSET, raw.len() - TAG_LEN, raw.len() - 1] {
            let mut altered = raw.clone();
            altered[at] ^= 0x01;
            let altered = STANDARD.encode(altered);
            let err = v
                .verify_headers(&inputs_for(&ts, &nonce, &altered), None)
                .err()
                .expect("an altered token must be refused");
            assert!(matches!(err, AttestError::DecryptFailed), "byte {at}: {err}");
            assert_eq!(err.to_string(), "AES-256-GCM authentication failed");
        }
        // The token itself was sound.
        v.verify_headers(&inputs_for(&ts, &nonce, &token), None).unwrap();
    }

    #[test]
    fn a_plaintext_of_another_version_or_hash_length_is_a_mismatch() {
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        let sha256_of_nothing = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(sha256_of_nothing.len(), 64);
        let good_hash = sha384_hex(b"");
        let upper_hash = good_hash.to_uppercase();
        for plaintext in [
            // The right fields under the previous version's label.
            format!("denbrowser-attest:v2\n{nonce}\n{ts}\nexample.com\nGET\n/x\n{good_hash}"),
            // The right label over a SHA-256 body hash.
            format!("denbrowser-attest:v3\n{nonce}\n{ts}\nexample.com\nGET\n/x\n{sha256_of_nothing}"),
            // A body hash of the right length that is not hex.
            format!("denbrowser-attest:v3\n{nonce}\n{ts}\nexample.com\nGET\n/x\n{}", "g".repeat(96)),
            // A field too many, and one too few.
            format!("denbrowser-attest:v3\n{nonce}\n{ts}\nexample.com\nGET\n/x\n{good_hash}\n"),
            format!("denbrowser-attest:v3\n{nonce}\n{ts}\nexample.com\nGET\n/x"),
        ] {
            let token = seal(&pk, plaintext.as_bytes());
            assert!(
                matches!(
                    v.verify_headers(&inputs_for(&ts, &nonce, &token), None),
                    Err(AttestError::PlaintextMismatch)
                ),
                "{plaintext:?}"
            );
        }
        // Hex digits are accepted in either case, as before.
        let plaintext =
            format!("denbrowser-attest:v3\n{nonce}\n{ts}\nexample.com\nGET\n/x\n{upper_hash}");
        let token = seal(&pk, plaintext.as_bytes());
        let p1 = v.verify_headers(&inputs_for(&ts, &nonce, &token), None).unwrap();
        assert!(matches!(p1.body_binding, BodyBinding::Hash(h) if h == body_hash(b"")));
    }

    #[test]
    fn the_key_derivation_is_hkdf_sha384_as_rfc_5869_defines_it() {
        // `kdf` is the RFC's two steps over plain HMAC; `derive_aes_key` asks
        // OpenSSL's HKDF for the same thing.
        for shared in [[0u8; kem::SHARED_SECRET_LEN], [0xa5; kem::SHARED_SECRET_LEN], random_bytes()] {
            assert_eq!(*derive_aes_key(&shared).unwrap(), kdf(&shared));
        }
    }

    #[test]
    fn check_plaintext_rejects_plus_signed_hex_body_hash() {
        let (v, pk) = fresh_verifier();
        let ts = now_ts();
        let nonce = fresh_nonce_b64();
        let bogus_hash = "+0".repeat(BODY_HASH_LEN);
        let plaintext =
            format!("denbrowser-attest:v3\n{nonce}\n{ts}\nexample.com\nGET\n/x\n{bogus_hash}");
        let token = seal(&pk, plaintext.as_bytes());
        let inputs = AttestInputs {
            ts: &ts,
            nonce_b64: &nonce,
            token_b64: &token,
            host: "example.com",
            method: "GET",
            path: "/x",
        };
        assert!(matches!(
            v.verify_headers(&inputs, None),
            Err(AttestError::PlaintextMismatch)
        ));
    }

    // ── Interoperability with the browser's library ─────────────────────────

    /// A token made with NSS 3.125.1 through the calls the browser uses
    /// (`PK11_Encapsulate`, `PK11_Derive`, `PK11_Encrypt`).
    const NSS_TOKEN: &str = include_str!("testdata/attest-v3-nss-token.b64");

    /// The private key `NSS_TOKEN` was made for; used only by this test.
    const NSS_TOKEN_KEY: &str = "-----BEGIN PRIVATE KEY-----\n\
        MFQCAQAwCwYJYIZIAWUDBAQDBEKAQM8QwAzRQshZVBz7E46+fJ85LJ/TEhIMFNZ2\n\
        M4OjdHx7TFsGrqcRby+2K2u2s6SuHRxiR/vr+cGZUHtZyzs8iKo=\n\
        -----END PRIVATE KEY-----\n";

    #[test]
    fn a_token_minted_by_nss_decrypts_to_the_request_it_was_minted_for() {
        let token = NSS_TOKEN.trim();
        let raw = STANDARD.decode(token).unwrap();
        let key = DecapsulationKey::from_pem(NSS_TOKEN_KEY.as_bytes()).unwrap();
        let plaintext = decrypt(
            &key,
            raw[..IV_OFFSET].try_into().unwrap(),
            raw[IV_OFFSET..CT_OFFSET].try_into().unwrap(),
            &raw[CT_OFFSET..],
        )
        .expect("the NSS token must decrypt");
        assert_eq!(
            String::from_utf8(plaintext.clone()).unwrap(),
            format!(
                "denbrowser-attest:v3\nAAECAwQFBgcICQoLDA0ODw==\n1700000000\nproxy.example\n\
                 POST\n/api/items?id=7\n{}",
                sha384_hex(b"hello")
            )
        );

        let inputs = AttestInputs {
            ts: "1700000000",
            nonce_b64: "AAECAwQFBgcICQoLDA0ODw==",
            token_b64: token,
            host: "proxy.example",
            method: "POST",
            path: "/api/items?id=7",
        };
        let binding = check_plaintext(&plaintext, &inputs).unwrap();
        assert!(matches!(binding, BodyBinding::Hash(h) if h == body_hash(b"hello")));

        // `verify_headers` refuses it only because its timestamp is old.
        let v = Verifier::from_pem(NSS_TOKEN_KEY).unwrap();
        assert!(matches!(
            v.verify_headers(&inputs, None),
            Err(AttestError::TimestampDrift(_))
        ));
    }

    // ── Replay-cache expiry ──────────────────────────────────────────────────
    //
    // Driven through `commit_nonce_at` with a supplied clock, so the TTL is
    // exercised without sleeping.  Times only ever move forward from `t0`:
    // subtracting from `Instant::now()` can underflow on a freshly booted host.

    fn nonce_bytes(i: u64) -> [u8; NONCE_LEN] {
        let mut n = [0u8; NONCE_LEN];
        n[..8].copy_from_slice(&i.to_be_bytes());
        n
    }

    fn cache_len(v: &Verifier) -> (usize, usize) {
        let cache = v.nonce_cache.lock().unwrap();
        (cache.seen.len(), cache.expiry.len())
    }

    #[test]
    fn nothing_is_evicted_before_the_ttl() {
        // Eviction is by age only.  Far more entries than one commit may
        // evict, all still inside the TTL: every one must survive, so a cache
        // under load never reopens the replay window early.
        let (v, _) = fresh_verifier();
        let t0 = Instant::now();
        let count = 8 * MAX_EVICTIONS_PER_COMMIT as u64;
        for i in 0..count {
            v.commit_nonce_at(&nonce_bytes(i), t0).unwrap();
        }

        let just_inside = t0 + NONCE_TTL - Duration::from_secs(1);
        v.commit_nonce_at(&nonce_bytes(count), just_inside).unwrap();
        assert_eq!(cache_len(&v), (count as usize + 1, count as usize + 1));
        for i in [0, count / 2, count - 1] {
            assert!(
                matches!(
                    v.commit_nonce_at(&nonce_bytes(i), just_inside),
                    Err(AttestError::NonceReplay)
                ),
                "nonce {i} must still be a replay inside the TTL"
            );
        }
    }

    #[test]
    fn expired_nonces_are_dropped_in_bounded_batches_and_become_usable() {
        let (v, _) = fresh_verifier();
        let t0 = Instant::now();
        // Three and a half batches' worth, so draining takes several commits
        // and the last batch is a partial one.  Derived from the constant so
        // the arithmetic below holds whatever it is set to.
        let count = (3 * MAX_EVICTIONS_PER_COMMIT + MAX_EVICTIONS_PER_COMMIT / 2) as u64;
        let batches = (count as usize).div_ceil(MAX_EVICTIONS_PER_COMMIT);
        for i in 0..count {
            v.commit_nonce_at(&nonce_bytes(i), t0).unwrap();
        }

        // The first commit past the TTL drops one bounded batch, not all of
        // them, so a commit after a long idle gap stays cheap.
        let past = t0 + NONCE_TTL;
        v.commit_nonce_at(&nonce_bytes(count), past).unwrap();
        let remaining = count as usize - MAX_EVICTIONS_PER_COMMIT + 1;
        assert_eq!(cache_len(&v), (remaining, remaining));

        // Each further commit drains another batch until the old entries are
        // gone; the fresh ones committed at `past` are untouched.
        for i in 1..batches as u64 {
            v.commit_nonce_at(&nonce_bytes(count + i), past).unwrap();
        }
        assert_eq!(cache_len(&v), (batches, batches));

        // Dropped means forgotten: the first nonce is accepted again.
        v.commit_nonce_at(&nonce_bytes(0), past)
            .expect("an expired nonce is no longer a replay");
        assert_eq!(cache_len(&v), (batches + 1, batches + 1));
    }

    #[test]
    fn only_one_of_many_parallel_copies_is_accepted() {
        const COPIES: usize = 8;
        let (v, pk) = fresh_verifier();
        for _ in 0..20 {
            let (ts, nonce) = (now_ts(), fresh_nonce_b64());
            let token = make_token(&pk, &nonce, &ts, "example.com", "GET", "/", b"");
            let inputs = AttestInputs {
                ts: &ts,
                nonce_b64: &nonce,
                token_b64: &token,
                host: "example.com",
                method: "GET",
                path: "/",
            };
            // Every copy passes phase 1 before any of them commits.
            let ready = std::sync::Barrier::new(COPIES);
            let accepted = std::thread::scope(|s| {
                let copies: Vec<_> = (0..COPIES)
                    .map(|_| {
                        s.spawn(|| {
                            let p1 = v.verify_headers(&inputs, None);
                            ready.wait();
                            v.verify_body_and_commit(&p1.unwrap(), &body_hash(b""))
                        })
                    })
                    .collect();
                copies
                    .into_iter()
                    .map(|copy| copy.join().unwrap())
                    .filter(Result::is_ok)
                    .count()
            });
            assert_eq!(accepted, 1);
        }
    }

    #[test]
    fn a_rejected_replay_leaves_the_cache_unchanged() {
        // The set and the expiry queue must stay in step: a replay that loses
        // the race must not push a second expiry entry for the same nonce, nor
        // refresh the stamp of the one that is there.
        let (v, _) = fresh_verifier();
        let t0 = Instant::now();
        v.commit_nonce_at(&nonce_bytes(7), t0).unwrap();
        for _ in 0..3 {
            assert!(matches!(
                v.commit_nonce_at(&nonce_bytes(7), t0 + Duration::from_secs(1)),
                Err(AttestError::NonceReplay)
            ));
        }
        assert_eq!(cache_len(&v), (1, 1));
        let cache = v.nonce_cache.lock().unwrap();
        assert_eq!(cache.expiry.front(), Some(&(nonce_bytes(7), t0)));
    }

    #[test]
    fn a_commit_outside_the_commit_window_is_refused() {
        // Phase 1 can pass long before a bound body finishes arriving, so the
        // timestamp is checked again at commit.  A `PhaseOne` built with a
        // stale timestamp stands in for a request whose body took too long.
        let (v, _) = fresh_verifier();
        let now: i64 = now_ts().parse().unwrap();
        let stale = PhaseOne {
            nonce: nonce_bytes(1),
            body_binding: BodyBinding::Hash(body_hash(b"")),
            key: DecryptionKey::Current,
            ts: now - MAX_TS_DRIFT_SECS - COMMIT_GRACE_SECS - 60,
        };
        let err = v
            .verify_body_and_commit(&stale, &body_hash(b""))
            .unwrap_err();
        assert!(matches!(err, AttestError::CommitTooLate(_)), "got: {err}");
        assert_eq!(err.reason(), Reason::TimestampOutOfWindow);
        assert!(err.to_string().contains("commit window"), "got: {err}");
        assert!(matches!(
            v.commit_nonce(&stale),
            Err(AttestError::CommitTooLate(_))
        ));
        assert_eq!(cache_len(&v), (0, 0), "a refused commit records nothing");

        // Inside the grace: phase 1 would no longer accept this timestamp, but
        // a request that passed phase 1 earlier and took a while to upload
        // its body still commits.
        let slow = PhaseOne {
            nonce: nonce_bytes(2),
            body_binding: BodyBinding::Hash(body_hash(b"")),
            key: DecryptionKey::Current,
            ts: now - MAX_TS_DRIFT_SECS - COMMIT_GRACE_SECS / 2,
        };
        v.verify_body_and_commit(&slow, &body_hash(b""))
            .expect("inside the commit window");
        assert_eq!(cache_len(&v), (1, 1));
    }

    #[test]
    fn a_late_copy_is_recorded_as_a_replay_not_a_slow_upload() {
        // A copy that passed phase 1 alongside the original, then finished its
        // body after the commit window, is a replay: the audit record must say
        // so (high risk) rather than blame the clock (medium).
        let (v, _) = fresh_verifier();
        let now: i64 = now_ts().parse().unwrap();
        let original = PhaseOne {
            nonce: nonce_bytes(9),
            body_binding: BodyBinding::Hash(body_hash(b"")),
            key: DecryptionKey::Current,
            ts: now,
        };
        v.verify_body_and_commit(&original, &body_hash(b""))
            .unwrap();
        let late_copy = PhaseOne {
            nonce: nonce_bytes(9),
            body_binding: BodyBinding::Hash(body_hash(b"")),
            key: DecryptionKey::Current,
            ts: now - MAX_TS_DRIFT_SECS - COMMIT_GRACE_SECS - 60,
        };
        assert!(matches!(
            v.verify_body_and_commit(&late_copy, &body_hash(b"")),
            Err(AttestError::NonceReplay)
        ));
        assert_eq!(cache_len(&v), (1, 1));
    }

    #[test]
    fn the_windows_are_exact_at_their_edges() {
        // With a supplied clock, so a second boundary during the test cannot
        // shift the answer.  Phase 1: [ts − 30, ts + 30] in whole seconds.
        let now = 1_800_000_000i64;
        for ts in [now - MAX_TS_DRIFT_SECS, now, now + MAX_TS_DRIFT_SECS] {
            check_drift(ts, now).unwrap();
        }
        for ts in [now - MAX_TS_DRIFT_SECS - 1, now + MAX_TS_DRIFT_SECS + 1] {
            assert!(matches!(
                check_drift(ts, now),
                Err(AttestError::TimestampDrift(d)) if d == MAX_TS_DRIFT_SECS + 1
            ));
        }

        // Commit: the same lower bound, the upper one extended by the grace.
        let latest = now - MAX_TS_DRIFT_SECS - COMMIT_GRACE_SECS;
        for ts in [latest, now, now + MAX_TS_DRIFT_SECS] {
            check_commit_window(ts, now).unwrap();
        }
        assert!(matches!(
            check_commit_window(latest - 1, now),
            Err(AttestError::CommitTooLate(d)) if d == MAX_TS_DRIFT_SECS + COMMIT_GRACE_SECS + 1
        ));
        assert!(matches!(
            check_commit_window(now + MAX_TS_DRIFT_SECS + 1, now),
            Err(AttestError::TimestampDrift(d)) if d == MAX_TS_DRIFT_SECS + 1
        ));
    }

    #[test]
    fn verify_body_and_commit_commits_an_unbound_nonce_too() {
        // Not a path `main` takes, but if it ever were, the nonce must still
        // be committed rather than waved through.
        let (v, _) = fresh_verifier();
        let p1 = PhaseOne {
            nonce: nonce_bytes(3),
            body_binding: BodyBinding::Unbound,
            key: DecryptionKey::Current,
            ts: now_ts().parse().unwrap(),
        };
        v.verify_body_and_commit(&p1, &body_hash(b"anything"))
            .unwrap();
        assert!(matches!(
            v.verify_body_and_commit(&p1, &body_hash(b"anything")),
            Err(AttestError::NonceReplay)
        ));
    }

    #[test]
    fn extreme_timestamps_are_refused_without_overflowing() {
        // `now + i64::MIN` is the value a wrapping `now - ts` would turn into
        // `i64::MIN`, whose `abs` wraps back to `i64::MIN` and so compares as
        // inside the window; the saturating arithmetic must refuse it.
        let now = 1_800_000_000i64;
        for ts in [
            i64::MIN,
            i64::MIN + 1,
            i64::MAX,
            0,
            -1,
            now.wrapping_add(i64::MIN),
        ] {
            assert!(
                matches!(check_drift(ts, now), Err(AttestError::TimestampDrift(_))),
                "{ts} should be outside the phase 1 window"
            );
            assert!(
                check_commit_window(ts, now).is_err(),
                "{ts} should be outside the commit window"
            );
        }
    }

    // ── Previous key ─────────────────────────────────────────────────────────
    //
    // The previous-key client cache is driven through `verify_headers_at` with
    // a supplied clock, as the replay cache is above.

    /// The PEM of a fresh key nothing will encapsulate to.
    fn fresh_pem() -> String {
        DecapsulationKey::generate().to_pem()
    }

    fn write_pem(dir: &tempfile::TempDir, name: &str, pem: &str) -> String {
        let path = dir.path().join(name);
        std::fs::write(&path, pem).unwrap();
        path.to_string_lossy().into_owned()
    }

    /// A verifier with a current and a previous key, and their public keys.
    fn two_key_verifier() -> (Verifier, EncapsulationKey, EncapsulationKey) {
        let current = DecapsulationKey::generate();
        let previous = DecapsulationKey::generate();
        let v = Verifier::from_pems(&current.to_pem(), Some(&previous.to_pem())).unwrap();
        (
            v,
            current.encapsulation_key().unwrap(),
            previous.encapsulation_key().unwrap(),
        )
    }

    /// The ts, nonce and token of a fresh `GET example.com/x` for `pk`.
    struct Signed {
        ts: String,
        nonce: String,
        token: String,
    }

    impl Signed {
        fn new(pk: &EncapsulationKey) -> Self {
            let ts = now_ts();
            let nonce = fresh_nonce_b64();
            let token = make_token(pk, &nonce, &ts, "example.com", "GET", "/x", b"");
            Self { ts, nonce, token }
        }

        fn inputs(&self) -> AttestInputs<'_> {
            AttestInputs {
                ts: &self.ts,
                nonce_b64: &self.nonce,
                token_b64: &self.token,
                host: "example.com",
                method: "GET",
                path: "/x",
            }
        }
    }

    fn previous_clients(v: &Verifier) -> (usize, usize) {
        let clients = v.previous.as_ref().unwrap().clients.lock().unwrap();
        (clients.entries.len(), clients.order.len())
    }

    const CLIENT_A: &str = "192.0.2.1";
    const CLIENT_B: &str = "192.0.2.2";

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn from_config_treats_a_blank_previous_key_as_none() {
        let dir = tempfile::tempdir().unwrap();
        let current = write_pem(&dir, "current.pem", &fresh_pem());
        for blank in ["", "   ", " \t\n"] {
            let cfg = AttestationConfig {
                private_key: current.clone(),
                previous_private_key: blank.into(),
            };
            let v = Verifier::from_config(&cfg).expect("a blank previous key is not an error");
            assert!(v.previous.is_none(), "{blank:?}");
        }
    }

    #[test]
    fn from_config_loads_the_previous_key() {
        let dir = tempfile::tempdir().unwrap();
        let previous = DecapsulationKey::generate();
        let cfg = AttestationConfig {
            private_key: write_pem(&dir, "current.pem", &fresh_pem()),
            previous_private_key: write_pem(&dir, "previous.pem", &previous.to_pem()),
        };
        let v = Verifier::from_config(&cfg).unwrap();
        let req = Signed::new(&previous.encapsulation_key().unwrap());
        let p1 = v.verify_headers(&req.inputs(), None).unwrap();
        assert_eq!(p1.key, DecryptionKey::Previous);
    }

    #[test]
    fn from_config_rejects_a_missing_previous_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AttestationConfig {
            private_key: write_pem(&dir, "current.pem", &fresh_pem()),
            previous_private_key: "/nonexistent/partner-a-previous.pem".into(),
        };
        let err = Verifier::from_config(&cfg)
            .err()
            .expect("missing previous key file must be rejected");
        assert!(
            err.to_string()
                .contains("cannot read attestation previous_private_key /nonexistent/"),
            "{err}"
        );
    }

    #[test]
    fn from_config_rejects_an_unparseable_previous_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AttestationConfig {
            private_key: write_pem(&dir, "current.pem", &fresh_pem()),
            previous_private_key: write_pem(
                &dir,
                "previous.pem",
                "-----BEGIN PRIVATE KEY-----\nnope\n",
            ),
        };
        let err = Verifier::from_config(&cfg)
            .err()
            .expect("unparseable previous key file must be rejected");
        assert!(
            err.to_string()
                .contains("cannot parse attestation previous_private_key"),
            "{err}"
        );
    }

    #[test]
    fn from_config_rejects_a_previous_key_equal_to_the_current_key() {
        let dir = tempfile::tempdir().unwrap();
        let pem = fresh_pem();
        let current = write_pem(&dir, "current.pem", &pem);
        // The same file, and a copy of it under another name.
        for previous in [current.clone(), write_pem(&dir, "copy.pem", &pem)] {
            let cfg = AttestationConfig {
                private_key: current.clone(),
                previous_private_key: previous,
            };
            let err = Verifier::from_config(&cfg)
                .err()
                .expect("a previous key equal to the current key must be rejected");
            assert!(err.to_string().contains("same key"), "{err}");
        }
        assert!(Verifier::from_pems(&pem, Some(&pem)).is_err());
    }

    #[test]
    fn from_config_rejects_the_current_key_in_a_differently_formatted_file() {
        let dir = tempfile::tempdir().unwrap();
        let pem = fresh_pem();
        let crlf = pem.replace('\n', "\r\n");
        assert_ne!(crlf, pem);
        let cfg = AttestationConfig {
            private_key: write_pem(&dir, "current.pem", &pem),
            previous_private_key: write_pem(&dir, "previous.pem", &crlf),
        };
        let err = Verifier::from_config(&cfg)
            .err()
            .expect("the same key with CRLF line endings must be rejected");
        assert!(err.to_string().contains("same key"), "{err}");
    }

    #[test]
    fn tokens_for_either_key_are_accepted_and_report_their_key() {
        let (v, current, previous) = two_key_verifier();
        for (pk, key) in [
            (&current, DecryptionKey::Current),
            (&previous, DecryptionKey::Previous),
        ] {
            let req = Signed::new(pk);
            let p1 = v.verify_headers(&req.inputs(), ip(CLIENT_A)).unwrap();
            assert_eq!(p1.key, key);
            v.verify_body_and_commit(&p1, &body_hash(b"")).unwrap();
        }
    }

    #[test]
    fn a_previous_key_token_fails_to_decrypt_without_a_previous_key() {
        let (v, current) = fresh_verifier();
        let previous = DecapsulationKey::generate().encapsulation_key().unwrap();
        let p1 = v
            .verify_headers(&Signed::new(&current).inputs(), ip(CLIENT_A))
            .unwrap();
        assert_eq!(p1.key, DecryptionKey::Current);
        assert!(matches!(
            v.verify_headers(&Signed::new(&previous).inputs(), ip(CLIENT_A)),
            Err(AttestError::DecryptFailed)
        ));
    }

    #[test]
    fn a_token_for_a_third_key_fails_to_decrypt() {
        let (v, _, _) = two_key_verifier();
        let other = DecapsulationKey::generate().encapsulation_key().unwrap();
        let req = Signed::new(&other);
        assert!(matches!(
            v.verify_headers(&req.inputs(), ip(CLIENT_A)),
            Err(AttestError::DecryptFailed)
        ));
        assert_eq!(previous_clients(&v), (0, 0));
    }

    #[test]
    fn a_previous_key_token_for_another_request_is_a_mismatch() {
        let (v, _, previous) = two_key_verifier();
        let req = Signed::new(&previous);
        let mut inputs = req.inputs();
        inputs.method = "POST";
        assert!(matches!(
            v.verify_headers(&inputs, ip(CLIENT_A)),
            Err(AttestError::PlaintextMismatch)
        ));
        assert_eq!(previous_clients(&v), (0, 0), "a rejection records nothing");
    }

    #[test]
    fn replay_protection_is_shared_between_the_keys() {
        let (v, current, previous) = two_key_verifier();
        for (first, second) in [(&current, &previous), (&previous, &current)] {
            let accepted = Signed::new(first);
            let p1 = v.verify_headers(&accepted.inputs(), None).unwrap();
            v.verify_body_and_commit(&p1, &body_hash(b"")).unwrap();

            // The same nonce, under the other key.
            let ts = now_ts();
            let token = make_token(second, &accepted.nonce, &ts, "example.com", "GET", "/x", b"");
            let replay = Signed {
                ts,
                nonce: accepted.nonce.clone(),
                token,
            };
            assert!(matches!(
                v.verify_headers(&replay.inputs(), None),
                Err(AttestError::NonceReplay)
            ));
        }
    }

    #[test]
    fn a_previous_key_client_gets_the_previous_key_first_until_it_moves_on() {
        let (v, current, previous) = two_key_verifier();
        let t0 = Instant::now();
        assert_eq!(v.attempt_order(ip(CLIENT_A), t0), CURRENT_FIRST);

        let p1 = v
            .verify_headers_at(&Signed::new(&previous).inputs(), ip(CLIENT_A), t0)
            .unwrap();
        assert_eq!(p1.key, DecryptionKey::Previous);
        assert_eq!(previous_clients(&v), (1, 1));
        assert_eq!(v.attempt_order(ip(CLIENT_A), t0), PREVIOUS_FIRST);
        // Another address is unaffected.
        assert_eq!(v.attempt_order(ip(CLIENT_B), t0), CURRENT_FIRST);
        assert_eq!(v.attempt_order(None, t0), CURRENT_FIRST);

        // Further previous-key tokens keep the entry; a current-key token is
        // still accepted, after which the entry no longer prefers the previous
        // key but keeps its slot.
        let p1 = v
            .verify_headers_at(&Signed::new(&previous).inputs(), ip(CLIENT_A), t0)
            .unwrap();
        assert_eq!(p1.key, DecryptionKey::Previous);
        assert_eq!(previous_clients(&v).0, 1);
        let p1 = v
            .verify_headers_at(&Signed::new(&current).inputs(), ip(CLIENT_A), t0)
            .unwrap();
        assert_eq!(p1.key, DecryptionKey::Current);
        assert_eq!(previous_clients(&v), (1, 1));
        assert_eq!(v.attempt_order(ip(CLIENT_A), t0), CURRENT_FIRST);

        // Back on the previous key: preferred again, in the same slot.
        v.verify_headers_at(&Signed::new(&previous).inputs(), ip(CLIENT_A), t0)
            .unwrap();
        assert_eq!(previous_clients(&v), (1, 1));
        assert_eq!(v.attempt_order(ip(CLIENT_A), t0), PREVIOUS_FIRST);
    }

    #[test]
    fn a_previous_key_client_entry_expires_after_the_ttl() {
        let (v, _, previous) = two_key_verifier();
        let t0 = Instant::now();
        v.verify_headers_at(&Signed::new(&previous).inputs(), ip(CLIENT_A), t0)
            .unwrap();
        let just_inside = t0 + PREVIOUS_KEY_CLIENT_TTL - Duration::from_secs(1);
        assert_eq!(v.attempt_order(ip(CLIENT_A), just_inside), PREVIOUS_FIRST);
        let expiry = t0 + PREVIOUS_KEY_CLIENT_TTL;
        assert_eq!(v.attempt_order(ip(CLIENT_A), expiry), CURRENT_FIRST);

        // Seen again with the previous key: recorded afresh, and the expired
        // queue entry is dropped on the way.
        v.verify_headers_at(&Signed::new(&previous).inputs(), ip(CLIENT_A), expiry)
            .unwrap();
        assert_eq!(previous_clients(&v), (1, 1));
        let later = expiry + PREVIOUS_KEY_CLIENT_TTL - Duration::from_secs(1);
        assert_eq!(v.attempt_order(ip(CLIENT_A), later), PREVIOUS_FIRST);
    }

    #[test]
    fn nothing_is_recorded_without_a_previous_key_or_a_client_ip() {
        let (v, current) = fresh_verifier();
        let t0 = Instant::now();
        v.verify_headers_at(&Signed::new(&current).inputs(), ip(CLIENT_A), t0)
            .unwrap();
        assert!(v.previous.is_none());
        assert_eq!(v.attempt_order(ip(CLIENT_A), t0), CURRENT_ONLY);

        let (v, _, previous) = two_key_verifier();
        let p1 = v
            .verify_headers_at(&Signed::new(&previous).inputs(), None, t0)
            .unwrap();
        assert_eq!(p1.key, DecryptionKey::Previous);
        assert_eq!(previous_clients(&v), (0, 0));
        assert_eq!(v.attempt_order(None, t0), CURRENT_FIRST);
    }

    #[test]
    fn an_expired_entry_is_replaced_and_its_old_slot_dropped() {
        let mut clients = PreviousKeyClients::default();
        let a: IpAddr = CLIENT_A.parse().unwrap();
        let b: IpAddr = CLIENT_B.parse().unwrap();
        let t0 = Instant::now();
        clients.insert(b, t0);
        clients.insert(a, t0 + Duration::from_secs(1));
        clients.clear(&a);
        assert!(!clients.contains(&a, t0));

        // A's entry expires; recording it again takes a new slot, and the
        // old one is dropped once it reaches the front.
        let later = t0 + PREVIOUS_KEY_CLIENT_TTL + Duration::from_secs(1);
        clients.insert(a, later);
        assert!(clients.contains(&a, later));
        assert!(!clients.contains(&b, later));
        assert_eq!((clients.entries.len(), clients.order.len()), (1, 1));
    }

    #[test]
    fn a_client_alternating_keys_keeps_one_slot() {
        let mut clients = PreviousKeyClients::default();
        let a: IpAddr = CLIENT_A.parse().unwrap();
        let b: IpAddr = CLIENT_B.parse().unwrap();
        let t0 = Instant::now();
        clients.insert(b, t0);
        for _ in 0..200_000 {
            clients.insert(a, t0);
            assert!(clients.contains(&a, t0));
            clients.clear(&a);
            assert!(!clients.contains(&a, t0));
        }
        assert_eq!((clients.entries.len(), clients.order.len()), (2, 2));
        assert!(clients.contains(&b, t0), "another client's entry survives");
    }

    // ── Key selection ───────────────────────────────────────────────────────

    /// A `select_key` check that passes only `b"match"`.
    fn matches_only(plaintext: &[u8]) -> Result<(), AttestError> {
        if plaintext == b"match" {
            Ok(())
        } else {
            Err(AttestError::PlaintextMismatch)
        }
    }

    fn attempt(key: DecryptionKey, plaintext: Option<&[u8]>) -> (DecryptionKey, Option<Vec<u8>>) {
        (key, plaintext.map(<[u8]>::to_vec))
    }

    #[test]
    fn a_key_that_decrypts_to_a_mismatch_does_not_end_the_search() {
        use DecryptionKey::{Current, Previous};
        for (first, second) in [(Current, Previous), (Previous, Current)] {
            let attempts = [
                attempt(first, Some(b"garbage")),
                attempt(second, Some(b"match")),
            ];
            let (key, ()) = select_key(attempts, matches_only).unwrap();
            assert_eq!(key, second);
        }
    }

    #[test]
    fn key_selection_reports_mismatch_when_anything_decrypted() {
        use DecryptionKey::{Current, Previous};
        let cases = [
            [attempt(Current, Some(b"x")), attempt(Previous, Some(b"y"))],
            [attempt(Current, Some(b"x")), attempt(Previous, None)],
            [attempt(Current, None), attempt(Previous, Some(b"y"))],
        ];
        for attempts in cases {
            assert!(matches!(
                select_key(attempts, matches_only),
                Err(AttestError::PlaintextMismatch)
            ));
        }
        assert!(matches!(
            select_key([attempt(Current, None), attempt(Previous, None)], matches_only),
            Err(AttestError::DecryptFailed)
        ));
    }

    #[test]
    fn a_wrong_path_is_a_mismatch_under_either_key_and_either_order() {
        let (v, current, previous) = two_key_verifier();
        let t0 = Instant::now();
        // A is cached as a previous-key client, B is not.
        v.verify_headers_at(&Signed::new(&previous).inputs(), ip(CLIENT_A), t0)
            .unwrap();
        assert_eq!(v.attempt_order(ip(CLIENT_A), t0), PREVIOUS_FIRST);
        assert_eq!(v.attempt_order(ip(CLIENT_B), t0), CURRENT_FIRST);
        for pk in [&current, &previous] {
            for client in [CLIENT_A, CLIENT_B] {
                let req = Signed::new(pk);
                let mut inputs = req.inputs();
                inputs.path = "/elsewhere";
                assert!(
                    matches!(
                        v.verify_headers_at(&inputs, ip(client), t0),
                        Err(AttestError::PlaintextMismatch)
                    ),
                    "{client}"
                );
            }
        }
        // The rejections changed nothing.
        assert_eq!(v.attempt_order(ip(CLIENT_A), t0), PREVIOUS_FIRST);
        assert_eq!(v.attempt_order(ip(CLIENT_B), t0), CURRENT_FIRST);
    }

    #[test]
    fn a_full_previous_key_client_cache_drops_its_oldest_entry() {
        let mut clients = PreviousKeyClients::default();
        let t0 = Instant::now();
        let addr = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        for i in 0..MAX_PREVIOUS_KEY_CLIENTS as u32 {
            clients.insert(addr(i), t0);
        }
        assert_eq!(clients.entries.len(), MAX_PREVIOUS_KEY_CLIENTS);

        let newest = addr(MAX_PREVIOUS_KEY_CLIENTS as u32);
        clients.insert(newest, t0);
        assert_eq!(clients.entries.len(), MAX_PREVIOUS_KEY_CLIENTS);
        assert_eq!(clients.order.len(), MAX_PREVIOUS_KEY_CLIENTS);
        assert!(!clients.contains(&addr(0), t0), "the oldest entry is dropped");
        assert!(clients.contains(&addr(1), t0));
        assert!(clients.contains(&newest, t0));
    }

    // ── Tokens valid under both keys ────────────────────────────────────────
    //
    // AES-GCM is not key-committing: a holder of `other`'s private key can craft
    // a ciphertext that authenticates under both keys (valid under one, garbage
    // under the other). Verdicts must not depend on attempt order.

    /// The GCM keystream for `k` under the all-zero IV.
    fn keystream(k: &[u8; AES_KEY_LEN], len: usize) -> Vec<u8> {
        let mut tag = [0u8; TAG_LEN];
        let zeros = vec![0u8; len];
        encrypt_aead(Cipher::aes_256_gcm(), k, Some(&[0u8; IV_LEN]), &[], &zeros, &mut tag).unwrap()
    }

    /// The GCM tag of ciphertext `c` under `k` and the all-zero IV.
    fn tag(k: &[u8; AES_KEY_LEN], c: &[u8]) -> u128 {
        let ks = keystream(k, c.len());
        let p: Vec<u8> = c.iter().zip(&ks).map(|(a, b)| a ^ b).collect();
        let mut tag = [0u8; TAG_LEN];
        let again =
            encrypt_aead(Cipher::aes_256_gcm(), k, Some(&[0u8; IV_LEN]), &[], &p, &mut tag).unwrap();
        assert_eq!(again, c);
        u128::from_be_bytes(tag)
    }

    /// (ts, nonce, token, path) for a `GET example.com/<path>` token valid
    /// under `valid` whose tag also authenticates under `other`.
    fn dual_key_token(
        valid: &DecapsulationKey,
        other: &DecapsulationKey,
    ) -> (String, String, String, String) {
        const FREE: usize = 40;
        loop {
            let (kem_ct, shared) = valid.encapsulation_key().unwrap().encapsulate().unwrap();
            let k1 = kdf(shared.as_bytes());
            let k2 = kdf(other.decapsulate(&kem_ct).unwrap().as_bytes());
            let ts = now_ts();
            let nonce = fresh_nonce_b64();
            let base_path = format!("/{}", "@".repeat(FREE));
            let pt = format!(
                "denbrowser-attest:v3\n{nonce}\n{ts}\nexample.com\nGET\n{base_path}\n{}",
                sha384_hex(b"")
            );
            let start = pt.find(&base_path).unwrap() + 1;
            let ks1 = keystream(&k1, pt.len());
            let c0: Vec<u8> = pt.bytes().zip(&ks1).map(|(a, b)| a ^ b).collect();
            let f = |c: &[u8]| tag(&k1, c) ^ tag(&k2, c);
            let f0 = f(&c0);
            let vars: Vec<(usize, u8)> = (start..start + FREE)
                .flat_map(|i| (0..4).map(move |b| (i, 1u8 << b)))
                .collect();
            // Solve tag(k1) == tag(k2) over the low bits of the path bytes.
            // basis[bit] = (vector, combination of vars)
            let mut basis: Vec<Option<(u128, Vec<bool>)>> = vec![None; 128];
            for (j, &(i, m)) in vars.iter().enumerate() {
                let mut c = c0.clone();
                c[i] ^= m;
                let mut v = f(&c) ^ f0;
                let mut combo = vec![false; vars.len()];
                combo[j] = true;
                for bit in (0..128).rev() {
                    if v >> bit & 1 == 0 {
                        continue;
                    }
                    match &basis[bit] {
                        Some((bv, bc)) => {
                            v ^= bv;
                            for (x, y) in combo.iter_mut().zip(bc) {
                                *x ^= y;
                            }
                        }
                        None => {
                            basis[bit] = Some((v, combo.clone()));
                            break;
                        }
                    }
                }
            }
            let mut t = f0;
            let mut combo = vec![false; vars.len()];
            let mut solved = true;
            for bit in (0..128).rev() {
                if t >> bit & 1 == 0 {
                    continue;
                }
                match &basis[bit] {
                    Some((bv, bc)) => {
                        t ^= bv;
                        for (x, y) in combo.iter_mut().zip(bc) {
                            *x ^= y;
                        }
                    }
                    None => {
                        solved = false;
                        break;
                    }
                }
            }
            if !solved {
                continue;
            }
            let mut c = c0.clone();
            for (j, &(i, m)) in vars.iter().enumerate() {
                if combo[j] {
                    c[i] ^= m;
                }
            }
            let t = tag(&k1, &c);
            assert_eq!(t, tag(&k2, &c), "the tag must authenticate under both keys");
            let p1: Vec<u8> = c.iter().zip(&ks1).map(|(a, b)| a ^ b).collect();
            let path = String::from_utf8(p1[start - 1..start + FREE].to_vec()).unwrap();
            let mut token = kem_ct;
            token.extend_from_slice(&[0u8; IV_LEN]);
            token.extend_from_slice(&c);
            token.extend_from_slice(&t.to_be_bytes());
            return (ts, nonce, STANDARD.encode(token), path);
        }
    }

    fn outcome(r: Result<PhaseOne, AttestError>) -> Result<DecryptionKey, String> {
        r.map(|p| p.key).map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn a_token_valid_under_both_keys_gets_the_same_verdict_in_any_order() {
        use DecryptionKey::{Current, Previous};
        let current = DecapsulationKey::generate();
        let previous = DecapsulationKey::generate();
        let v = Verifier::from_pems(&current.to_pem(), Some(&previous.to_pem())).unwrap();
        let t0 = Instant::now();
        // A is cached as a previous-key client, B is not.
        let previous_pk = previous.encapsulation_key().unwrap();
        v.verify_headers_at(&Signed::new(&previous_pk).inputs(), ip(CLIENT_A), t0)
            .unwrap();
        assert_eq!(v.attempt_order(ip(CLIENT_A), t0), PREVIOUS_FIRST);
        assert_eq!(v.attempt_order(ip(CLIENT_B), t0), CURRENT_FIRST);

        for (valid, valid_key, other_key) in [
            (Previous, &previous, &current),
            (Current, &current, &previous),
        ] {
            let (ts, nonce, token, path) = dual_key_token(valid_key, other_key);
            let inputs = AttestInputs {
                ts: &ts,
                nonce_b64: &nonce,
                token_b64: &token,
                host: "example.com",
                method: "GET",
                path: &path,
            };
            for client in [ip(CLIENT_A), ip(CLIENT_B), None] {
                assert_eq!(
                    outcome(v.verify_headers_at(&inputs, client, t0)),
                    Ok(valid),
                    "{valid:?} from {client:?}"
                );
            }

            let wrong_path = format!("{path}Z");
            let mut wrong = inputs;
            wrong.path = &wrong_path;
            for client in [ip(CLIENT_A), ip(CLIENT_B)] {
                assert!(
                    matches!(
                        v.verify_headers_at(&wrong, client, t0),
                        Err(AttestError::PlaintextMismatch)
                    ),
                    "{valid:?} with a wrong path from {client:?}"
                );
            }
        }
    }
}
