//! Tickets: what makes a sign-in or a registration single use, and what each
//! one is *for*, without the runtime remembering any of them.
//!
//! `request/options` and `register/options` are open to anyone who can
//! connect, so a table of what they issued is a table anyone can fill. Nothing
//! is kept at issue. A ticket carries a nonce, its expiry and a MAC under a key
//! this process drew at boot; the MAC binds what the ticket is for (the tenant
//! and the interaction, or the wallet's commitment), so the verify call
//! recomputes it from what the client sends back and the client cannot move
//! a ticket to another interaction. Spent nonces are kept only once a sign-in
//! or a registration has verified, and only until the ticket would have
//! expired anyway: that set grows with verified work only, each entry costing
//! its author a signature. Registration is open, so that work is anyone's to
//! do; the set's capacity is a ceiling on verified sign-ins per minute for
//! everyone, and it is sized so that reaching it takes a flood, not a crowd.
//!
//! Nothing here survives a restart, and nothing should: the key is per boot,
//! so every ticket in flight becomes worthless. That is the safe direction to
//! fail in.
//!
//! ```text
//! ticket = nonce[16] ‖ expires_at[8] ‖ HMAC-SHA256(key, nonce ‖ expires_at ‖ binding)[32]
//! ```
//!
//! `expires_at` is milliseconds since this process started: a monotonic clock,
//! meaningless to any other boot, which the per-boot key makes true of the
//! whole ticket anyway.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;

/// How long a sign-in ticket is good for: long enough to sign, short enough
/// that a captured signature is stale before it could be used.
pub const DEFAULT_TTL: Duration = Duration::from_secs(60);

/// Spent tickets remembered at once: the bound on what *verified* sign-ins and
/// registrations can make the runtime hold, swept as they expire.
pub const DEFAULT_CAPACITY: usize = 1 << 16;

const NONCE_LEN: usize = 16;
const EXPIRY_LEN: usize = 8;
const TAG_LEN: usize = 32;
/// A ticket on the wire, before base64url.
pub const TICKET_LEN: usize = NONCE_LEN + EXPIRY_LEN + TAG_LEN;

/// Why a ticket could not be used. Distinguished for the log, never for the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeError {
    /// Not a ticket this boot issued for this binding.
    Invalid,
    Expired,
    Used,
    /// The spent set is full: too many valid sign-ins within one lifetime.
    Full,
}

impl std::fmt::Display for ChallengeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ChallengeError::Invalid => "no such challenge",
            ChallengeError::Expired => "the challenge expired",
            ChallengeError::Used => "the challenge has already been used",
            ChallengeError::Full => "too many sign-ins at once",
        })
    }
}

pub struct ChallengeStore {
    key: hmac::Key,
    boot: Instant,
    ttl: Duration,
    capacity: usize,
    /// Nonces spent, each until its ticket's expiry.
    used: Mutex<HashMap<[u8; NONCE_LEN], Instant>>,
}

impl std::fmt::Debug for ChallengeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeStore")
            .field("ttl", &self.ttl)
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl ChallengeStore {
    /// `key` is this boot's: 32 bytes from the enclave's entropy, held only here.
    pub fn new(key: &[u8; 32], ttl: Duration, capacity: usize) -> Self {
        ChallengeStore {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            boot: Instant::now(),
            ttl,
            capacity: capacity.max(1),
            used: Mutex::new(HashMap::new()),
        }
    }

    /// A ticket for `binding`, good for the store's lifetime. Nothing is kept.
    ///
    /// `nonce` comes from the enclave's entropy: what makes two tickets for one
    /// binding distinct, and a spent one unrepeatable.
    pub fn issue(&self, nonce: [u8; NONCE_LEN], binding: &[u8]) -> [u8; TICKET_LEN] {
        self.issue_for(nonce, self.ttl, binding)
    }

    /// A ticket good for `ttl` instead.
    pub fn issue_for(
        &self,
        nonce: [u8; NONCE_LEN],
        ttl: Duration,
        binding: &[u8],
    ) -> [u8; TICKET_LEN] {
        let expires_at = u64::try_from((Instant::now() + ttl - self.boot).as_millis())
            .unwrap_or(u64::MAX)
            .to_be_bytes();
        let tag = hmac::sign(&self.key, &[&nonce[..], &expires_at, binding].concat());
        let mut ticket = [0u8; TICKET_LEN];
        ticket[..NONCE_LEN].copy_from_slice(&nonce);
        ticket[NONCE_LEN..NONCE_LEN + EXPIRY_LEN].copy_from_slice(&expires_at);
        ticket[NONCE_LEN + EXPIRY_LEN..].copy_from_slice(tag.as_ref());
        ticket
    }

    /// Whether `ticket` is this boot's, for `binding`, and not yet expired. The
    /// MAC first, so a forged ticket learns nothing about time. Records nothing:
    /// spending is for after the signature verified.
    pub fn check(&self, ticket: &[u8], binding: &[u8]) -> Result<(), ChallengeError> {
        let (nonce, expiry, tag) = split(ticket).ok_or(ChallengeError::Invalid)?;
        hmac::verify(&self.key, &[nonce, expiry, binding].concat(), tag)
            .map_err(|_| ChallengeError::Invalid)?;
        if self.expired(expiry, Instant::now()) {
            return Err(ChallengeError::Expired);
        }
        Ok(())
    }

    /// Spend a ticket that [`Self::check`] accepted and whose answer verified:
    /// once. Under one lock with the expiry, so two copies of one answer cannot
    /// both pass, and one past its time cannot pass at all even if its entry
    /// was swept.
    pub fn spend(&self, ticket: &[u8]) -> Result<(), ChallengeError> {
        let (nonce, expiry, _) = split(ticket).ok_or(ChallengeError::Invalid)?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| ChallengeError::Invalid)?;
        let now = Instant::now();
        let mut used = self.used.lock().expect("ticket store poisoned");
        if self.expired(expiry, now) {
            return Err(ChallengeError::Expired);
        }
        used.retain(|_, expires| *expires > now);
        if used.contains_key(&nonce) {
            return Err(ChallengeError::Used);
        }
        if used.len() >= self.capacity {
            return Err(ChallengeError::Full);
        }
        let expires = self.expires_at(expiry).unwrap_or(now);
        used.insert(nonce, expires);
        Ok(())
    }

    /// Spent tickets still remembered.
    pub fn outstanding(&self) -> usize {
        let now = Instant::now();
        let mut used = self.used.lock().expect("ticket store poisoned");
        used.retain(|_, expires| *expires > now);
        used.len()
    }

    fn expires_at(&self, expiry: &[u8]) -> Option<Instant> {
        let ms = u64::from_be_bytes(expiry.try_into().ok()?);
        self.boot.checked_add(Duration::from_millis(ms))
    }

    fn expired(&self, expiry: &[u8], now: Instant) -> bool {
        self.expires_at(expiry).is_none_or(|at| at <= now)
    }
}

fn split(ticket: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    if ticket.len() != TICKET_LEN {
        return None;
    }
    Some((
        &ticket[..NONCE_LEN],
        &ticket[NONCE_LEN..NONCE_LEN + EXPIRY_LEN],
        &ticket[NONCE_LEN + EXPIRY_LEN..],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0x42; 32];

    fn store() -> ChallengeStore {
        ChallengeStore::new(&KEY, DEFAULT_TTL, DEFAULT_CAPACITY)
    }

    /// Issued for a binding, it checks for that binding, is spent once, and the
    /// store held nothing until it was spent.
    #[test]
    fn a_ticket_round_trips_and_is_spent_once() {
        let store = store();
        let ticket = store.issue([1; 16], b"tenant|POST /sign");
        assert_eq!(store.outstanding(), 0, "issuing keeps nothing");
        store.check(&ticket, b"tenant|POST /sign").unwrap();
        store.spend(&ticket).unwrap();
        assert_eq!(store.spend(&ticket).unwrap_err(), ChallengeError::Used);
        assert_eq!(store.outstanding(), 1);
    }

    /// Another binding, another boot's key, a flipped byte, a wrong length: all
    /// the same refusal.
    #[test]
    fn a_ticket_is_bound_to_what_it_was_issued_for() {
        let store = store();
        let ticket = store.issue([1; 16], b"tenant|POST /sign");
        assert_eq!(
            store.check(&ticket, b"tenant|POST /withdraw").unwrap_err(),
            ChallengeError::Invalid
        );
        let other_boot = ChallengeStore::new(&[0x43; 32], DEFAULT_TTL, DEFAULT_CAPACITY);
        assert_eq!(
            other_boot.check(&ticket, b"tenant|POST /sign").unwrap_err(),
            ChallengeError::Invalid
        );
        let mut tampered = ticket;
        tampered[NONCE_LEN + 2] ^= 1; // the expiry
        assert_eq!(
            store.check(&tampered, b"tenant|POST /sign").unwrap_err(),
            ChallengeError::Invalid
        );
        assert_eq!(
            store
                .check(&ticket[..TICKET_LEN - 1], b"tenant|POST /sign")
                .unwrap_err(),
            ChallengeError::Invalid
        );
        assert_eq!(
            store.spend(&ticket[1..]).unwrap_err(),
            ChallengeError::Invalid
        );
    }

    #[test]
    fn an_expired_ticket_is_refused_to_check_and_to_spend() {
        let store = ChallengeStore::new(&KEY, Duration::from_millis(1), DEFAULT_CAPACITY);
        let ticket = store.issue([2; 16], b"x");
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(
            store.check(&ticket, b"x").unwrap_err(),
            ChallengeError::Expired
        );
        assert_eq!(store.spend(&ticket).unwrap_err(), ChallengeError::Expired);
    }

    /// Issuing is unauthenticated, so it holds nothing; spending is bounded
    /// against the verified, and refuses rather than evicting live entries.
    #[test]
    fn the_spent_set_is_bounded_and_swept() {
        let store = ChallengeStore::new(&KEY, Duration::from_millis(30), 2);
        for i in 0..100u8 {
            store.issue([i; 16], b"x");
        }
        assert_eq!(store.outstanding(), 0);
        let (a, b, c) = (
            store.issue([1; 16], b"x"),
            store.issue([2; 16], b"x"),
            store.issue([3; 16], b"x"),
        );
        store.spend(&a).unwrap();
        store.spend(&b).unwrap();
        assert_eq!(store.spend(&c).unwrap_err(), ChallengeError::Full);
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(store.outstanding(), 0);
        assert_eq!(store.spend(&c).unwrap_err(), ChallengeError::Expired);
        store
            .spend(&store.issue([4; 16], b"x"))
            .expect("a fresh ticket spends");
    }

    /// Two copies of one answer racing the expiry: at most one spends, and an
    /// expired one never does, whether or not its entry was swept.
    #[test]
    fn a_replay_across_the_expiry_boundary_cannot_spend_twice() {
        let store = ChallengeStore::new(&KEY, Duration::from_millis(40), DEFAULT_CAPACITY);
        let ticket = store.issue([5; 16], b"x");
        store.check(&ticket, b"x").unwrap();
        store.spend(&ticket).unwrap();
        assert_eq!(store.spend(&ticket).unwrap_err(), ChallengeError::Used);
        std::thread::sleep(Duration::from_millis(60));
        // Swept and expired: still not spendable.
        assert_eq!(store.outstanding(), 0);
        assert_eq!(store.spend(&ticket).unwrap_err(), ChallengeError::Expired);
    }
}
