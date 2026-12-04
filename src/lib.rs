#![forbid(unsafe_code)]

//! Authenticate by `mysql_native_password`, the login plugin every
//! `MariaDB` server speaks and MySQL spoke until 8.4 turned it off by
//! default and 9.0 removed it. The name is the protocol's, older than the
//! fork. Both directions: the answer a client presents, and the check a
//! server makes of it.
//!
//! The answer is `SHA1(password) XOR SHA1(nonce + SHA1(SHA1(password)))`.
//! The server holds `SHA1(SHA1(password))` and recovers `SHA1(password)`
//! from the answer to check it, and a listener on the wire gets neither.
//! It is one answer and no more: a server that asks for more after it is
//! not speaking this plugin.
//!
//! The mechanism in its own module, both directions (the owner,
//! 2026-12-04: *Each authentication should be in its module aka repo*):
//! outward, a `password` identity presented by this plugin
//! ([`NativePasswordPresenter`], through `authenticate::present`); inward,
//! a client's answer claimed for the gates ([`NativeInward`], through
//! `authenticate::admit`) and checked against the accounts a far end holds
//! ([`NativeAuthenticator`]). The packets it travels in are the MySQL
//! protocol's, which `xmip-core-library-mariadb` writes and reads, and a
//! transport reaches this module only through the capability's seams,
//! handed in by the build.

use codec::sha1::{DIGEST_LENGTH, digest};
use xcore::{Assurance, IdentityClass, Layer, Mechanism};

pub mod admit;
pub mod present;

pub use admit::{NativeAuthenticator, NativeInward};
pub use present::NativePasswordPresenter;

/// The plugin's name on the wire.
pub const PLUGIN: &str = "mysql_native_password";

/// The mechanism, declared by this module, which implements it: a secret
/// both sides hold, proved by whoever opened the connection.
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "mysql-native-password",
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// `password` scrambled with `nonce`, the answer a client presents. Empty
/// for an empty password, which is what a server expects of an account
/// without one.
#[must_use]
pub fn scramble(password: &str, nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let first = digest(password.as_bytes());
    let second = digest(&first);
    let mut salted = Vec::with_capacity(nonce.len() + DIGEST_LENGTH);
    salted.extend_from_slice(nonce);
    salted.extend_from_slice(&second);
    let third = digest(&salted);
    first.iter().zip(third).map(|(a, b)| a ^ b).collect()
}

/// What a server holds of `password`: `SHA1(SHA1(password))`, as MySQL's
/// `mysql.user` keeps it; empty for an account without one.
#[must_use]
pub fn held(password: &str) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    digest(&digest(password.as_bytes())).to_vec()
}

/// Whether `response`, a client's answer to `nonce`, proves the password a
/// server holds as `held` ([`held`]): `SHA1(password)` recovered from the
/// answer and hashed once more, compared in constant time. An account
/// without a password takes an empty answer alone.
#[must_use]
pub fn proves(held: &[u8], nonce: &[u8], response: &[u8]) -> bool {
    if held.is_empty() || response.len() != DIGEST_LENGTH {
        return held.is_empty() && response.is_empty();
    }
    let mut salted = Vec::with_capacity(nonce.len() + held.len());
    salted.extend_from_slice(nonce);
    salted.extend_from_slice(held);
    let recovered: Vec<u8> = digest(&salted)
        .iter()
        .zip(response)
        .map(|(a, b)| a ^ b)
        .collect();
    codec::constant_time::equal(&digest(&recovered), held)
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::hex;

    #[test]
    fn the_answer_is_the_documented_scramble_and_the_server_checks_it() {
        let nonce: Vec<u8> = (1..=20).collect();
        let scrambled = scramble("secret", &nonce);
        assert_eq!(scrambled.len(), DIGEST_LENGTH);
        let mut salted = nonce.clone();
        salted.extend_from_slice(&digest(&digest(b"secret")));
        let expected: Vec<u8> = digest(b"secret")
            .iter()
            .zip(digest(&salted))
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(hex::encode(&scrambled), hex::encode(&expected));
        let secret = held("secret");
        assert_eq!(secret, digest(&digest(b"secret")));
        assert!(proves(&secret, &nonce, &scrambled));
        assert!(
            !proves(&held("wrong"), &nonce, &scrambled),
            "a wrong password"
        );
        assert!(!proves(&secret, &[0; 20], &scrambled), "another nonce");
        assert!(!proves(&secret, &nonce, &scrambled[1..]), "cut short");
        assert!(!proves(&secret, &nonce, &[]), "no answer to a password");
        assert_eq!(scramble("", &nonce), [] as [u8; 0]);
        assert!(proves(&held(""), &nonce, &[]));
        assert!(!proves(&held(""), &nonce, &scrambled), "an answer to none");
    }

    #[test]
    fn the_mechanism_is_declared_here_as_a_shared_secret_that_authenticates() {
        let declared = mechanism();
        assert_eq!(declared.name(), "mysql-native-password");
        assert_eq!(declared.class(), IdentityClass::SharedSecret);
        assert_eq!(declared.layer(), Layer::Transport);
        assert!(declared.authenticates());
    }
}
