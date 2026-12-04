//! The inward side a far end steps a `mysql_native_password` login through
//! (`authenticate::admit`): the client's one answer, a claim for the gates,
//! and the accounts the gates check it against.
//!
//! The claim is this mechanism's, its value the user the handshake
//! response named and its proof the nonce the greeting or a switch issued
//! and the answer, each in hexadecimal ([`NONCE`], [`ANSWER`]), so the
//! inward chain checks it with a [`NativeAuthenticator`] and resolves and
//! authorizes its Party as for every arrival. Nothing goes back last: the
//! protocol's OK follows.

use std::collections::HashMap;
use std::fmt;

use authenticate::admit::{Claim, Claiming, Inward, Opening};
use authenticate::{AuthenticateError, Authenticator};
use codec::hex;
use codec::sha1::DIGEST_LENGTH;
use context::Verified;
use identify::Presented;
use xcore::Mechanism;

use crate::{PLUGIN, held, mechanism, proves};

/// The proof a claim carries the nonce the client answered under, in
/// hexadecimal.
pub const NONCE: &str = "mysql-native-password.nonce";
/// The proof a claim carries the client's answer under, in hexadecimal.
pub const ANSWER: &str = "mysql-native-password.answer";

/// The plugin's inward side: the client's answer, claimed for the gates.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeInward;

impl Inward for NativeInward {
    fn names(&self) -> &'static [&'static str] {
        &[PLUGIN]
    }

    fn open(&self, name: &str, opening: &Opening<'_>) -> Option<Box<dyn Claiming>> {
        (name == PLUGIN).then(|| {
            Box::new(Answered {
                user: opening.user.map(str::to_string),
                nonce: opening.nonce.map(<[u8]>::to_vec),
                claimed: false,
            }) as Box<dyn Claiming>
        })
    }
}

/// One client's login at the far end: the user and nonce its opening
/// carried, and whether it answered.
struct Answered {
    user: Option<String>,
    nonce: Option<Vec<u8>>,
    claimed: bool,
}

impl Claiming for Answered {
    fn step(&mut self, response: &[u8]) -> Result<Claim, AuthenticateError> {
        if self.claimed {
            return Err(AuthenticateError::new(format!(
                "the {PLUGIN} client spoke after its answer"
            )));
        }
        let (Some(user), Some(nonce)) = (&self.user, &self.nonce) else {
            return Err(AuthenticateError::new(format!(
                "{PLUGIN} is opened with the user and the nonce its handshake settled, and \
                 this far end gave none"
            )));
        };
        self.claimed = true;
        Ok(Claim::Presented(
            Presented::passed(mechanism(), user.as_str())
                .with_proof(NONCE, hex::encode(nonce))
                .with_proof(ANSWER, hex::encode(response)),
        ))
    }
}

/// The accounts a far end checks a claim against, each held as a MySQL
/// server holds it ([`held`]): never the password itself.
#[derive(Clone, Default)]
pub struct NativeAuthenticator {
    held: HashMap<String, Vec<u8>>,
}

impl NativeAuthenticator {
    /// Holding no account.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold `user`'s `password`, as its hash. A second hold of the same
    /// user replaces the first.
    pub fn insert(&mut self, user: &str, password: &str) {
        self.held.insert(user.to_string(), held(password));
    }

    /// Hold `user` by `hash`, `SHA1(SHA1(password))` as a server's
    /// `mysql.user` keeps it, the password never seen here.
    pub fn insert_held(&mut self, user: &str, hash: [u8; DIGEST_LENGTH]) {
        self.held.insert(user.to_string(), hash.to_vec());
    }

    /// The users held, in no order.
    pub fn users(&self) -> impl Iterator<Item = &str> {
        self.held.keys().map(String::as_str)
    }
}

/// The users alone: what is held of a password is never printed.
impl fmt::Debug for NativeAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NativeAuthenticator")
            .field(&self.held.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Checked against when the user is not held, so an unknown user costs
/// the same as a wrong password.
const DECOY: [u8; DIGEST_LENGTH] = [0x5a; DIGEST_LENGTH];

impl Authenticator for NativeAuthenticator {
    fn mechanism(&self) -> Mechanism {
        mechanism()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        let proof = |name: &str| {
            presented
                .proof(name)
                .and_then(|digits| hex::decode(digits).ok())
                .ok_or_else(|| {
                    AuthenticateError::new(format!("the {PLUGIN} claim carries no {name}"))
                })
        };
        let (nonce, answer) = (proof(NONCE)?, proof(ANSWER)?);
        let account = self.held.get(&presented.value);
        let proven = proves(account.map_or(&DECOY[..], Vec::as_slice), &nonce, &answer);
        Ok(if proven && account.is_some() {
            Verified::Proven
        } else {
            Verified::Refused
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scramble;
    use authenticate::present::Channel;

    const NONCE_BYTES: &[u8; 20] = b"abcdefghijklmnopqrst";

    fn opening() -> Opening<'static> {
        Opening::on(Channel::clear())
            .for_user("xmip")
            .with_nonce(NONCE_BYTES)
    }

    fn claimed(answer: &[u8]) -> Presented {
        let mut answering = NativeInward.open(PLUGIN, &opening()).expect("offered");
        let Claim::Presented(claim) = answering.step(answer).expect("claimed") else {
            panic!("a claim");
        };
        assert!(answering.step(answer).is_err(), "one answer and no more");
        assert_eq!(answering.last(), [] as [u8; 0]);
        claim
    }

    #[test]
    fn an_answer_is_claimed_for_the_user_and_proven_against_what_is_held() {
        let mut accounts = NativeAuthenticator::new();
        accounts.insert("xmip", "secret");
        let claim = claimed(&scramble("secret", NONCE_BYTES));
        assert_eq!(claim.mechanism.name(), "mysql-native-password");
        assert_eq!(claim.value, "xmip");
        assert!(matches!(accounts.verify(&claim), Ok(Verified::Proven)));
        let wrong = claimed(&scramble("wrong", NONCE_BYTES));
        assert!(matches!(accounts.verify(&wrong), Ok(Verified::Refused)));
        let mut unknown = NativeAuthenticator::new();
        unknown.insert("other", "secret");
        assert!(matches!(unknown.verify(&claim), Ok(Verified::Refused)));
        let mut hashed = NativeAuthenticator::new();
        let hash: [u8; DIGEST_LENGTH] = held("secret").try_into().expect("twenty bytes");
        hashed.insert_held("xmip", hash);
        assert!(matches!(hashed.verify(&claim), Ok(Verified::Proven)));
        assert!(!format!("{hashed:?}").contains(&hex::encode(&hash)));
    }

    #[test]
    fn a_login_without_its_handshake_or_proof_is_refused_in_words() {
        assert!(
            NativeInward
                .open("caching_sha2_password", &opening())
                .is_none()
        );
        let bare = Opening::on(Channel::clear());
        let refused = NativeInward
            .open(PLUGIN, &bare)
            .expect("offered")
            .step(b"answer")
            .expect_err("refused");
        assert!(refused.message.contains("gave none"), "{refused}");
        let unproven = Presented::passed(mechanism(), "xmip");
        let refused = NativeAuthenticator::new()
            .verify(&unproven)
            .expect_err("no proof");
        assert!(refused.message.contains(NONCE), "{refused}");
    }
}
