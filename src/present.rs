//! The outward side: a user's password presented to a server that names
//! this plugin (ADR-0019 clause 3, amendment 2026-12-04), in this module,
//! which checks it inward.
//!
//! The identity presented is a `password` identity, the user its value and
//! the password its secret: a server names the plugin an account logs in
//! by, in its greeting or a switch, and the transport presents the one
//! identity by the presenter whose form the server names
//! ([`Frame::Plugin`]). The user goes in the protocol's own field, which
//! the transport writes; this presents the answer to the nonce, once.

use authenticate::AuthenticateError;
use authenticate::mechanism;
use authenticate::present::{
    Channel, Exchange, Form, Frame, Identity, Presenter, Said, Step, unpresented,
};
use xcore::{Mechanism, SecretKind};

use crate::{PLUGIN, scramble};

/// The plugin, as the MySQL protocol names it in a greeting and a switch.
pub const NATIVE: Form = Form::new(Frame::Plugin, PLUGIN);

/// A `password` identity presented by `mysql_native_password`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativePasswordPresenter;

impl Presenter for NativePasswordPresenter {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn presents(&self) -> Mechanism {
        mechanism::password()
    }

    fn forms(&self) -> &'static [Form] {
        &[NATIVE]
    }

    /// The scramble never carries the password, so it goes on a clear
    /// channel as on a protected one.
    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != NATIVE {
            return Err(unpresented(&self.mechanism(), form));
        }
        let password = identity.held(SecretKind::Password, PLUGIN)?;
        Ok(Box::new(Scrambling {
            password: Some(Said::from(password.to_string())),
        }))
    }
}

/// One login's answer: the scramble of the nonce the server sends, once.
struct Scrambling {
    /// The password, until the answer is made.
    password: Option<Said>,
}

impl Exchange for Scrambling {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        let Some(password) = self.password.take() else {
            return Err(AuthenticateError::new(format!(
                "the server asks for more than {PLUGIN} gives"
            )));
        };
        Ok(Step::Send(Said::new(scramble(password.text()?, challenge))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcore::{Secret, SecretName};

    fn held(kind: SecretKind, value: &str) -> Secret {
        let name = SecretName::new("party-x.mysql").expect("a name");
        Secret::new(name, kind, value.as_bytes().to_vec()).expect("a secret")
    }

    #[test]
    fn a_password_identity_answers_the_nonce_once_on_any_channel() {
        let password = held(SecretKind::Password, "drawn-1");
        let identity = Identity::new("xmip-out", &password);
        let nonce: Vec<u8> = (1..=20).collect();
        for channel in [Channel::clear(), Channel::protected()] {
            let mut exchange = NativePasswordPresenter
                .present(identity, NATIVE, &channel)
                .expect("presented");
            let Step::Send(said) = exchange.step(&nonce).expect("answered") else {
                panic!("an answer");
            };
            assert_eq!(said.bytes(), scramble("drawn-1", &nonce));
            assert!(crate::proves(&crate::held("drawn-1"), &nonce, said.bytes()));
            assert!(!format!("{said:?}").contains("drawn-1"));
            let more = exchange.step(b"more").expect_err("one answer");
            assert!(more.message.contains(PLUGIN), "{more}");
        }
    }

    #[test]
    fn another_form_or_a_secret_of_another_kind_is_refused_in_words() {
        let password = held(SecretKind::Password, "drawn-2");
        let identity = Identity::new("xmip-out", &password);
        let token = Form::new(Frame::Token, PLUGIN);
        assert!(
            NativePasswordPresenter
                .present(identity, token, &Channel::clear())
                .is_err()
        );
        let key = held(
            SecretKind::Key,
            "-----BEGIN PRIVATE KEY-----\ndrawn-3\n-----END PRIVATE KEY-----\n",
        );
        let refused = NativePasswordPresenter
            .present(Identity::new("xmip-out", &key), NATIVE, &Channel::clear())
            .err()
            .expect("a key");
        assert!(refused.message.contains("party-x.mysql"), "{refused}");
        assert!(!refused.message.contains("drawn-3"), "{refused}");
        assert_eq!(NativePasswordPresenter.presents(), mechanism::password());
        assert_eq!(NativePasswordPresenter.mechanism(), crate::mechanism());
    }
}
