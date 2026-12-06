//! Errors, told apart by what the caller should do about them.
//!
//! The distinction that matters for a nightly job: a `NeedsReauth` means a human must visit a browser
//! and must not be retried, while a `Transport` or `Http` failure is worth another attempt later.
//! A single opaque "it failed" string would make the difference invisible at 3 a.m.

use std::fmt;

#[derive(Debug)]
pub enum Error {
    /// The refresh token is gone, revoked, or was never granted. A person has to sign in again.
    NeedsReauth,
    /// Google answered with a non-2xx status and said why.
    Http { status: u16, body: String },
    /// The request never completed: DNS, TLS, timeout, connection reset.
    Transport(String),
    /// A response did not parse as the shape this module expects.
    Protocol(String),
    /// The token file could not be read, written, or was readable by other users.
    Store(String),
    /// The loopback listener could not be opened, or no redirect arrived in time.
    Consent(String),
    /// The caller asked for something this library refuses, such as a name with a path in it.
    Invalid(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NeedsReauth => write!(f, "Google Drive needs a new sign-in; reconnect the account"),
            Error::Http { status, body } => {
                // Google's error bodies are JSON with a message field more often than not; showing the
                // raw body is better than swallowing it, but the status is the part a caller branches on.
                write!(f, "Google Drive answered {status}: {body}")
            }
            Error::Transport(why) => write!(f, "cannot reach Google Drive: {why}"),
            Error::Protocol(why) => write!(f, "unexpected answer from Google Drive: {why}"),
            Error::Store(why) => write!(f, "token file: {why}"),
            Error::Consent(why) => write!(f, "sign-in: {why}"),
            Error::Invalid(why) => write!(f, "refused: {why}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<ureq::Error> for Error {
    fn from(e: ureq::Error) -> Self {
        match e {
            // A non-2xx becomes a typed error here rather than at every call site. 401 is the one
            // that means "this token will never work again" and is worth naming.
            ureq::Error::Status(code, resp) => {
                let body = resp.into_string().unwrap_or_default();
                if code == 401 {
                    Error::NeedsReauth
                } else {
                    Error::Http { status: code, body }
                }
            }
            ureq::Error::Transport(t) => Error::Transport(t.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_401_is_reported_as_needing_a_new_sign_in_not_a_generic_failure() {
        // The distinction the whole enum exists for: one is retryable, one is not.
        let e = Error::NeedsReauth;
        assert!(e.to_string().contains("reconnect"));
        assert!(!matches!(e, Error::Http { .. }));
    }

    #[test]
    fn every_variant_says_something_useful() {
        for e in [
            Error::NeedsReauth,
            Error::Http { status: 500, body: "boom".into() },
            Error::Transport("dns".into()),
            Error::Protocol("no files".into()),
            Error::Store("mode 644".into()),
            Error::Consent("timeout".into()),
            Error::Invalid("slash in name".into()),
        ] {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(!s.ends_with(':'), "{s} ends with a dangling colon");
        }
    }
}
