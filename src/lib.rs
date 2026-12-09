//! Google Drive, as a general-purpose synchronous client.
//!
//! This is not a helper for one program. It is the subset of rclone's Google Drive integration that a
//! backup job, a sync tool or a small CLI actually uses, written in synchronous Rust with no async
//! runtime, no `openssl`, and no build-time codegen.
//!
//! It is usable two ways:
//!
//! * **As a library** — [`Auth`], [`Client`] and [`TokenStore`] for a program that needs to put files
//!   in a Drive and keep a few of them.
//! * **As a CLI** — the shipped binary, for when shelling out is easier than linking:
//!   `gdrive auth`, `upload`, `list`, `delete`, `prune`.
//!
//! # What it does not do
//!
//! rclone has 72 backends, a config system, a transfer engine with bandwidth limiting, resumable
//! uploads in several flavours, and a remote-control API. None of that is here. What is here is the
//! five operations a nightly backup needs:
//!
//! | Operation | Why it is in scope |
//! |---|---|
//! | Authorize once, through a browser | there is no way to get a token without it |
//! | Upload a local file into a named folder | the actual job |
//! | List that folder | needed to prune, and to verify |
//! | Delete one file | the "keep the last N" half |
//! | Refresh an expired token | a nightly job outlives any access token |
//!
//! # Authentication
//!
//! The flow is the one Google requires for an installed application: a loopback listener on
//! `127.0.0.1`, the authorization URL opened in a browser, and the code caught from the redirect.
//! The copy-paste (out-of-band) flow Google used to allow is retired, so a library that wants to be
//! usable today has to do the loopback dance.
//!
//! ```no_run
//! use rclone_gdrive_rust::{Auth, Client, TokenStore};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let auth = Auth::from_env()?;                       // GDRIVE_CLIENT_ID / GDRIVE_CLIENT_SECRET
//! let token = auth.authorize_interactive()?;          // prints a URL, catches the redirect
//! TokenStore::at_default()?.save(&token)?;            // ~/.config/rclone-gdrive-rust/token.json, 0600
//!
//! let mut client = Client::from_env(token)?;
//! let folder = client.ensure_folder("ObserverFrog")?;
//! client.upload(&folder, "backup-2026-12-06.tar", &std::fs::read("backup.tar")?)?;
//! # Ok(())
//! # }
//! ```
//!
//! Rules that hold everywhere in this crate:
//!
//! * **Secrets never reach a log.** A token, a code and a client secret are not printed, not put in an
//!   error message, and not written anywhere but the token file.
//! * **The narrowest scope that works.** `drive.file` sees only files this app created. `drive` would
//!   require Google's verification review and show a far scarier consent screen, for access a backup
//!   tool has no use for.
//! * **Every failure is typed.** A caller can tell "sign in again" from "try later" without parsing a
//!   string; see [`Error`].

mod auth;
mod client;
mod error;
mod shared_client;
mod store;

pub use auth::{authorization_code, Auth, ConsentRequest, PendingConsent, Token};
pub use client::{Client, DriveFile, FileInfo};
pub use error::Error;
pub use store::TokenStore;

/// Helpers used by the integration tests to build the same URLs the client builds.
///
/// Public because an integration test is a separate crate and cannot reach `pub(crate)`. It exposes
/// percent-encoding and nothing else, so it is not a way around the client's API.
pub mod testsupport {
    /// Percent-encode a value for a query string.
    pub fn urlencode(s: &str) -> String {
        crate::auth::urlencode(s)
    }

    /// Pull `code`, `state` and `error` out of a redirect path, the way the listener does.
    ///
    /// Exposed so a test can drive the listener's parsing with a real request rather than duplicating
    /// it — a copy of the logic would pass while the real one was wrong.
    pub fn parse_redirect(path: &str) -> (Option<String>, Option<String>, Option<String>) {
        crate::auth::parse_redirect(path)
    }
}

/// The only scope this crate asks for.
pub const SCOPE: &str = "https://www.googleapis.com/auth/drive.file";

/// Google's OAuth endpoints.
///
/// Not configurable, on purpose: this crate speaks to Google Drive and nothing else, and a caller who
/// could point these elsewhere could be tricked into sending a refresh token to an attacker.
pub const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const API_BASE: &str = "https://www.googleapis.com/drive/v3";
pub const UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";
