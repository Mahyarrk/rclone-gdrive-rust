//! Where the token lives between runs, and the permission check that keeps it private.
//!
//! A token file is the one long-lived secret this crate produces. It is written 0600 and a file with
//! wider permissions is **refused**, not quietly accepted: on a multi-user machine a world-readable
//! refresh token is someone else's access to the user's Drive.

use crate::auth::Token;
use crate::error::Error;
use std::path::{Path, PathBuf};

/// A token file on disk.
#[derive(Debug, Clone)]
pub struct TokenStore {
    path: PathBuf,
}

impl TokenStore {
    /// A store at an explicit path. Nothing is read or written until `load` or `save`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The conventional location: `$XDG_CONFIG_HOME/rclone-gdrive-rust/token.json`, or
    /// `~/.config/...`, or `%APPDATA%\rclone-gdrive-rust\token.json` on Windows.
    pub fn at_default() -> Result<Self, Error> {
        // `GDRIVE_TOKEN` first: a service or a cron job may not share the interactive user's config
        // directory, and pointing at a path is cheaper than copying a token around. This was
        // documented before it existed, which is worse than not documenting it.
        if let Ok(p) = std::env::var("GDRIVE_TOKEN") {
            if !p.trim().is_empty() {
                return Ok(Self { path: PathBuf::from(p.trim()) });
            }
        }
        Ok(Self { path: default_path()? })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read the token, refusing a file other users can read.
    pub fn load(&self) -> Result<Token, Error> {
        check_permissions(&self.path)?;
        let text = std::fs::read_to_string(&self.path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::NeedsReauth
            } else {
                Error::Store(format!("{}: {e}", self.path.display()))
            }
        })?;
        serde_json::from_str(&text)
            .map_err(|e| Error::Store(format!("{}: not a token file: {e}", self.path.display())))
    }

    /// Write the token, creating the directory and forcing the mode to 0600.
    ///
    /// Written to a temporary name and renamed, so an interrupted write cannot leave a truncated token
    /// that reads as a corrupt file on the next run.
    pub fn save(&self, token: &Token) -> Result<(), Error> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| Error::Store(format!("{}: {e}", dir.display())))?;
        }
        let text = serde_json::to_string_pretty(token)
            .map_err(|e| Error::Store(format!("cannot encode the token: {e}")))?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &text).map_err(|e| Error::Store(format!("{}: {e}", tmp.display())))?;
        restrict(&tmp)?;
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| Error::Store(format!("{}: {e}", self.path.display())))?;
        // Some filesystems keep the mode of the source on rename, some do not; setting it again after
        // the move is cheap and makes the guarantee independent of that.
        restrict(&self.path)
    }

    /// Remove the stored token, which is what "disconnect" means.
    ///
    /// A missing file is success: the caller wanted the token gone.
    pub fn clear(&self) -> Result<(), Error> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Store(format!("{}: {e}", self.path.display()))),
        }
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }
}

/// Refuse a token file that other users can read.
///
/// Only on Unix: Windows has no POSIX mode, and the default ACL under `%APPDATA%` is already per-user.
#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        // Let `load` report a missing file as needing a new sign-in, with its own message.
        Err(_) => return Ok(()),
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::Store(format!(
            "{} is mode {mode:o}; a token file must not be readable by other users (chmod 600)",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path) -> Result<(), Error> {
    Ok(())
}

/// Force a file to 0600.
#[cfg(unix)]
fn restrict(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::Store(format!("{}: {e}", path.display())))
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> Result<(), Error> {
    Ok(())
}

fn default_path() -> Result<PathBuf, Error> {
    let dir = if cfg!(windows) {
        std::env::var("APPDATA").map(PathBuf::from).map_err(|_| {
            Error::Store("APPDATA is not set, so there is no default location".into())
        })?
    } else {
        match std::env::var("XDG_CONFIG_HOME") {
            Ok(x) if !x.trim().is_empty() => PathBuf::from(x),
            _ => {
                let home = std::env::var("HOME").map_err(|_| {
                    Error::Store("HOME is not set, so there is no default location".into())
                })?;
                PathBuf::from(home).join(".config")
            }
        }
    };
    Ok(dir.join("rclone-gdrive-rust").join("token.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a_token() -> Token {
        Token {
            access_token: "at".into(),
            refresh_token: "rt".into(),
            expires_in: 3600,
            expires_at: 1_800_000_000,
            token_type: "Bearer".into(),
            scope: crate::SCOPE.into(),
        }
    }

    fn temp_store(name: &str) -> TokenStore {
        let dir = std::env::temp_dir().join(format!("gfr-store-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        TokenStore::new(dir.join("token.json"))
    }

    #[test]
    fn a_token_round_trips_through_the_file() {
        let s = temp_store("roundtrip");
        s.save(&a_token()).unwrap();
        let back = s.load().unwrap();
        assert_eq!(back.refresh_token, "rt");
        assert_eq!(back.expires_at, 1_800_000_000);
        s.clear().ok();
    }

    #[test]
    fn the_file_is_written_private() {
        let s = temp_store("mode");
        s.save(&a_token()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(s.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "token file is mode {mode:o}");
        }
        s.clear().ok();
    }

    #[test]
    fn a_world_readable_token_is_refused_not_used() {
        // The whole reason this module exists: reading it anyway would hand someone else the account.
        let s = temp_store("permissive");
        s.save(&a_token()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(s.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = s.load().unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("chmod 600"), "{msg}");
        }
        s.clear().ok();
    }

    #[test]
    fn a_missing_file_means_sign_in_rather_than_a_plain_failure() {
        // A caller branches on this to know whether to open a browser or to retry.
        let s = temp_store("missing");
        assert!(matches!(s.load(), Err(Error::NeedsReauth)));
    }

    #[test]
    fn a_corrupt_file_is_reported_as_a_store_problem() {
        let s = temp_store("corrupt");
        std::fs::create_dir_all(s.path().parent().unwrap()).unwrap();
        std::fs::write(s.path(), b"not json").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(s.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(s.load(), Err(Error::Store(_))));
        s.clear().ok();
    }

    #[test]
    fn clearing_twice_is_not_an_error() {
        // Disconnect run twice, or on a machine that never connected: both are fine.
        let s = temp_store("clear");
        s.save(&a_token()).unwrap();
        assert!(s.clear().is_ok());
        assert!(s.clear().is_ok());
        assert!(!s.exists());
    }

    #[test]
    fn an_interrupted_save_leaves_no_partial_token() {
        // The write goes to a temp name and is renamed, so a file at the real path is always whole.
        let s = temp_store("atomic");
        s.save(&a_token()).unwrap();
        assert!(s.load().is_ok());
        assert!(!s.path().with_extension("json.tmp").exists());
        s.clear().ok();
    }
}
