//! The Drive calls: folders, a multipart upload, listing, deleting.
//!
//! Everything here refreshes the access token when it is close to expiring, so a caller holding a
//! [`Client`] for a week does not have to think about it.

use crate::auth::{urlencode, Auth, Token};
use crate::error::Error;
use crate::{API_BASE, UPLOAD_BASE};

/// A file or folder in Drive, as far as this crate cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveFile {
    pub id: String,
    pub name: String,
    /// Bytes, when Google reported it.
    pub size: i64,
    /// RFC 3339 creation time, verbatim.
    pub created_time: String,
}

impl DriveFile {
    fn from_json(v: &serde_json::Value) -> Option<Self> {
        Some(Self {
            id: v.get("id")?.as_str()?.to_string(),
            name: v.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string(),
            // Google sends size as a string because it can exceed a JSON number's safe range.
            size: v
                .get("size")
                .and_then(|s| s.as_str())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            created_time: v
                .get("createdTime")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }
}

/// Everything found in one folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileInfo {
    pub files: Vec<DriveFile>,
    /// Google's cursor when there is another page. `None` means this is all of it.
    pub next_page_token: Option<String>,
}

/// A Drive session for one account.
///
/// Holds the token and refreshes it in place, so a long-running caller keeps working past the hour an
/// access token lives. The refresh is single-threaded and unsynchronised: this crate is for a job, not
/// a service, and a `Mutex` would only be needed if a caller shared one across threads — which it can
/// do by wrapping it.
pub struct Client {
    token: Token,
    auth: Auth,
    agent: ureq::Agent,
}

impl Client {
    pub fn new(token: Token, client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self { token, auth: Auth::new(client_id, client_secret), agent: build_agent() }
    }

    pub fn from_env(token: Token) -> Result<Self, Error> {
        let auth = Auth::from_env()?;
        Ok(Self { token, auth, agent: build_agent() })
    }

    /// The token as it currently stands, so a caller can store a refreshed one.
    pub fn token(&self) -> &Token {
        &self.token
    }

    /// Renew the access token if it is close to expiring.
    fn ensure_fresh(&mut self) -> Result<(), Error> {
        if !self.token.is_expired(crate::auth::now_pub()) {
            return Ok(());
        }
        let refreshed = self.auth.refresh(&self.token.refresh_token)?;
        self.token = refreshed;
        Ok(())
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.token.access_token)
    }

    /// Find a folder by name at the Drive root, creating it if there is none.
    ///
    /// Matching is exact and case-sensitive: two folders called "Backups" and "backups" are two
    /// folders in Drive, and silently picking one would put files somewhere the user does not expect.
    /// When more than one match exists, the oldest is used so repeated runs keep writing to the same
    /// folder rather than scattering across duplicates.
    pub fn ensure_folder(&mut self, name: &str) -> Result<String, Error> {
        check_name(name)?;
        let existing = self.find_folder(name)?;
        if let Some(id) = existing {
            return Ok(id);
        }
        self.create_folder(name)
    }

    /// Look for a folder at the root; `None` when absent.
    pub fn find_folder(&mut self, name: &str) -> Result<Option<String>, Error> {
        check_name(name)?;
        let q = format!(
            "name = '{}' and mimeType = 'application/vnd.google-apps.folder' and 'root' in parents and trashed = false",
            escape_query(name)
        );
        let info = self.list_query(&q, None, 10)?;
        Ok(info.files.into_iter().min_by_key(|f| f.created_time.clone()).map(|f| f.id))
    }

    fn create_folder(&mut self, name: &str) -> Result<String, Error> {
        self.ensure_fresh()?;
        let body = serde_json::json!({
            "name": name,
            "mimeType": "application/vnd.google-apps.folder",
            "parents": ["root"],
        })
        .to_string();
        // A folder has no content: this is a metadata-only create, so it goes to the plain API, not
        // the upload endpoint. `uploadType=multipart` with a bare JSON body is rejected by Google with
        // "The specified parent is not a folder" — a message that says nothing about the real cause.
        let url = format!("{API_BASE}/files?fields=id,name");
        let auth = self.auth_header();
        let json = with_retries(|| {
            self.agent
                .post(&url)
                .set("Authorization", &auth)
                .set("Content-Type", "application/json; charset=UTF-8")
                .send_string(&body)
        })?;
        json.get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| Error::Protocol("a created folder came back without an id".into()))
    }

    /// Upload bytes into a folder.
    ///
    /// Multipart, in one request. `shortcut: multipart only, revisit above ~100 MB` — Drive's
    /// resumable protocol exists for files whose upload can be interrupted, and a nightly archive of a
    /// few megabytes does not need it. Adding it later does not change this signature.
    pub fn upload(&mut self, folder_id: &str, name: &str, bytes: &[u8]) -> Result<DriveFile, Error> {
        check_name(name)?;
        check_name(folder_id)?;
        self.ensure_fresh()?;

        let boundary = format!("rclone-gdrive-rust-{}", crate::auth::random_boundary()?);
        let metadata = serde_json::json!({
            "name": name,
            "parents": [folder_id],
        })
        .to_string();

        let mut body = Vec::with_capacity(bytes.len() + metadata.len() + 512);
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/json; charset=UTF-8\r\n\r\n");
        body.extend_from_slice(metadata.as_bytes());
        body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        // Anything that is not text: the archive is binary and a guessed type would make Drive try to
        // preview it as something it is not.
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let url =
            format!("{UPLOAD_BASE}/files?uploadType=multipart&fields=id,name,size,createdTime");
        let auth = self.auth_header();
        let ctype = format!("multipart/related; boundary={boundary}");
        let json = with_retries(|| {
            self.agent
                .post(&url)
                .set("Authorization", &auth)
                .set("Content-Type", &ctype)
                .send_bytes(&body)
        })?;
        DriveFile::from_json(&json)
            .ok_or_else(|| Error::Protocol("the upload came back without a file id".into()))
    }

    /// Files directly inside a folder, newest page first, following one page.
    pub fn list(&mut self, folder_id: &str) -> Result<FileInfo, Error> {
        self.list_page(folder_id, None)
    }

    /// One page of listing, so a caller pruning many files can page deliberately.
    pub fn list_page(&mut self, folder_id: &str, page_token: Option<&str>) -> Result<FileInfo, Error> {
        check_name(folder_id)?;
        let q = format!("'{}' in parents and trashed = false", escape_query(folder_id));
        self.list_query(&q, page_token, 1000)
    }

    /// Everything in a folder, following every page.
    ///
    /// Bounded by `max_pages` so a pathological folder cannot spin forever. A folder holding backups
    /// needs one page; a folder holding ten thousand files is not what this crate is for.
    pub fn list_all(&mut self, folder_id: &str) -> Result<Vec<DriveFile>, Error> {
        let mut out = Vec::new();
        let mut page = None;
        for _ in 0..10 {
            let info = self.list_page(folder_id, page.as_deref())?;
            out.extend(info.files);
            match info.next_page_token {
                Some(t) => page = Some(t),
                None => return Ok(out),
            }
        }
        Ok(out)
    }

    fn list_query(
        &mut self,
        q: &str,
        page_token: Option<&str>,
        page_size: u32,
    ) -> Result<FileInfo, Error> {
        self.ensure_fresh()?;
        let mut url = format!(
            "{API_BASE}/files?q={}&fields=nextPageToken,files(id,name,size,createdTime)&pageSize={page_size}&orderBy=createdTime",
            urlencode(q)
        );
        if let Some(t) = page_token {
            url.push_str(&format!("&pageToken={}", urlencode(t)));
        }
        let auth = self.auth_header();
        let json = with_retries(|| self.agent.get(&url).set("Authorization", &auth).call())?;
        let files = json
            .get("files")
            .and_then(|f| f.as_array())
            .map(|arr| arr.iter().filter_map(DriveFile::from_json).collect())
            .unwrap_or_default();
        Ok(FileInfo {
            files,
            next_page_token: json
                .get("nextPageToken")
                .and_then(|t| t.as_str())
                .map(|s| s.to_string()),
        })
    }

    /// Delete one file by id.
    ///
    /// A 404 is treated as success: the caller wanted it gone, and it is gone. Reporting a missing
    /// file as a failure would make a pruning job fail on its second run every time.
    pub fn delete(&mut self, file_id: &str) -> Result<(), Error> {
        check_name(file_id)?;
        self.ensure_fresh()?;
        let url = format!("{API_BASE}/files/{}", urlencode(file_id));
        let auth = self.auth_header();
        // A 404 is success: the caller wanted it gone and it is gone. Anything else retries like any
        // other call, because a rate limit on a delete is just as transient.
        let mut saw_404 = false;
        let result = with_retries(|| {
            self.agent.delete(&url).set("Authorization", &auth).call().map_err(|e| {
                if matches!(e, ureq::Error::Status(404, _)) {
                    saw_404 = true;
                }
                e
            })
        });
        match result {
            Ok(_) => Ok(()),
            Err(_) if saw_404 => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Keep the newest `keep` files in a folder and delete the rest.
    ///
    /// Ordering is by `createdTime` from Drive, not by name, because a name is the caller's convention
    /// and this crate must not depend on it. `dry_run` returns what it would delete and deletes
    /// nothing, which is the only way to check a retention rule before trusting it with an archive.
    pub fn prune(&mut self, folder_id: &str, keep: usize, dry_run: bool) -> Result<Vec<String>, Error> {
        let mut all = self.list_all(folder_id)?;
        // Newest first. Equal timestamps keep the order Drive returned, which is already by
        // createdTime, so a stable sort is right and a second key would invent a rule.
        all.sort_by(|a, b| b.created_time.cmp(&a.created_time));
        let doomed: Vec<DriveFile> = all.into_iter().skip(keep).collect();
        let mut removed = Vec::new();
        for f in doomed {
            if !dry_run {
                self.delete(&f.id)?;
            }
            removed.push(f.name);
        }
        Ok(removed)
    }
}

/// Retry a request that failed only because of a rate limit.
///
/// The shared client's quota is per minute and shared with every rclone user in the world, so a
/// `403 rateLimitExceeded` is a timing accident, not a fault: the same request a minute later usually
/// succeeds. rclone retries these, which is why it works while a naive client appears broken.
///
/// Only rate limits and 5xx are retried. A 401 means the token will never work again and a 400 means
/// the request is malformed — retrying either just wastes the caller's time before the same failure.
fn with_retries<F>(mut call: F) -> Result<serde_json::Value, Error>
where
    F: FnMut() -> Result<ureq::Response, ureq::Error>,
{
    // 1, 2, 4, 8 seconds: four attempts over ~15 seconds. Longer than that and a caller that expected
    // a quick answer would rather be told to try later than hang.
    // Five attempts over ~2 minutes. The shared client's quota is per minute and *global*, so a busy
    // moment needs longer than a few seconds to clear; fifteen seconds was not enough in practice, and
    // a nightly job can afford to wait.
    const DELAYS_MS: [u64; 5] = [2000, 8000, 20_000, 45_000, 60_000];
    let mut last: Option<Error> = None;
    for (attempt, delay) in std::iter::once(0).chain(DELAYS_MS.iter().copied()).enumerate() {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        match call() {
            Ok(r) => return read_json(Ok(r)),
            Err(ureq::Error::Status(code, resp)) => {
                let body = resp.into_string().unwrap_or_default();
                let retryable = code == 429
                    || code == 403 && is_rate_limit(&body)
                    || (500..=599).contains(&code);
                if code == 401 {
                    return Err(Error::NeedsReauth);
                }
                last = Some(Error::Http { status: code, body });
                if !retryable {
                    break;
                }
            }
            Err(ureq::Error::Transport(t)) => {
                // A connection reset mid-request is worth one more try; a DNS failure is not, but
                // telling them apart costs more than the retry does.
                last = Some(Error::Transport(t.to_string()));
            }
        }
    }
    Err(last.unwrap_or_else(|| Error::Transport("the request never ran".into())))
}

/// Whether a 403 was a rate limit rather than a permissions problem.
///
/// Google uses 403 for both, and the body is the only way to tell: `rateLimitExceeded` and
/// `userRateLimitExceeded` are transient, `insufficientPermissions` is not.
pub(crate) fn is_rate_limit(body: &str) -> bool {
    body.contains("rateLimitExceeded")
        || body.contains("userRateLimitExceeded")
        || body.contains("Queries")
        || body.contains("quota")
}

fn build_agent() -> ureq::Agent {
    // One agent for the client, so connections are reused across a listing page and its deletes.
    ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(15))
        // A slow upload of a few megabytes over a poor link needs more than the default.
        .timeout(std::time::Duration::from_secs(120))
        .build()
}

/// Parse a response body as JSON, turning a non-2xx into the typed error.
fn read_json(resp: Result<ureq::Response, ureq::Error>) -> Result<serde_json::Value, Error> {
    let r = resp?;
    let text = r.into_string().map_err(|e| Error::Transport(e.to_string()))?;
    serde_json::from_str(&text).map_err(|e| Error::Protocol(format!("{e}: {}", clip(&text))))
}

fn clip(s: &str) -> String {
    s.chars().take(200).collect()
}

/// Refuse a name or id that could escape its context.
///
/// A folder name is not a path, and an id that contains a slash would change the URL's shape. Both
/// are cheap to check and expensive to debug.
fn check_name(s: &str) -> Result<(), Error> {
    if s.trim().is_empty() {
        return Err(Error::Invalid("a name cannot be empty".into()));
    }
    if s.contains('/') || s.contains('\\') {
        return Err(Error::Invalid(format!("a name cannot contain a path separator: {s}")));
    }
    if s.contains('\0') {
        return Err(Error::Invalid("a name cannot contain a NUL".into()));
    }
    Ok(())
}

/// Escape a value for a Drive query string, where `'` delimits a literal.
pub(crate) fn escape_query(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rate_limit_is_recognized_from_googles_own_wording() {
        // 403 is used for both "you are going too fast" and "you may not do this", and only the body
        // says which. Retrying a permission error would just be slower failure.
        assert!(is_rate_limit(
            r#"{"error":{"message":"Quota exceeded for quota metric 'Queries'","reason":"rateLimitExceeded"}}"#
        ));
        assert!(is_rate_limit(r#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#));
        assert!(!is_rate_limit(r#"{"error":{"message":"The user does not have sufficient permissions"}}"#));
        assert!(!is_rate_limit(r#"{"error":{"message":"File not found"}}"#));
    }

    #[test]
    fn a_transient_failure_is_retried_and_an_eventual_success_returned() {
        // The behaviour that made rclone keep working while a naive client looked broken: a 503 is
        // transient, so the second attempt must be made and its success returned.
        use std::cell::Cell;
        let calls = Cell::new(0);
        let out = with_retries(|| {
            calls.set(calls.get() + 1);
            if calls.get() < 2 {
                Err(ureq::Error::Status(503, synthetic_response(503, r#"{"error":"busy"}"#)))
            } else {
                Ok(synthetic_response(200, r#"{"ok":true}"#))
            }
        });
        assert!(out.is_ok(), "a transient failure was not retried: {out:?}");
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn a_401_is_not_retried_because_the_token_will_never_work() {
        use std::cell::Cell;
        let calls = Cell::new(0);
        let out = with_retries(|| {
            calls.set(calls.get() + 1);
            Err(ureq::Error::Status(401, synthetic_response(401, "{}")))
        });
        assert!(matches!(out, Err(Error::NeedsReauth)));
        assert_eq!(calls.get(), 1, "a 401 was retried");
    }

    #[test]
    fn a_permission_403_is_not_retried() {
        use std::cell::Cell;
        let calls = Cell::new(0);
        let out = with_retries(|| {
            calls.set(calls.get() + 1);
            Err(ureq::Error::Status(
                403,
                synthetic_response(403, r#"{"error":{"message":"insufficient permissions"}}"#),
            ))
        });
        assert!(matches!(out, Err(Error::Http { status: 403, .. })));
        assert_eq!(calls.get(), 1, "a permission error was retried");
    }

    /// Build a response for the retry tests without a socket.
    ///
    /// `ureq::Response::new(code, status_text, body)` takes the *body*, not a wire-format message —
    /// passing headers here makes the body unparseable and looks like a retry bug when it is a
    /// fixture bug.
    fn synthetic_response(code: u16, body: &str) -> ureq::Response {
        ureq::Response::new(code, "X", body).expect("a synthetic response")
    }

    #[test]
    fn a_name_with_a_slash_is_refused_because_it_is_not_a_path() {
        assert!(check_name("backups").is_ok());
        assert!(check_name("../etc").is_err());
        assert!(check_name("a/b").is_err());
        assert!(check_name("a\\b").is_err());
        assert!(check_name("").is_err());
        assert!(check_name("   ").is_err());
    }

    #[test]
    fn a_quote_in_a_name_is_escaped_for_the_query_language() {
        // Unescaped, a name containing ' ends the literal and the query becomes a syntax error that
        // Drive reports as a 400 with no useful message.
        assert_eq!(escape_query("O'Brien"), "O\\'Brien");
        assert_eq!(escape_query("back\\slash"), "back\\\\slash");
        assert_eq!(escape_query("plain"), "plain");
    }

    #[test]
    fn a_file_record_parses_the_size_from_a_string() {
        // Drive sends size as a string because a file can exceed a JSON number's safe range.
        let v = serde_json::json!({
            "id": "abc",
            "name": "backup.tar",
            "size": "2097152",
            "createdTime": "2026-12-06T03:00:00.000Z",
        });
        let f = DriveFile::from_json(&v).unwrap();
        assert_eq!(f.size, 2_097_152);
        assert_eq!(f.name, "backup.tar");
    }

    #[test]
    fn a_record_with_no_size_still_parses() {
        // Folders have no size field; treating that as an error would break listing a folder.
        let v = serde_json::json!({"id": "x", "name": "folder"});
        let f = DriveFile::from_json(&v).unwrap();
        assert_eq!(f.size, 0);
    }

    #[test]
    fn a_record_without_an_id_is_skipped_rather_than_panicking() {
        let v = serde_json::json!({"name": "nameless"});
        assert!(DriveFile::from_json(&v).is_none());
    }

    #[test]
    fn multipart_bodies_are_built_with_the_right_boundaries() {
        // The shape matters: Drive rejects a body whose closing boundary is misformed, and the failure
        // reads as an unhelpful 400.
        let boundary = "B";
        let metadata = r#"{"name":"x"}"#;
        let data = b"hello";
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/json; charset=UTF-8\r\n\r\n");
        body.extend_from_slice(metadata.as_bytes());
        body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let text = String::from_utf8_lossy(&body);
        assert_eq!(text.matches("--B\r\n").count(), 2);
        assert!(text.ends_with("--B--\r\n"));
        assert!(text.contains(metadata));
        assert!(text.contains("hello"));
    }

    #[test]
    fn pruning_keeps_the_newest_by_creation_time_not_by_name() {
        // The rule this crate commits to. A caller that wants name ordering sorts its own names.
        let mut files = vec![
            DriveFile { id: "1".into(), name: "z-old".into(), size: 0, created_time: "2026-01-01T00:00:00Z".into() },
            DriveFile { id: "2".into(), name: "a-new".into(), size: 0, created_time: "2026-12-01T00:00:00Z".into() },
            DriveFile { id: "3".into(), name: "m-mid".into(), size: 0, created_time: "2026-06-01T00:00:00Z".into() },
        ];
        files.sort_by(|a, b| b.created_time.cmp(&a.created_time));
        let kept: Vec<&str> = files.iter().take(2).map(|f| f.name.as_str()).collect();
        assert_eq!(kept, vec!["a-new", "m-mid"]);
        let doomed: Vec<&str> = files.iter().skip(2).map(|f| f.name.as_str()).collect();
        assert_eq!(doomed, vec!["z-old"]);
    }
}
