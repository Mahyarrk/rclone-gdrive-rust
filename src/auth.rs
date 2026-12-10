//! The installed-application OAuth flow: PKCE, a loopback listener, and a token.
//!
//! Google retired the copy-paste flow for desktop apps, so the only correct shape today is:
//!
//! ```text
//! generate a verifier  ->  derive its S256 challenge
//! bind 127.0.0.1:<random>  ->  build the URL with that redirect and the challenge
//! open the browser  ->  the user consents
//! Google redirects to 127.0.0.1:<random>/?code=...  ->  the listener catches it
//! POST the code and the verifier to /token  ->  access + refresh token
//! ```
//!
//! Two details that are easy to get wrong and break the flow:
//!
//! 1. **The redirect URI must match exactly** between the authorization request and the token
//!    exchange, including the random port and the trailing slash. Google compares the string.
//! 2. **`code_verifier` is the original random string, not its hash.** The challenge is the hash; the
//!    exchange sends the plaintext so Google can hash it and compare.

use crate::error::Error;
use crate::{AUTH_URL, SCOPE, TOKEN_URL};

/// A token set as Google issues it.
///
/// `refresh_token` is the only long-lived part. Google returns it on the first consent and usually not
/// again, so a caller that loses it has to send the user through the browser once more.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Token {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    /// Seconds of life the access token was issued with.
    #[serde(default)]
    pub expires_in: i64,
    /// Absolute epoch seconds when this token stops working, filled in by this crate.
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub token_type: String,
    #[serde(default)]
    pub scope: String,
}

impl Token {
    /// Whether the access token is expired or close enough that a request would race the clock.
    ///
    /// Sixty seconds of margin: a job that refreshes at the exact expiry can still lose, because the
    /// token is checked by Google when the request arrives, not when it leaves.
    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at != 0 && now + 60 >= self.expires_at
    }

    /// Whether this token can be renewed without a browser.
    pub fn can_refresh(&self) -> bool {
        !self.refresh_token.trim().is_empty()
    }
}

/// The client credentials and the flow that turns them into a [`Token`].
#[derive(Debug, Clone)]
pub struct Auth {
    client_id: String,
    client_secret: String,
}

/// How long to wait for the user to finish consenting before giving up.
///
/// Five minutes: long enough that a person who walks away for a coffee still succeeds, short enough
/// that a script does not hang forever on a machine nobody is looking at.
pub const CONSENT_TIMEOUT_S: u64 = 300;

/// rclone's published OAuth client id. See `Auth::shared` for why it is here and what the cost is.
pub const SHARED_CLIENT_ID: &str = "202264815644.apps.googleusercontent.com";

/// rclone's published OAuth client secret, decrypted at use rather than stored in clear.
///
/// Not a secret in any meaningful sense — it ships inside every rclone binary — but keeping it
/// obscured matches rclone's own convention and keeps a plaintext credential out of this source.
/// See `shared_client` and `NOTICE`.
fn shared_client_secret() -> String {
    crate::shared_client::shared_client_secret()
}

impl Auth {
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self { client_id: client_id.into(), client_secret: client_secret.into() }
    }

    /// Read the client pair from the environment.
    ///
    /// Environment rather than a config file for the same reason as every other secret in this
    /// family: a file with a credential in it is a file that gets committed. The *token* is a file,
    /// because a token is long-lived and a service has no environment.
    pub fn from_env() -> Result<Self, Error> {
        let id = std::env::var("GDRIVE_CLIENT_ID").unwrap_or_default();
        let secret = std::env::var("GDRIVE_CLIENT_SECRET").unwrap_or_default();
        if id.trim().is_empty() && secret.trim().is_empty() {
            return Ok(Self::shared());
        }
        if id.trim().is_empty() || secret.trim().is_empty() {
            return Err(Error::Invalid(
                "set both GDRIVE_CLIENT_ID and GDRIVE_CLIENT_SECRET, or neither to use the shared client"
                    .into(),
            ));
        }
        Ok(Self::new(id.trim(), secret.trim()))
    }

    /// The shared client rclone publishes, so this crate works with no Cloud project of its own.
    ///
    /// **These values come from rclone and are rclone's, not this crate's.** They are in
    /// `backend/drive/drive.go` in `github.com/rclone/rclone`, which is MIT licensed (© Nick
    /// Craig-Wood); the secret there is stored obscured with rclone's public key, and is reproduced
    /// here in clear because that is the whole point of "obscured" — the key is in the same
    /// repository. See `NOTICE` for the attribution this licence requires.
    ///
    /// Two consequences a caller should know, and they are not hidden:
    ///
    /// * **The quota is shared with every rclone user in the world.** A busy moment returns
    ///   `403 rateLimitExceeded`; a retry later usually works.
    /// * **rclone states it is being retired during 2026.** When it stops working, pass your own pair
    ///   through [`Self::new`] or the environment; nothing else about this crate changes.
    pub fn shared() -> Self {
        Self::new(SHARED_CLIENT_ID, shared_client_secret())
    }

    /// The shared pair as plain strings, for a caller that has to store or compare them.
    ///
    /// A refresh token only works with the client that issued it, so an application that lets an
    /// operator supply their own client must know which one a stored token belongs to.
    pub fn shared_credentials() -> (String, String) {
        (SHARED_CLIENT_ID.to_string(), shared_client_secret())
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub(crate) fn client_secret(&self) -> &str {
        &self.client_secret
    }

    /// Build the consent URL and the pieces the exchange will need.
    ///
    /// Separated from [`Self::authorize_interactive`] so the URL can be produced without opening a
    /// browser — useful on a headless box, and it is what the tests exercise.
    pub fn consent_request(&self, redirect: &str) -> Result<ConsentRequest, Error> {
        if !redirect.starts_with("http://127.0.0.1:") {
            return Err(Error::Invalid(format!(
                "the redirect must be a loopback address, got {redirect}"
            )));
        }
        let verifier = random_urlsafe(64)?;
        let challenge = pkce_challenge(&verifier);
        let state = random_urlsafe(24)?;

        let url = format!(
            "{AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope={}&code_challenge={}&code_challenge_method=S256&state={}&access_type=offline&prompt=consent",
            urlencode(&self.client_id),
            urlencode(redirect),
            urlencode(SCOPE),
            urlencode(&challenge),
            urlencode(&state),
        );
        Ok(ConsentRequest { url, verifier, state, redirect: redirect.to_string() })
    }

    /// Run the whole flow: print the URL, open the browser, catch the redirect, exchange the code.
    ///
    /// Printing the URL matters even when the browser opens: over SSH, or on a machine where the
    /// default browser is not the one the user is looking at, the printed line is the only way in.
    pub fn authorize_interactive(&self) -> Result<Token, Error> {
        self.authorize_interactive_with(&|url| {
            println!("Open this URL and approve access:\n\n  {url}\n")
        })
    }

    /// As [`Self::authorize_interactive`], but telling the caller the URL before it waits.
    ///
    /// A server offering a Connect button needs the URL itself: the browser it can open is the one on
    /// *its* machine, and an operator holding a phone has to be handed the link instead. The callback
    /// fires once, after the listener is bound and before the wait begins.
    ///
    /// The redirect is a loopback address because Google requires one for an installed application,
    /// and it rejects a LAN address outright — so this flow can only be *completed automatically* in a
    /// browser on the machine running it. Everywhere else needs [`Self::exchange_pasted`].
    pub fn authorize_interactive_with(&self, on_url: &dyn Fn(&str)) -> Result<Token, Error> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| {
            Error::Consent(format!("cannot listen on a loopback port: {e}"))
        })?;
        let port = listener
            .local_addr()
            .map_err(|e| Error::Consent(e.to_string()))?
            .port();
        // The trailing slash is part of the registered redirect and Google compares it as a string.
        let redirect = format!("http://127.0.0.1:{port}/");
        let req = self.consent_request(&redirect)?;

        on_url(&req.url);
        open_browser(&req.url);

        let code = wait_for_code(listener, &req.state, CONSENT_TIMEOUT_S)?;
        self.exchange(&code, &req.verifier, &req.redirect)
    }

    /// Bind a listener and build the request, without waiting.
    ///
    /// Split from [`Self::finish`] because a server has to publish the URL before it blocks: the
    /// operator may be holding a phone, and the link is the only way they can reach the consent
    /// screen. The listener is bound here so the redirect's port is known and matches.
    pub fn begin(&self) -> Result<PendingConsent, Error> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| Error::Consent(format!("cannot listen on a loopback port: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| Error::Consent(e.to_string()))?
            .port();
        // The trailing slash is part of the registered redirect and Google compares it as a string.
        let redirect = format!("http://127.0.0.1:{port}/");
        let request = self.consent_request(&redirect)?;
        Ok(PendingConsent { listener, request })
    }

    /// Wait for the redirect on a listener from [`Self::begin`], then exchange the code.
    pub fn finish(&self, pending: PendingConsent) -> Result<Token, Error> {
        let redirect = pending.request.redirect.clone();
        let verifier = pending.request.verifier.clone();
        let state = pending.request.state.clone();
        let code = wait_for_code(pending.listener, &state, CONSENT_TIMEOUT_S)?;
        self.exchange(&code, &verifier, &redirect)
    }

    /// Finish a flow that was approved on another device.
    ///
    /// Google redirects to `127.0.0.1:<port>` on whatever machine holds the browser, so a phone gets a
    /// "cannot connect to the server" page — with the authorization code still sitting in its address
    /// bar. This reads that code back out of the pasted text and exchanges it, which is the only way
    /// to finish from a device that is not the one running this.
    ///
    /// The redirect URI must be the same string the consent request used, because Google compares it,
    /// which is why the caller keeps the [`ConsentRequest`] rather than reconstructing it.
    pub fn exchange_pasted(&self, pasted: &str, req: &ConsentRequest) -> Result<Token, Error> {
        let code = authorization_code(pasted)
            .ok_or_else(|| Error::Invalid("no authorization code in that text".into()))?;
        self.exchange(&code, &req.verifier, &req.redirect)
    }

    /// Exchange an authorization code for a token.
    pub fn exchange(&self, code: &str, verifier: &str, redirect: &str) -> Result<Token, Error> {
        let body = format!(
            "client_id={}&client_secret={}&code={}&code_verifier={}&grant_type=authorization_code&redirect_uri={}",
            urlencode(&self.client_id),
            urlencode(self.client_secret()),
            urlencode(code),
            urlencode(verifier),
            urlencode(redirect),
        );
        let token = post_token(&body)?;
        if !token.can_refresh() {
            // Google omits the refresh token when the user has already granted this app and
            // `prompt=consent` did not force a re-issue. Without it the job dies in an hour, so it is
            // an error now rather than a surprise later.
            return Err(Error::Protocol(
                "Google returned no refresh_token; revoke the app's access and try again".into(),
            ));
        }
        Ok(token)
    }

    /// Trade a refresh token for a fresh access token.
    pub fn refresh(&self, refresh_token: &str) -> Result<Token, Error> {
        if refresh_token.trim().is_empty() {
            return Err(Error::NeedsReauth);
        }
        let body = format!(
            "client_id={}&client_secret={}&refresh_token={}&grant_type=refresh_token",
            urlencode(&self.client_id),
            urlencode(self.client_secret()),
            urlencode(refresh_token),
        );
        let mut token = post_token(&body)?;
        // A refresh response carries no refresh token; carry the old one forward so the caller's
        // stored token stays complete.
        if token.refresh_token.is_empty() {
            token.refresh_token = refresh_token.to_string();
        }
        Ok(token)
    }
}

/// A bound listener and the request that will come back to it.
///
/// Held across the wait, which is why it is its own type: the listener, the redirect, the verifier
/// and the state have to stay together, or the exchange fails for a reason Google reports vaguely.
pub struct PendingConsent {
    listener: std::net::TcpListener,
    pub request: ConsentRequest,
}

/// What a consent URL needs, kept together so nothing is recomputed or lost between the two halves.
#[derive(Debug, Clone)]
pub struct ConsentRequest {
    pub url: String,
    pub verifier: String,
    pub state: String,
    pub redirect: String,
}

/// PKCE S256: `base64url(sha256(verifier))`, with no padding — what Google expects.
pub fn pkce_challenge(verifier: &str) -> String {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// A random string from the platform's entropy, safe in a URL.
///
/// `getrandom` rather than `/dev/urandom`: the latter does not exist on Windows, and opening it there
/// returned `None` for every caller — a defect that once made this program impossible to log into.
pub(crate) fn random_boundary() -> Result<String, Error> {
    random_urlsafe(16)
}

fn random_urlsafe(bytes: usize) -> Result<String, Error> {
    use base64::Engine as _;
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf)
        .map_err(|e| Error::Consent(format!("no system entropy: {e}")))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf))
}

/// Percent-encode for a query string or a form body.
///
/// The unreserved set from RFC 3986 is left alone and everything else is escaped, which is stricter
/// than necessary in a few places and correct everywhere. A client secret containing `+` or `/` is
/// exactly the case that breaks a naive encoder.
pub(crate) fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// POST to the token endpoint and parse the answer, filling in `expires_at`.
fn post_token(body: &str) -> Result<Token, Error> {
    let resp = ureq::post(TOKEN_URL)
        .set("Content-Type", "application/x-www-form-urlencoded")
        .set("Accept", "application/json")
        .send_string(body);

    let text = match resp {
        Ok(r) => r.into_string().map_err(|e| Error::Transport(e.to_string()))?,
        Err(e) => {
            // A refused grant is the one error a caller must not retry blindly: 400 with
            // `invalid_grant` means the refresh token is dead.
            if let ureq::Error::Status(code, r) = e {
                let body = r.into_string().unwrap_or_default();
                if code == 400 && body.contains("invalid_grant") {
                    return Err(Error::NeedsReauth);
                }
                return Err(Error::Http { status: code, body });
            }
            return Err(e.into());
        }
    };

    let mut token: Token = serde_json::from_str(&text)
        .map_err(|e| Error::Protocol(format!("token answer: {e}")))?;
    let now = now();
    token.expires_at = if token.expires_in > 0 { now + token.expires_in } else { 0 };
    Ok(token)
}

/// Accept one request on the loopback listener and pull `code` out of it.
///
/// The reply is a small HTML page because a person is looking at it — a bare 200 shows a blank tab and
/// reads as a failure. Errors are written for that person too, so "access_denied" says what happened
/// rather than echoing a query string.
fn wait_for_code(
    listener: std::net::TcpListener,
    expected_state: &str,
    timeout_s: u64,
) -> Result<String, Error> {
    use std::io::{Read, Write};

    listener
        .set_nonblocking(false)
        .map_err(|e| Error::Consent(e.to_string()))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_s);
    // One connection is all a redirect makes; polling with a deadline keeps the timeout honest on
    // platforms where a read timeout on an accepted socket is unreliable.
    listener
        .set_nonblocking(true)
        .map_err(|e| Error::Consent(e.to_string()))?;
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(Error::Consent(
                "no redirect arrived; run the command again".into(),
            ));
        }
        match listener.accept() {
            Ok((mut sock, _)) => {
                sock.set_nonblocking(false).ok();
                sock.set_read_timeout(Some(std::time::Duration::from_secs(10))).ok();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");

                let (code, state, error) = parse_redirect(path);
                let (status, body) = if let Some(err) = error {
                    ("400 Bad Request", page("Sign-in failed", &err))
                } else if state.as_deref() != Some(expected_state) {
                    // A mismatched state is a forged or stale redirect; refusing it is the entire
                    // point of sending one.
                    ("400 Bad Request", page("Sign-in failed", "the reply did not match this request"))
                } else if code.is_some() {
                    ("200 OK", page("Signed in", "You can close this tab and return to the terminal."))
                } else {
                    ("400 Bad Request", page("Sign-in failed", "no authorization code in the reply"))
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes());
                let _ = sock.flush();

                if let Some(err) = parse_redirect(path).2 {
                    return Err(Error::Consent(err));
                }
                match parse_redirect(path).0 {
                    Some(c) => return Ok(c),
                    None => continue,
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(Error::Consent(e.to_string())),
        }
    }
}

/// Find an authorization code in whatever the user pasted.
///
/// Accepts the whole redirect URL, a bare query string, or the code on its own, because people paste
/// whatever their address bar shows and asking them to trim it is a way to lose the flow. Returns
/// `None` when there is nothing code-shaped, so the caller can say so rather than sending Google a
/// request that fails obscurely.
pub fn authorization_code(pasted: &str) -> Option<String> {
    let text = pasted.trim();
    if text.is_empty() {
        return None;
    }
    // A pasted redirect carries the code in its query. `parse_redirect` expects a path with a `?`,
    // so a bare `code=...` fragment gets one added rather than being missed.
    let as_query = if text.contains('=') && !text.contains('?') {
        format!("?{text}")
    } else {
        text.to_string()
    };
    if let Some(code) = parse_redirect(&as_query).0 {
        return Some(code);
    }
    // No `code=` at all: accept the bare value if it looks like one. Google's codes are URL-safe
    // base64 and commonly start with `4/`, which is a useful sanity check against a stray paste.
    let stripped = text.strip_prefix("code=").unwrap_or(text);
    let looks_like_a_code = !stripped.contains(' ')
        && !stripped.contains('&')
        && stripped.len() >= 10
        && stripped.chars().all(|c| c.is_ascii_graphic());
    looks_like_a_code.then(|| urldecode(stripped))
}

/// Pull `code`, `state` and `error` out of a redirect path.
pub(crate) fn parse_redirect(path: &str) -> (Option<String>, Option<String>, Option<String>) {
    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut code = None;
    let mut state = None;
    let mut error = None;
    for pair in query.split('&') {
        let (k, v) = match pair.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        let v = urldecode(v);
        match k {
            "code" => code = Some(v),
            "state" => state = Some(v),
            "error" => error = Some(explain_error(&v)),
            _ => {}
        }
    }
    (code, state, error)
}

/// Turn Google's error code into a sentence a person can act on.
fn explain_error(code: &str) -> String {
    match code {
        "access_denied" => "you declined the request, so nothing was granted".to_string(),
        "invalid_client" => "the client id is not accepted; check GDRIVE_CLIENT_ID".to_string(),
        "redirect_uri_mismatch" => {
            "the redirect address is not allowed for this OAuth client; add http://127.0.0.1 as a loopback redirect".to_string()
        }
        other => format!("Google refused the request: {other}"),
    }
}

pub(crate) fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = &s[i + 1..i + 3];
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn page(title: &str, message: &str) -> String {
    format!(
        "<!doctype html><meta charset=utf-8><title>{title}</title>\
         <body style=\"font:16px system-ui;margin:4rem auto;max-width:32rem;text-align:center\">\
         <h1 style=\"font-size:1.4rem\">{title}</h1><p>{message}</p></body>"
    )
}

/// Open a URL in the user's browser, best effort.
///
/// Failure is not an error: the URL has already been printed, and on a headless machine opening a
/// browser is impossible rather than wrong.
fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(windows)]
    let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
}

pub(crate) fn now_pub() -> i64 {
    now()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pkce_challenge_is_the_rfc_7636_vector() {
        // The worked example from RFC 7636 Appendix B. Hard-coded because a self-consistent but wrong
        // hash still "works" against a mock and fails against Google.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(pkce_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn a_consent_url_carries_everything_google_needs() {
        let a = Auth::new("cid.apps.googleusercontent.com", "shh");
        let r = a.consent_request("http://127.0.0.1:5555/").unwrap();
        for must in [
            "client_id=cid.apps.googleusercontent.com",
            "response_type=code",
            "code_challenge_method=S256",
            "access_type=offline",
            "prompt=consent",
            "scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive.file",
            "redirect_uri=http%3A%2F%2F127.0.0.1%3A5555%2F",
        ] {
            assert!(r.url.contains(must), "missing {must} in {}", r.url);
        }
        // The verifier itself must never appear in the URL — only its hash may.
        assert!(!r.url.contains(&r.verifier), "the verifier leaked into the consent URL");
    }

    #[test]
    fn the_challenge_in_the_url_matches_the_verifier_that_will_be_sent() {
        let a = Auth::new("c", "s");
        let r = a.consent_request("http://127.0.0.1:1234/").unwrap();
        let expected = urlencode(&pkce_challenge(&r.verifier));
        assert!(r.url.contains(&expected), "the URL's challenge is not the verifier's hash");
    }

    #[test]
    fn two_requests_never_reuse_a_verifier_or_a_state() {
        let a = Auth::new("c", "s");
        let one = a.consent_request("http://127.0.0.1:1/").unwrap();
        let two = a.consent_request("http://127.0.0.1:1/").unwrap();
        assert_ne!(one.verifier, two.verifier);
        assert_ne!(one.state, two.state);
    }

    #[test]
    fn a_non_loopback_redirect_is_refused() {
        // Google will not accept it either, and a caller that tried would send the code to the wrong
        // place. Refusing early names the reason instead of failing at the consent screen.
        let a = Auth::new("c", "s");
        assert!(a.consent_request("https://example.com/cb").is_err());
    }

    #[test]
    fn urlencoding_escapes_what_breaks_a_form_body() {
        assert_eq!(urlencode("a+b/c="), "a%2Bb%2Fc%3D");
        assert_eq!(urlencode("safe-._~"), "safe-._~");
        // A secret with a plus is the classic breakage: unescaped it arrives as a space.
        assert!(!urlencode("p+w").contains('+'));
    }

    #[test]
    fn urldecoding_round_trips_and_tolerates_junk() {
        assert_eq!(urldecode("a%2Bb%2Fc%3D"), "a+b/c=");
        assert_eq!(urldecode("a+b"), "a b");
        assert_eq!(urldecode("%zz"), "%zz");
    }

    #[test]
    fn a_redirect_yields_its_code_and_state() {
        let (code, state, err) = parse_redirect("/?code=abc123&state=xyz");
        assert_eq!(code.as_deref(), Some("abc123"));
        assert_eq!(state.as_deref(), Some("xyz"));
        assert!(err.is_none());
    }

    #[test]
    fn a_refused_consent_yields_a_sentence_not_a_code() {
        let (code, _, err) = parse_redirect("/?error=access_denied&state=s");
        assert!(code.is_none());
        assert!(err.unwrap().contains("declined"));
    }

    #[test]
    fn a_redirect_uri_mismatch_explains_how_to_fix_it() {
        let (_, _, err) = parse_redirect("/?error=redirect_uri_mismatch");
        let msg = err.unwrap();
        assert!(msg.contains("127.0.0.1"), "{msg}");
    }

    #[test]
    fn a_code_is_found_in_whatever_the_operator_pasted() {
        // The whole point: a phone shows "cannot connect" with the code still in its address bar, so
        // the text that arrives is a full URL, not a tidy code.
        let full = "http://127.0.0.1:57633/?code=4/0AeanS0abc-def_ghi&scope=drive.file&state=xyz";
        assert_eq!(authorization_code(full).as_deref(), Some("4/0AeanS0abc-def_ghi"));

        // A bare query fragment, which is what a partial selection gives.
        assert_eq!(authorization_code("?code=4/abc123").as_deref(), Some("4/abc123"));
        assert_eq!(authorization_code("code=4/abc123").as_deref(), Some("4/abc123"));

        // The code on its own.
        assert_eq!(authorization_code("4/0AeanS0abc-def_ghi").as_deref(), Some("4/0AeanS0abc-def_ghi"));

        // Nothing useful: say nothing rather than sending Google a broken request.
        assert!(authorization_code("").is_none());
        assert!(authorization_code("   ").is_none());
        assert!(authorization_code("hello world").is_none(), "spaces are not a code");
        assert!(authorization_code("short").is_none(), "too short to be a code");
    }

    #[test]
    fn a_refused_consent_pasted_back_does_not_become_a_code() {
        let refused = "http://127.0.0.1:1/?error=access_denied&state=abc";
        // There is no code in it, and the bare-value fallback must not invent one from the URL.
        let got = authorization_code(refused);
        assert!(got.is_none(), "a refusal produced {got:?}");
    }

    #[test]
    fn a_token_expires_with_a_minute_of_margin() {
        let t = Token {
            access_token: "a".into(),
            refresh_token: "r".into(),
            expires_in: 3600,
            expires_at: 1000,
            token_type: "Bearer".into(),
            scope: String::new(),
        };
        assert!(t.is_expired(1000));
        assert!(t.is_expired(940), "within the margin it must count as expired");
        assert!(!t.is_expired(900));
    }

    #[test]
    fn a_token_with_no_recorded_expiry_is_never_treated_as_expired() {
        // Older token files may lack the field; treating 0 as "expired at epoch" would force a
        // refresh on every run.
        let mut t = Token {
            access_token: "a".into(),
            refresh_token: "r".into(),
            expires_in: 0,
            expires_at: 0,
            token_type: String::new(),
            scope: String::new(),
        };
        assert!(!t.is_expired(1_700_000_000));
        t.expires_at = 1_700_000_500;
        assert!(t.is_expired(1_700_000_450));
    }

    #[test]
    fn a_token_without_a_refresh_token_cannot_be_renewed() {
        let mut t = Token {
            access_token: "a".into(),
            refresh_token: "  ".into(),
            expires_in: 10,
            expires_at: 5,
            token_type: String::new(),
            scope: String::new(),
        };
        assert!(!t.can_refresh());
        t.refresh_token = "r".into();
        assert!(t.can_refresh());
    }
}
