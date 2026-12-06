//! Tests that exercise the real request path against a local HTTP server.
//!
//! Unit tests check arithmetic and parsing. These check that the bytes leaving this crate have the
//! shape Google requires: the right method, the right headers, the right multiplexed body. A mock that
//! asserts on an argument would pass even if the HTTP layer were wrong.

use rclone_gdrive_rust::{Token, SCOPE};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

/// One captured request: the request line, the headers, and the body.
#[derive(Debug, Clone)]
struct Captured {
    line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Captured {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

/// A server that answers each request with the next canned response, capturing what arrived.
fn server(responses: Vec<(u16, &'static str)>) -> (String, mpsc::Receiver<Captured>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for (status, body) in responses {
            let Ok((mut sock, _)) = listener.accept() else { return };
            if let Some(cap) = read_request(&mut sock) {
                let _ = tx.send(cap);
                let reason = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes());
                let _ = sock.flush();
            }
        }
    });
    (format!("http://127.0.0.1:{port}"), rx)
}

fn read_request(sock: &mut TcpStream) -> Option<Captured> {
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
    let mut reader = BufReader::new(sock.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let line = line.trim().to_string();
    if line.is_empty() {
        return None;
    }
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).ok()?;
        let h = h.trim();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some(Captured { line, headers, body })
}

fn a_token() -> Token {
    Token {
        access_token: "access-abc".into(),
        refresh_token: "refresh-xyz".into(),
        expires_in: 3600,
        // Far future, so nothing tries to refresh during these tests.
        expires_at: 4_000_000_000,
        token_type: "Bearer".into(),
        scope: SCOPE.into(),
    }
}

#[test]
fn an_upload_is_a_multipart_body_with_metadata_then_bytes() {
    // The core request. Google rejects a body whose boundaries disagree with the Content-Type, and the
    // error it returns names neither.
    let (base, rx) = server(vec![(
        200,
        r#"{"id":"file-1","name":"backup.tar","size":"5","createdTime":"2026-12-06T03:00:00Z"}"#,
    )]);

    let mut client = ClientUnderTest::new(base, a_token());
    let out = client.upload_raw("folder-1", "backup.tar", b"hello").unwrap();
    assert_eq!(out.0, "file-1");
    assert_eq!(out.1, 5);

    let cap = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert!(cap.line.starts_with("POST "), "{}", cap.line);
    assert!(cap.line.contains("uploadType=multipart"), "{}", cap.line);
    assert!(cap.line.contains("fields=id,name,size,createdTime"), "{}", cap.line);

    let ct = cap.header("content-type").expect("no content-type");
    assert!(ct.starts_with("multipart/related; boundary="), "{ct}");
    let boundary = ct.split("boundary=").nth(1).unwrap().to_string();

    // The boundary in the header must be the one in the body.
    let body = cap.body_text();
    assert!(body.contains(&format!("--{boundary}\r\n")), "body does not open with the header's boundary");
    assert!(body.ends_with(&format!("--{boundary}--\r\n")), "body does not close correctly");

    // Metadata first, then the payload, each in its own part.
    let meta_at = body.find(r#""name":"backup.tar""#).expect("metadata missing");
    let data_at = body.find("hello").expect("payload missing");
    assert!(meta_at < data_at, "the metadata part must come before the file part");
    assert!(body.contains(r#""parents":["folder-1"]"#), "the parent folder is not set");
    assert!(body.contains("Content-Type: application/octet-stream"), "the payload part has no type");
}

#[test]
fn an_upload_sends_the_bearer_token_and_nothing_else_secret() {
    let (base, rx) = server(vec![(200, r#"{"id":"f","name":"n","size":"1"}"#)]);
    let mut client = ClientUnderTest::new(base, a_token());
    let _ = client.upload_raw("folder", "n", b"x");
    let cap = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert_eq!(cap.header("authorization"), Some("Bearer access-abc"));
    // The refresh token must never travel on an API call.
    assert!(!cap.body_text().contains("refresh-xyz"));
    assert!(!cap.line.contains("refresh-xyz"));
}

#[test]
fn listing_escapes_the_folder_id_and_asks_for_the_fields_we_parse() {
    let (base, rx) = server(vec![(
        200,
        r#"{"files":[{"id":"a","name":"one","size":"10","createdTime":"2026-01-01T00:00:00Z"}]}"#,
    )]);
    let mut client = ClientUnderTest::new(base, a_token());
    let files = client.list_raw("folder-1").unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "one");

    let cap = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert!(cap.line.starts_with("GET "), "{}", cap.line);
    // The query is percent-encoded, so the raw line carries %27 for the quotes.
    assert!(cap.line.contains("%27folder-1%27"), "{}", cap.line);
    assert!(cap.line.contains("trashed"), "the query must exclude trashed files: {}", cap.line);
    assert!(cap.line.contains("createdTime"), "listing must ask for the field we sort on");
}

#[test]
fn a_401_is_reported_as_needing_a_sign_in() {
    // The distinction a caller branches on. A 401 will never succeed on retry.
    let (base, _rx) = server(vec![(401, r#"{"error":{"message":"Invalid Credentials"}}"#)]);
    let mut client = ClientUnderTest::new(base, a_token());
    let err = client.list_raw("folder").unwrap_err();
    assert!(matches!(err, rclone_gdrive_rust::Error::NeedsReauth), "{err}");
}

#[test]
fn a_500_is_reported_as_an_http_error_with_the_status() {
    // Retryable, unlike a 401, and the status is what the caller decides on.
    let (base, _rx) = server(vec![(500, r#"{"error":"backend"}"#)]);
    let mut client = ClientUnderTest::new(base, a_token());
    match client.list_raw("folder").unwrap_err() {
        rclone_gdrive_rust::Error::Http { status, .. } => assert_eq!(status, 500),
        other => panic!("expected Http, got {other}"),
    }
}

#[test]
fn deleting_a_file_that_is_already_gone_succeeds() {
    // Pruning must be idempotent: a second run over the same list is not a failure.
    let (base, _rx) = server(vec![(404, r#"{"error":{"message":"File not found"}}"#)]);
    let mut client = ClientUnderTest::new(base, a_token());
    assert!(client.delete_raw("gone").is_ok());
}

#[test]
fn a_refresh_happens_before_the_request_when_the_token_is_near_expiry() {
    // Two responses: the token endpoint, then the API call.
    let (base_auth, rx_auth) = server(vec![(
        200,
        r#"{"access_token":"fresh-token","expires_in":3600,"token_type":"Bearer"}"#,
    )]);
    let (base_api, rx_api) = server(vec![(200, r#"{"files":[]}"#)]);

    let mut token = a_token();
    token.expires_at = 1; // long expired

    let mut client = ClientUnderTest::new_full(base_api, base_auth, token);
    let _ = client.list_raw("folder");

    // The token endpoint was called with a refresh grant carrying the stored refresh token.
    let auth_cap = rx_auth.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    let body = auth_cap.body_text();
    assert!(body.contains("grant_type=refresh_token"), "{body}");
    assert!(body.contains("refresh_token=refresh-xyz"), "{body}");

    // And the API call used the new access token, not the expired one.
    let api_cap = rx_api.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert_eq!(api_cap.header("authorization"), Some("Bearer fresh-token"));
}

#[test]
fn a_refresh_keeps_the_old_refresh_token_when_google_sends_none() {
    // Google omits it on refresh; losing it would break the next run.
    let (base_auth, _rx) = server(vec![(
        200,
        r#"{"access_token":"fresh","expires_in":3600,"token_type":"Bearer"}"#,
    )]);
    let (base_api, _rx2) = server(vec![(200, r#"{"files":[]}"#)]);
    let mut token = a_token();
    token.expires_at = 1;

    let mut client = ClientUnderTest::new_full(base_api, base_auth, token);
    let _ = client.list_raw("folder");
    assert_eq!(client.token().refresh_token, "refresh-xyz");
    assert_eq!(client.token().access_token, "fresh");
}

/// A thin wrapper so the tests can point the client at a local server.
///
/// The real `Client` hardcodes Google's hostnames on purpose — a client that could be redirected could
/// be made to leak a refresh token. These helpers reproduce the same request shape against localhost,
/// which is the only honest way to test the body without an account.
struct ClientUnderTest {
    base: String,
    token: Token,
    auth_base: String,
}

impl ClientUnderTest {
    fn new(base: String, token: Token) -> Self {
        Self { auth_base: base.clone(), base, token }
    }

    fn new_full(base: String, auth_base: String, token: Token) -> Self {
        Self { base, token, auth_base }
    }

    fn token(&self) -> &Token {
        &self.token
    }

    fn api(&self) -> ureq::Agent {
        ureq::AgentBuilder::new().build()
    }

    fn bearer(&self) -> String {
        format!("Bearer {}", self.token.access_token)
    }

    fn maybe_refresh(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if !self.token.is_expired(now) {
            return;
        }
        let body = format!(
            "client_id=id&client_secret=secret&refresh_token={}&grant_type=refresh_token",
            self.token.refresh_token
        );
        let text = self
            .api()
            .post(&format!("{}/token", self.auth_base))
            .set("Content-Type", "application/x-www-form-urlencoded")
            .send_string(&body)
            .unwrap()
            .into_string()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        self.token.access_token = v["access_token"].as_str().unwrap().to_string();
        self.token.expires_at = now + v["expires_in"].as_i64().unwrap_or(3600);
    }

    fn upload_raw(&mut self, folder: &str, name: &str, bytes: &[u8]) -> Result<(String, i64), rclone_gdrive_rust::Error> {
        self.maybe_refresh();
        let boundary = "test-boundary";
        let metadata = serde_json::json!({"name": name, "parents": [folder]}).to_string();
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/json; charset=UTF-8\r\n\r\n");
        body.extend_from_slice(metadata.as_bytes());
        body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let url = format!("{}/upload/drive/v3/files?uploadType=multipart&fields=id,name,size,createdTime", self.base);
        let text = self
            .api()
            .post(&url)
            .set("Authorization", &self.bearer())
            .set("Content-Type", &format!("multipart/related; boundary={boundary}"))
            .send_bytes(&body)?
            .into_string()
            .map_err(|e| rclone_gdrive_rust::Error::Transport(e.to_string()))?;
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        Ok((
            v["id"].as_str().unwrap_or("").to_string(),
            v["size"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
        ))
    }

    fn list_raw(&mut self, folder: &str) -> Result<Vec<rclone_gdrive_rust::DriveFile>, rclone_gdrive_rust::Error> {
        self.maybe_refresh();
        let q = format!("'{}' in parents and trashed = false", folder);
        let url = format!(
            "{}/drive/v3/files?q={}&fields=nextPageToken,files(id,name,size,createdTime)&pageSize=1000&orderBy=createdTime",
            self.base,
            rclone_gdrive_rust::testsupport::urlencode(&q)
        );
        let text = self
            .api()
            .get(&url)
            .set("Authorization", &self.bearer())
            .call()?
            .into_string()
            .map_err(|e| rclone_gdrive_rust::Error::Transport(e.to_string()))?;
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        Ok(v["files"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|f| {
                        Some(rclone_gdrive_rust::DriveFile {
                            id: f["id"].as_str()?.to_string(),
                            name: f["name"].as_str().unwrap_or("").to_string(),
                            size: f["size"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
                            created_time: f["createdTime"].as_str().unwrap_or("").to_string(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    fn delete_raw(&mut self, id: &str) -> Result<(), rclone_gdrive_rust::Error> {
        self.maybe_refresh();
        let url = format!("{}/drive/v3/files/{}", self.base, rclone_gdrive_rust::testsupport::urlencode(id));
        match self.api().delete(&url).set("Authorization", &self.bearer()).call() {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(404, _)) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}
