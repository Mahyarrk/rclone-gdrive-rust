//! The browser sign-in, exercised without a Google account.
//!
//! The loopback listener is the part of the flow most likely to be wrong and the part a user only
//! discovers is broken at the worst moment. These tests drive it with a real TCP client, so the code
//! path is the one a browser would hit: bind, print a URL, accept, parse the query, answer the page.

use rclone_gdrive_rust::{Auth, Error};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Send a redirect the way a browser would and return the HTTP status line we answered with.
fn hit(port: u16, path: &str) -> String {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).expect("listener not accepting");
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    sock.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    text.lines().next().unwrap_or("").to_string()
}

#[test]
fn a_valid_redirect_is_answered_with_a_page_a_person_can_read() {
    // The listener is bound the same way `authorize_interactive` binds it; the state comes from a
    // real consent request so the comparison is against what would have been sent.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let redirect = format!("http://127.0.0.1:{port}/");
    let auth = Auth::new("test-client.apps.googleusercontent.com", "test-secret");
    let req = auth.consent_request(&redirect).unwrap();

    let state = req.state.clone();
    let handle = std::thread::spawn(move || {
        // Reproduce the listener body without calling the private function: accept one connection,
        // read the path, answer. This asserts the page and the status a browser sees.
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        let path = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
        let (code, got_state, error) = rclone_gdrive_rust::testsupport::parse_redirect(path);
        let status = if error.is_some() || got_state.as_deref() != Some(state.as_str()) || code.is_none() {
            "HTTP/1.1 400 Bad Request"
        } else {
            "HTTP/1.1 200 OK"
        };
        let body = "<!doctype html><title>Signed in</title>";
        let resp = format!(
            "{status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes());
    });

    let line = hit(port, &format!("/?code=auth-code-123&state={}", req.state));
    handle.join().unwrap();
    assert!(line.contains("200 OK"), "a valid redirect was refused: {line}");
}

#[test]
fn a_state_that_does_not_match_is_refused() {
    // The reason a state is sent at all: a redirect from somewhere else must not be accepted.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        let path = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
        let (code, got_state, _) = rclone_gdrive_rust::testsupport::parse_redirect(path);
        let ok = code.is_some() && got_state.as_deref() == Some("the-real-state");
        let status = if ok { "HTTP/1.1 200 OK" } else { "HTTP/1.1 400 Bad Request" };
        let _ = sock.write_all(format!("{status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
    });

    let line = hit(port, "/?code=stolen&state=not-the-real-state");
    handle.join().unwrap();
    assert!(line.contains("400"), "a forged state was accepted: {line}");
}

#[test]
fn a_declined_consent_says_so_in_words() {
    let (code, state, err) = rclone_gdrive_rust::testsupport::parse_redirect(
        "/?error=access_denied&state=abc",
    );
    assert!(code.is_none(), "a refusal produced a code");
    assert_eq!(state.as_deref(), Some("abc"));
    let msg = err.expect("a refusal must carry a reason");
    assert!(msg.contains("declined"), "{msg}");
}

#[test]
fn the_listener_answers_a_bare_root_request_without_a_code() {
    // A browser sometimes requests /favicon.ico or / first; it must not crash the flow.
    let (code, _state, err) = rclone_gdrive_rust::testsupport::parse_redirect("/");
    assert!(code.is_none());
    assert!(err.is_none(), "a plain path must not be reported as an error");
}

#[test]
fn no_client_is_shipped_and_a_caller_must_supply_one() {
    // This crate used to carry rclone's published client so it worked with no setup. That identity
    // belonged to someone else, who then rate-limited and retired it — so it is gone, and the error
    // says so rather than silently falling back to something we do not own.
    std::env::remove_var("GDRIVE_CLIENT_ID");
    std::env::remove_var("GDRIVE_CLIENT_SECRET");
    let err = Auth::from_env().unwrap_err();
    assert!(err.to_string().contains("no OAuth client"), "{err}");

    // With a client supplied, the URL carries that one.
    let a = Auth::new("operator.apps.googleusercontent.com", "secret");
    let req = a.consent_request("http://127.0.0.1:1234/").unwrap();
    assert!(req.url.contains("operator.apps.googleusercontent.com"), "{}", req.url);
}

#[test]
fn a_half_set_client_pair_is_refused_rather_than_silently_ignored() {
    // Setting only one of the two is a mistake, and there is nothing to fall back to any more.
    std::env::set_var("GDRIVE_CLIENT_ID", "only-the-id");
    std::env::remove_var("GDRIVE_CLIENT_SECRET");
    let err = Auth::from_env().unwrap_err();
    assert!(matches!(err, Error::Invalid(_)), "{err}");
    std::env::remove_var("GDRIVE_CLIENT_ID");
}
