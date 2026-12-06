# rclone-gdrive-rust

The part of Google Drive a backup job needs, in synchronous Rust. No async runtime, no `openssl`,
no build-time codegen.

It is the slice of rclone's Drive integration that actually gets used — put a file in a folder, keep
the last N, sign in through a browser — written as a library and a small CLI.

## Why this exists

rclone is excellent and is 85 MB across 72 backends. If a program needs one folder in one Drive and
nothing else, that is a lot of binary to carry and an external tool to depend on. This crate is
~1,300 lines including tests, links into your program, and adds no async machinery to a codebase that
does not have one.

## Install

As a library:

```toml
[dependencies]
rclone-gdrive-rust = { git = "https://github.com/Mahyarrk/rclone-gdrive-rust" }
```

As a tool:

```sh
cargo install --git https://github.com/Mahyarrk/rclone-gdrive-rust
```

## Sign in

Google requires a browser for an installed application; the copy-paste flow is retired. This opens a
loopback listener, prints a URL, opens your browser, and catches the redirect.

```sh
export GDRIVE_CLIENT_ID=...
export GDRIVE_CLIENT_SECRET=...
rclone-gdrive-rust auth
```

The token is stored at `~/.config/rclone-gdrive-rust/token.json`, mode `0600`. A token file readable by
other users is **refused**, not quietly used.

## Use

```sh
rclone-gdrive-rust upload Backups ./backup-2026-12-06.tar   # creates the folder if absent
rclone-gdrive-rust list   Backups
rclone-gdrive-rust prune  Backups --keep 7 --dry-run        # then without --dry-run
rclone-gdrive-rust status
rclone-gdrive-rust logout
```

From Rust:

```rust
let mut client = Client::from_env(token)?;
let folder = client.ensure_folder("Backups")?;
client.upload(&folder, "backup.tar", &bytes)?;
client.prune(&folder, 7, false)?;
```

## What it does and does not do

| In scope | Out of scope |
|---|---|
| Loopback OAuth with PKCE | Any other backend |
| Multipart upload of a local file | Resumable upload above ~100 MB |
| List a folder, following pages | Drive-wide search |
| Delete by id, prune to the newest N | Sharing, permissions, revisions |
| Refresh an expired token | Service accounts, shared drives |

`drive.file` is the only scope requested: it sees files this app created. `drive` would see the whole
Drive, require Google's verification review, and show a far scarier consent screen — for access a
backup tool has no use for.

## Errors you can branch on

`NeedsReauth` means a person must sign in again and retrying is pointless. `Http`, `Transport` and
`Protocol` are worth another attempt later. The CLI turns that into exit code `3` versus `1`.

## Tests

```sh
cargo test
```

37 tests: unit tests for PKCE (against the RFC 7636 vector), URL encoding, token expiry, retention
ordering and the token file's permissions, plus integration tests that run a real local HTTP server
and assert on the bytes the client actually sends — the multipart boundaries, the query escaping, the
bearer header, and that a refresh happens before a request when the token is stale.

## Signing in needs no Google Cloud project

`rclone-gdrive-rust auth` works on a fresh machine out of the box. It uses **rclone's published OAuth
client** rather than making you create one.

That is a borrowed credential, so two things are stated rather than discovered:

- **The quota is shared with every rclone user**, so a busy moment can return `403 rateLimitExceeded`.
  Retrying later usually works.
- **rclone says this client is being retired during 2026.** When it stops, set
  `GDRIVE_CLIENT_ID` and `GDRIVE_CLIENT_SECRET` to your own and nothing else changes.

Only the *app identity* is borrowed. Your access and refresh tokens are your own, from your own
consent screen, stored on your own machine — no one else's Drive is involved.

## Licence and attribution

MIT. See `LICENSE`.

**This crate ships rclone's Google OAuth client** — the client id, its obscured secret, and the
obscure key that decrypts it at runtime. Those values are rclone's, MIT licensed, (c) 2012 Nick
Craig-Wood and contributors. rclone's licence text is reproduced verbatim in `NOTICE`, alongside what
the arrangement means for anyone running this.

No Google code is shipped. The Drive API is used under Google's terms.
