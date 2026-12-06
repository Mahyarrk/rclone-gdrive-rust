# rclone-gdrive-rust

Google Drive in synchronous Rust — the part a backup job needs. No `tokio`, no `hyper`, no `openssl`.

Browser sign-in, upload a file into a folder, list it, prune to the newest N. That is the whole scope.

```sh
cargo install --git https://github.com/Mahyarrk/rclone-gdrive-rust

rclone-gdrive-rust auth                        # opens your browser
rclone-gdrive-rust upload Backups ./backup.tar
rclone-gdrive-rust prune  Backups --keep 7
```

As a library:

```rust
let mut client = Client::from_env(token)?;
let folder = client.ensure_folder("Backups")?;
client.upload(&folder, "backup.tar", &bytes)?;
```

`drive.file` scope only — it sees files this app created, nothing else.

## Why this exists

rclone is 85 MB across 72 backends. A program that needs one folder in one Drive does not need that,
nor an external binary to depend on. This links in.

## Two things to know

- **Uses rclone's published OAuth client**, so no Google Cloud project is needed. It is shared with
  every rclone user, so a request can return `403 rateLimitExceeded`; the client retries with backoff.
  rclone says it is being retired during 2026 — set `GDRIVE_CLIENT_ID` / `GDRIVE_CLIENT_SECRET` to use
  your own.
- **Your tokens are yours.** They come from your own consent screen and live at
  `~/.config/rclone-gdrive-rust/token.json`, mode `0600`. A token file readable by others is refused.

## Licence

MIT. Ships rclone's OAuth client (MIT, © 2012 Nick Craig-Wood and contributors); full attribution in
[NOTICE](NOTICE).
