# rclone-gdrive-rust

Google Drive in synchronous Rust, for programs that just need to put a backup in a folder.

One dependency or one binary, and no async runtime. No `tokio`, no `hyper`, no `openssl`.

```sh
cargo install --git https://github.com/Mahyarrk/rclone-gdrive-rust

rclone-gdrive-rust auth                        # opens your browser
rclone-gdrive-rust upload Backups ./backup.tar
rclone-gdrive-rust prune  Backups --keep 7
```

From Rust:

```rust
let mut client = Client::from_env(token)?;
let folder = client.ensure_folder("Backups")?;
client.upload(&folder, "backup.tar", &bytes)?;
```

It asks for the `drive.file` scope, so it only sees the files it created itself. It cannot read
anything else in your Drive.

## Why it exists

I wanted a nightly backup of a few megabytes sitting in Drive. rclone does that, and rclone is 85 MB
built around 72 backends I will never touch. Linking in a small crate beats shipping one binary next
to another binary.

## You bring the OAuth client

This crate ships no client of its own. An earlier version bundled rclone's published one so it worked
with no setup; that identity belonged to another project, which rate-limited new sign-ins and then
announced it was retiring. Borrowing it was the wrong trade, and it is gone.

So supply your own: a Google Cloud project, the Drive API enabled, an OAuth client of type
**Desktop app**. Pass the pair to `Auth::new` or set `GDRIVE_CLIENT_ID` and `GDRIVE_CLIENT_SECRET`.
Without one, `Auth::from_env()` returns an error that says exactly that.

Your tokens are yours. They come from your own consent screen and sit in
`~/.config/rclone-gdrive-rust/token.json` with mode `0600`, and a token file other users can read is
refused rather than quietly used.

## Licence

MIT. No third-party credentials are included; see [NOTICE](NOTICE) for why that changed.
