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

## Two things worth knowing

The sign-in uses rclone's published OAuth client, so you do not need a Google Cloud project of your
own. That client is shared with every rclone user in the world, which means a request sometimes comes
back `403 rateLimitExceeded`. The client retries with a backoff and in practice that is enough. rclone
says the shared client retires during 2026; when it does, set `GDRIVE_CLIENT_ID` and
`GDRIVE_CLIENT_SECRET` to your own pair and nothing else changes.

Your tokens are yours. They come from your own consent screen and sit in
`~/.config/rclone-gdrive-rust/token.json` with mode `0600`. A token file other users can read gets
refused rather than quietly used.

## Licence

MIT. It ships rclone's OAuth client, which is MIT and (c) 2012 Nick Craig-Wood and contributors.
Full attribution is in [NOTICE](NOTICE).
