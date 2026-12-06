//! The standalone command line, so this is usable without writing a line of Rust.
//!
//! ```text
//! rclone-gdrive-rust auth                       sign in through the browser, store the token
//! rclone-gdrive-rust upload  <folder> <file>    put a file in a folder, creating the folder if needed
//! rclone-gdrive-rust list    <folder>           what is in there, newest first
//! rclone-gdrive-rust prune   <folder> --keep 7  delete all but the newest 7  (--dry-run to preview)
//! rclone-gdrive-rust delete  <file-id>          remove one file
//! rclone-gdrive-rust status                     is a token stored, and is it usable
//! rclone-gdrive-rust logout                     forget the stored token
//! ```
//!
//! Every command reads `GDRIVE_CLIENT_ID` and `GDRIVE_CLIENT_SECRET` from the environment and the
//! token from the default location, so a cron job needs no arguments beyond the folder and file.

use rclone_gdrive_rust::{Client, Error, TokenStore};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match run(&args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            // The one outcome a script must be able to tell apart: a person has to sign in again.
            if matches!(e, Error::NeedsReauth) {
                3
            } else {
                1
            }
        }
    };
    std::process::exit(code);
}

fn run(args: &[String]) -> Result<(), Error> {
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "auth" => {
            let auth = rclone_gdrive_rust::Auth::from_env()?;
            let token = auth.authorize_interactive()?;
            let store = TokenStore::at_default()?;
            store.save(&token)?;
            println!("signed in. token stored at {}", store.path().display());
            Ok(())
        }
        "upload" => {
            let folder = arg(args, 1, "upload <folder> <file>")?;
            let file = arg(args, 2, "upload <folder> <file>")?;
            let bytes = std::fs::read(&file)
                .map_err(|e| Error::Invalid(format!("cannot read {file}: {e}")))?;
            let mut client = client()?;
            let id = client.ensure_folder(&folder)?;
            let name = std::path::Path::new(&file)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| file.clone());
            let f = client.upload(&id, &name, &bytes)?;
            // Save the token back: the run may have refreshed an expired access token, and keeping the
            // new one saves a refresh on the next run.
            TokenStore::at_default()?.save(client.token())?;
            println!("uploaded {} ({} bytes) as {}", name, bytes.len(), f.id);
            Ok(())
        }
        "list" => {
            let folder = arg(args, 1, "list <folder>")?;
            let mut client = client()?;
            let id = match client.find_folder(&folder)? {
                Some(id) => id,
                None => {
                    println!("no folder named {folder}");
                    return Ok(());
                }
            };
            let mut files = client.list_all(&id)?;
            files.sort_by(|a, b| b.created_time.cmp(&a.created_time));
            if files.is_empty() {
                println!("{folder} is empty");
            }
            for f in files {
                println!("{:>12}  {}  {}", f.size, f.created_time, f.name);
            }
            TokenStore::at_default()?.save(client.token())?;
            Ok(())
        }
        "prune" => {
            let folder = arg(args, 1, "prune <folder> --keep N [--dry-run]")?;
            let keep = flag_value(args, "--keep")
                .map(|v| v.parse::<usize>())
                .transpose()
                .map_err(|_| Error::Invalid("--keep needs a number".into()))?
                .unwrap_or(7);
            let dry = args.iter().any(|a| a == "--dry-run");
            let mut client = client()?;
            let id = match client.find_folder(&folder)? {
                Some(id) => id,
                None => {
                    println!("no folder named {folder}");
                    return Ok(());
                }
            };
            let removed = client.prune(&id, keep, dry)?;
            for name in &removed {
                println!("{}{}", if dry { "would delete " } else { "deleted " }, name);
            }
            if removed.is_empty() {
                println!("nothing to prune: {folder} holds {keep} or fewer");
            }
            TokenStore::at_default()?.save(client.token())?;
            Ok(())
        }
        "delete" => {
            let id = arg(args, 1, "delete <file-id>")?;
            let mut client = client()?;
            client.delete(&id)?;
            println!("deleted {id}");
            TokenStore::at_default()?.save(client.token())?;
            Ok(())
        }
        "status" => {
            let store = TokenStore::at_default()?;
            if !store.exists() {
                println!("no token stored at {}", store.path().display());
                return Ok(());
            }
            let token = store.load()?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            println!("token      {}", store.path().display());
            println!("refreshable {}", token.can_refresh());
            println!("expires in  {}s", token.expires_at - now);
            Ok(())
        }
        "logout" => {
            let store = TokenStore::at_default()?;
            store.clear()?;
            println!("token removed. revoke the app's access in your Google account to fully disconnect.");
            Ok(())
        }
        "" | "help" | "--help" | "-h" => {
            println!("{}", HELP);
            Ok(())
        }
        other => Err(Error::Invalid(format!("unknown command {other:?}; try `help`"))),
    }
}

const HELP: &str = "\
rclone-gdrive-rust — the part of Google Drive a backup job needs

  auth                        sign in through the browser and store the token
  upload <folder> <file>      upload a file, creating the folder if absent
  list <folder>               list a folder, newest first
  prune <folder> --keep N     delete all but the newest N  [--dry-run]
  delete <file-id>            delete one file
  status                      whether a token is stored and when it expires
  logout                      forget the stored token

Environment:
  GDRIVE_CLIENT_ID       OAuth client id
  GDRIVE_CLIENT_SECRET   OAuth client secret
  GDRIVE_TOKEN           token file path (default: config dir/rclone-gdrive-rust/token.json)

Exit codes: 0 ok · 1 failed · 3 sign-in needed";

fn client() -> Result<Client, Error> {
    let token = TokenStore::at_default()?.load()?;
    Client::from_env(token)
}

fn arg(args: &[String], at: usize, usage: &str) -> Result<String, Error> {
    args.get(at)
        .filter(|a| !a.starts_with("--"))
        .cloned()
        .ok_or_else(|| Error::Invalid(format!("usage: rclone-gdrive-rust {usage}")))
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned()
}
