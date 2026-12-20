//! `wok-roomd --data <dir> --control <socket> --url <wss://host/events> ...`:
//! run a keeper-controlled room relay. See the crate's README.
//! The local `backup` and `restore` commands are documented in BACKUP.md.
use std::process::ExitCode;

#[cfg(unix)]
fn main() -> ExitCode {
    use std::path::Path;
    use wok_backup::Relay;

    const RECOVERY: &str = "usage:
  wok-roomd backup --data <directory> --to <new directory>
  wok-roomd restore --from <backup> --data <new directory>";
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.first().and_then(|arg| arg.to_str()) {
        Some("backup" | "restore") => {}
        _ => return wok_roomd::host::main(),
    }
    let result = match args.as_slice() {
        [op, source, from, dest, to] if op == "backup" && source == "--data" && dest == "--to" => {
            wok_backup::backup(Relay::Rooms, Path::new(from), Path::new(to))
        }
        [op, source, from, dest, to]
            if op == "restore" && source == "--from" && dest == "--data" =>
        {
            wok_backup::restore(Relay::Rooms, Path::new(from), Path::new(to))
        }
        _ => {
            eprintln!("{RECOVERY}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("wok-roomd: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("wok-roomd needs a Unix-like system: its control channel is a Unix socket");
    ExitCode::from(2)
}
