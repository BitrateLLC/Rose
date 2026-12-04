//! `bud-client`: a local SOCKS5 server that relays through a Bud server.

use rose_bud::cli::{self, Command};
use std::process::ExitCode;

fn main() -> ExitCode {
    let usage = cli::usage("bud-client", "bud-client keygen", "bud-client pubkey");
    let options = match cli::parse_args(std::env::args().skip(1)) {
        Ok(Command::Help) => {
            println!("{usage}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Keygen) => {
            print!("{}", cli::keygen());
            return ExitCode::SUCCESS;
        }
        Ok(Command::Pubkey(key)) => match cli::pubkey(&key) {
            Ok(line) => {
                print!("{line}");
                return ExitCode::SUCCESS;
            }
            Err(error) => {
                eprintln!("bud-client: {error}");
                return ExitCode::from(2);
            }
        },
        Ok(Command::Client(options)) => *options,
        Err(error) => {
            eprintln!("bud-client: {error}\n\n{usage}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("bud-client: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(cli::run_client("bud-client", options)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bud-client: {error}");
            ExitCode::FAILURE
        }
    }
}
