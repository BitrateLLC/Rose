//! The key tools of a Bud server: `keygen` and `pubkey`.
//!
//! The `bud-server` binary and the `rose bud` subcommand of the Rose server binary are
//! both thin wrappers around this module, so the two accept the same commands.

use crate::{ServerKeys, UserKey};

/// The help text. `keygen` and `pubkey` are the two commands as the user types them,
/// for example `rose bud keygen` and `rose bud pubkey`.
pub fn usage(keygen: &str, pubkey: &str) -> String {
    format!(
        "Usage:\n  {keygen}\n  {pubkey} PRIVATE_KEY\n\n\
         keygen prints a fresh server key pair and a fresh user key.\n\
         pubkey prints the public key that belongs to a server's private key."
    )
}

/// What [`parse_args`] made of a command line.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Print the help text.
    Help,
    /// Print fresh keys.
    Keygen,
    /// Print the public key of the server's private key given here.
    Pubkey(String),
}

/// Parses the arguments after the program name (and after `bud` in `rose bud`).
///
/// No arguments or a help flag give [`Command::Help`], `keygen` gives
/// [`Command::Keygen`] and `pubkey KEY` gives [`Command::Pubkey`].
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut args = args.into_iter();
    match args.next().as_deref() {
        None | Some("-h" | "--help" | "help") => Ok(Command::Help),
        Some("keygen") => match args.next() {
            None => Ok(Command::Keygen),
            Some(extra) => Err(format!("keygen takes no arguments (got {extra})")),
        },
        Some("pubkey") => match (args.next(), args.next()) {
            (Some(key), None) => Ok(Command::Pubkey(key)),
            _ => Err("pubkey takes one argument, the server's private key".into()),
        },
        Some(other) => Err(format!("unknown command '{other}': expected keygen or pubkey")),
    }
}

/// A fresh server key pair and a fresh user key, as the three lines `keygen` prints.
pub fn keygen() -> String {
    let keys = ServerKeys::generate();
    format!(
        "server-private-key: {}\nserver-public-key:  {}\nuser-key:           {}\n",
        keys.secret_base64(),
        keys.public_key().to_base64(),
        UserKey::generate().to_base64()
    )
}

/// The public key that belongs to a server's private key, as the line `pubkey` prints.
pub fn pubkey(private_key: &str) -> Result<String, String> {
    let keys = ServerKeys::from_base64(private_key.trim())
        .map_err(|_| "pubkey: invalid private key".to_string())?;
    Ok(format!("{}\n", keys.public_key().to_base64()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_args(args.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn knows_only_the_key_tools() {
        assert_eq!(parse(&[]), Ok(Command::Help));
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(parse(&["keygen"]), Ok(Command::Keygen));
        assert_eq!(parse(&["pubkey", "k"]), Ok(Command::Pubkey("k".into())));
        assert!(parse(&["keygen", "x"]).is_err());
        assert!(parse(&["pubkey"]).is_err());
        // There is no client any more.
        assert!(parse(&["client", "--server", "h:1"]).is_err());
        assert!(parse(&["--server", "h:1"]).is_err());
    }

    #[test]
    fn pubkey_belongs_to_the_private_key_keygen_printed() {
        let printed = keygen();
        let line = |name: &str| {
            printed
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .unwrap()
                .trim()
                .to_owned()
        };
        let public = pubkey(&line("server-private-key:")).unwrap();
        assert_eq!(public.trim(), line("server-public-key:"));
        assert!(pubkey("not a key").is_err());
    }
}
