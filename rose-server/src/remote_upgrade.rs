//! Upgrades requested by the panel.
//!
//! The agent may run as an unprivileged user, and restarting its service would kill any
//! child it started. So it only leaves a request file in `state/`; systemd's
//! `rose-upgrade.path` sees the file and starts `rose-upgrade.service`, which runs
//! `rose upgrade --from-request` as root in its own unit and leaves the outcome in the
//! root-owned install directory for the agent to report.
//!
//! The request is untrusted: it names a release, never where to get it, and only a newer
//! one is installed.

use crate::manage::{
    self, DEFAULT_REPO, UpgradeArgs, detect_service_mode_from_unit, has_systemd, require_root,
    resolve_install_dir,
};
use rose_agent::{UpgradeOutcome, Upgrader};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const REQUEST_FILE: &str = "upgrade.request";
pub const OUTCOME_FILE: &str = "upgrade.outcome";
const PATH_UNIT: &str = "rose-upgrade.path";
const SERVICE_UNIT: &str = "rose-upgrade.service";
const UNIT_DIR: &str = "/etc/systemd/system";
const MAX_FILE: u64 = 4096;

/// A release version: `v1.2.3` or `v1.2.3-rc.1`, the `v` optional.
#[derive(Debug, PartialEq, Eq)]
struct Release {
    number: [u64; 3],
    pre: Option<String>,
}

impl Release {
    fn parse(tag: &str) -> Option<Self> {
        let tag = tag.strip_prefix('v').unwrap_or(tag);
        let (number, pre) = match tag.split_once('-') {
            Some((number, pre)) => (number, Some(pre)),
            None => (tag, None),
        };
        if pre.is_some_and(|p| {
            p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        }) {
            return None;
        }
        let mut parts = number.split('.');
        let mut next = || {
            let part = parts.next()?;
            (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                .then(|| part.parse().ok())?
        };
        let number = [next()?, next()?, next()?];
        parts.next().is_none().then(|| Self {
            number,
            pre: pre.map(str::to_owned),
        })
    }

    /// Whether `self` is a step back from `current`. Pre-releases of one version are not
    /// ordered among each other.
    fn is_older_than(&self, current: &Self) -> bool {
        self.number < current.number
            || (self.number == current.number && self.pre.is_some() && current.pre.is_none())
    }
}

fn check_id(id: &str) -> Result<(), String> {
    let ok = (1..=64).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then_some(()).ok_or_else(|| "invalid upgrade request id".to_owned())
}

/// Checks that `tag` is a release this host may move to from `current`.
fn check_version(tag: &str, current: &str) -> Result<(), String> {
    let target = Release::parse(tag).ok_or_else(|| "invalid release version".to_owned())?;
    // A development build has no version to compare with; any release will do.
    match Release::parse(current) {
        Some(now) if target.is_older_than(&now) => {
            Err(format!("{tag} is older than the installed {current}"))
        }
        _ => Ok(()),
    }
}

/// Reads a small regular file without following a link: the service account owns `state/`.
fn read_small(path: &Path) -> std::io::Result<String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut text = String::new();
    file.take(MAX_FILE).read_to_string(&mut text)?;
    Ok(text)
}

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

fn format_outcome(id: &str, result: &Result<(), String>) -> String {
    match result {
        Ok(()) => format!("{id}\nok\n"),
        Err(e) => {
            let e: String = e.chars().take(1000).collect();
            format!("{id}\nfailed\n{e}\n")
        }
    }
}

fn parse_outcome(text: &str) -> Option<UpgradeOutcome> {
    let mut parts = text.splitn(3, '\n');
    let id = parts.next()?.to_owned();
    let error = match parts.next()? {
        "ok" => None,
        "failed" => Some(parts.next().unwrap_or_default().trim().to_owned()),
        _ => return None,
    };
    Some(UpgradeOutcome { id, error })
}

/// Runs `systemctl` and returns its exit code.
fn systemctl(args: &[&str]) -> Option<i32> {
    Command::new("systemctl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?
        .code()
}

/// Checks that something will pick up a request.
fn check_watched() -> Result<(), String> {
    if !has_systemd() || !Path::new(UNIT_DIR).join(PATH_UNIT).exists() {
        return Err(format!(
            "{PATH_UNIT} is not installed on this host; run `sudo rose upgrade` there once"
        ));
    }
    // 3 means "not active". An unprivileged agent on a host without D-Bus cannot ask and
    // gets another code; then the installed unit has to do as an answer.
    if systemctl(&["is-active", "--quiet", PATH_UNIT]) == Some(3) {
        return Err(format!(
            "upgrades from the panel are switched off on this host; \
             `sudo systemctl enable --now {PATH_UNIT}` switches them on"
        ));
    }
    Ok(())
}

/// The agent's side: leaves requests and reads outcomes.
pub struct SystemdUpgrader {
    install_dir: PathBuf,
    current: &'static str,
}

impl SystemdUpgrader {
    pub fn new(current: &'static str) -> Self {
        Self {
            install_dir: resolve_install_dir(None),
            current,
        }
    }
}

impl Upgrader for SystemdUpgrader {
    fn request(&self, id: &str, version: &str) -> Result<(), String> {
        check_id(id)?;
        check_version(version, self.current)?;
        check_watched()?;
        let path = self.install_dir.join("state").join(REQUEST_FILE);
        write_atomic(&path, &format!("{id}\n{version}\n"))
            .map_err(|e| format!("failed to write '{}': {e}", path.display()))
    }

    fn outcome(&self) -> Option<UpgradeOutcome> {
        parse_outcome(&read_small(&self.install_dir.join(OUTCOME_FILE)).ok()?)
    }
}

/// `rose upgrade --from-request`: what `rose-upgrade.service` runs.
pub fn run_from_request(install_dir: Option<PathBuf>, current: &str) -> Result<(), String> {
    require_root("upgrade")?;
    let install_dir = resolve_install_dir(install_dir);
    let path = install_dir.join("state").join(REQUEST_FILE);
    let request = read_small(&path);
    // Remove it whatever it was: the path unit starts this again for as long as it exists.
    std::fs::remove_file(&path).map_err(|e| format!("failed to remove '{}': {e}", path.display()))?;
    let request = request.map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let mut lines = request.lines();
    let (id, version) = (lines.next().unwrap_or_default(), lines.next().unwrap_or_default());
    check_id(id)?;

    let result = check_version(version, current).and_then(|()| {
        manage::run_upgrade(
            UpgradeArgs {
                version: Some(version.to_owned()),
                repo: DEFAULT_REPO.to_owned(),
                install_dir: Some(install_dir.clone()),
                ..UpgradeArgs::default()
            },
            current,
        )
    });
    let path = install_dir.join(OUTCOME_FILE);
    write_atomic(&path, &format_outcome(id, &result))
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    result
}

fn unit_files(install_dir: &Path) -> [(&'static str, String); 2] {
    let dir = install_dir.display();
    [
        (
            SERVICE_UNIT,
            format!(
                "[Unit]\n\
                 Description=Rose upgrade requested by the panel\n\
                 After=network-online.target\n\
                 Wants=network-online.target\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 ExecStart={dir}/rose upgrade --from-request --dir {dir}\n\
                 TimeoutStartSec=8min\n\
                 PrivateTmp=true\n"
            ),
        ),
        (
            PATH_UNIT,
            format!(
                "[Unit]\n\
                 Description=Watch for Rose upgrades requested by the panel\n\
                 \n\
                 [Path]\n\
                 PathExists={dir}/state/{REQUEST_FILE}\n\
                 \n\
                 [Install]\n\
                 WantedBy=multi-user.target\n"
            ),
        ),
    ]
}

/// Installs and starts the units above if this host runs the agent as a systemd service.
/// Units an administrator has stopped or disabled stay that way.
pub fn enable(install_dir: &Path) -> Result<(), String> {
    let mode = std::fs::read_to_string(manage::SERVICE_FILE)
        .map(|unit| detect_service_mode_from_unit(&unit));
    if !has_systemd() || !matches!(mode, Ok("agent")) {
        return Ok(());
    }
    // The service runs this directory's binary as root.
    let meta = std::fs::metadata(install_dir)
        .map_err(|e| format!("failed to stat '{}': {e}", install_dir.display()))?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(format!(
            "'{}' must be owned by root and writable only by root",
            install_dir.display()
        ));
    }
    if install_dir.to_string_lossy().contains([' ', '%', '"', '\\', '\n']) {
        return Err(format!("unsupported install path '{}'", install_dir.display()));
    }
    let state_dir = install_dir.join("state");
    std::fs::create_dir_all(&state_dir)
        .map_err(|e| format!("failed to create '{}': {e}", state_dir.display()))?;

    let path_unit = Path::new(UNIT_DIR).join(PATH_UNIT);
    let is_new = !path_unit.exists();
    let mut changed = false;
    for (name, content) in unit_files(install_dir) {
        let file = Path::new(UNIT_DIR).join(name);
        if std::fs::read_to_string(&file).is_ok_and(|old| old == content) {
            continue;
        }
        write_atomic(&file, &content)
            .map_err(|e| format!("failed to write '{}': {e}", file.display()))?;
        changed = true;
    }
    if changed {
        systemctl(&["daemon-reload"]);
    }
    if is_new {
        if systemctl(&["enable", "--now", PATH_UNIT]) != Some(0) {
            // Not left behind, or the next attempt would take it for a disabled one.
            let _ = std::fs::remove_file(&path_unit);
            return Err(format!("failed to start {PATH_UNIT}"));
        }
        println!("[INFO] The panel can now upgrade this host ({PATH_UNIT}).");
    } else if changed {
        systemctl(&["try-restart", PATH_UNIT]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_releases_that_are_not_older() {
        for bad in ["", "v", "1.2", "1.2.3.4", "v1.2.x", "v1.2.3-", "v1.2.3-a/b", "../v1.2.3", "v+1.2.3", "v1.2.3\n"] {
            assert!(check_version(bad, "0.1.0").is_err(), "{bad:?}");
        }
        for (target, current, ok) in [
            ("v0.1.10", "0.1.9", true),
            ("v0.1.9", "0.1.9", true),
            ("v0.1.8", "0.1.9", false),
            ("v0.2.0-rc.1", "0.1.9", true),
            ("v0.2.0-rc.1", "0.2.0", false),
            ("v0.2.0", "0.2.0-rc.1", true),
            ("v0.0.1", "dev-abc1234", true),
        ] {
            assert_eq!(check_version(target, current).is_ok(), ok, "{current} -> {target}");
        }
        assert!(check_id("aZ_-9").is_ok());
        assert!(check_id("").is_err());
        assert!(check_id("a b").is_err());
    }

    #[test]
    fn outcomes_survive_the_file() {
        for result in [Ok(()), Err("download failed:\nHTTP 404".to_owned())] {
            let read = parse_outcome(&format_outcome("id-1", &result)).unwrap();
            assert_eq!(read.id, "id-1");
            assert_eq!(read.error, result.err());
        }
        assert_eq!(parse_outcome(""), None);
        assert_eq!(parse_outcome("id"), None);
    }

    #[test]
    fn never_reads_through_a_link() {
        let dir = std::env::temp_dir().join(format!("rose-request-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (file, link) = (dir.join("file"), dir.join("link"));
        write_atomic(&file, "x").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(read_small(&file).unwrap(), "x");
        assert!(read_small(&link).is_err());
        assert!(read_small(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
