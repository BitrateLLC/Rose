//! Self-management subcommands (`rose upgrade` and `rose uninstall`).

#[cfg(any(unix, test))]
use std::path::Path;
use std::path::PathBuf;

pub const DEFAULT_REPO: &str = "BitrateLLC/Rose";
#[cfg(unix)]
const DEFAULT_INSTALL_DIR: &str = "/usr/local/bin/Rose";
#[cfg(unix)]
const SYMLINK_PATH: &str = "/usr/local/bin/rose";
#[cfg(unix)]
const SERVICE_NAME: &str = "rose";
#[cfg(unix)]
pub const SERVICE_FILE: &str = "/etc/systemd/system/rose.service";
#[cfg(unix)]
/// Units that let the panel upgrade this host; see `remote_upgrade.rs`.
const REMOTE_UPGRADE_UNITS: &[&str] = &["rose-upgrade.path", "rose-upgrade.service"];

/// The Ed25519 key official releases are signed with (64 hex digits), built in from the
/// repository variable of that name. A build without one can only check hashes, which
/// whoever replaces a release's files can replace as well.
#[cfg(unix)]
const RELEASE_PUBLIC_KEY: Option<&str> = option_env!("ROSE_RELEASE_PUBLIC_KEY");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeArgs {
    pub version: Option<String>,
    pub repo: String,
    pub edition: Option<String>,
    pub install_dir: Option<PathBuf>,
    pub force: bool,
}

impl Default for UpgradeArgs {
    fn default() -> Self {
        Self {
            version: None,
            repo: DEFAULT_REPO.to_owned(),
            edition: None,
            install_dir: None,
            force: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UninstallArgs {
    pub install_dir: Option<PathBuf>,
}

#[cfg(any(unix, test))]
/// Lexically normalizes a Unix-style absolute path (collapsing `.` and `..` without needing
/// the path to exist yet). Returns `None` for relative paths.
fn normalize_abs_path(dir: &Path) -> Option<String> {
    let raw = dir.to_string_lossy();
    if !raw.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

#[cfg(any(unix, test))]
fn is_forbidden_norm_path(norm: &str) -> bool {
    const FORBIDDEN: &[&str] = &[
        "",
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/srv",
        "/sys",
        "/tmp",
        "/usr",
        "/usr/bin",
        "/usr/local",
        "/usr/local/bin",
        "/var",
        "/var/lib",
    ];
    if FORBIDDEN.contains(&norm) {
        return true;
    }
    // Also reject top-level user home directories like `/home/alice`.
    if let Some(rest) = norm.strip_prefix("/home/")
        && !rest.contains('/')
    {
        return true;
    }
    false
}

#[cfg(any(unix, test))]
/// Checks whether a directory path is safe to purge during `rose uninstall`.
///
/// Rejects relative paths, `.` / `..` traversals into system roots, symlinks resolving to
/// system directories, and top-level user home directories.
pub fn is_safe_purge_dir(dir: &Path) -> bool {
    let Some(lex_norm) = normalize_abs_path(dir) else {
        return false;
    };
    if is_forbidden_norm_path(&lex_norm) {
        return false;
    }
    if let Ok(canon) = std::fs::canonicalize(dir) {
        let Some(canon_norm) = normalize_abs_path(&canon) else {
            return false;
        };
        if is_forbidden_norm_path(&canon_norm) {
            return false;
        }
    }
    true
}

#[cfg(any(unix, test))]
/// Known files created or managed by Rose inside its installation directory.
const KNOWN_ROSE_FILES: &[&str] = &[
    "rose",
    "rose.new",
    "rose.backup",
    "rose.rollback",
    "config.json",
    "config.example.json",
    "agent.json",
    "agent.example.json",
    "snapshot.json",
    "snapshot.json.tmp",
    "upgrade.outcome",
    "upgrade.outcome.tmp",
    "rose.service",
    "README.md",
    "LICENSE",
];

#[cfg(any(unix, test))]
fn is_known_rose_file(name: &str) -> bool {
    KNOWN_ROSE_FILES.contains(&name)
}

#[cfg(any(unix, test))]
/// Removes only known Rose files inside `dir`, and removes `dir` itself ONLY if it becomes
/// completely empty. This makes catastrophic deletion of unrelated user files impossible even
/// if `rose uninstall` is invoked from a non-dedicated working directory.
pub fn remove_rose_install_files(dir: &Path) -> Result<(Vec<String>, bool), String> {
    let mut removed = Vec::new();
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read '{}': {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to inspect entry in '{}': {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
        if (meta.is_file() || meta.file_type().is_symlink()) && is_known_rose_file(&name) {
            std::fs::remove_file(&path)
                .map_err(|e| format!("failed to remove '{}': {e}", path.display()))?;
            removed.push(name);
        } else if meta.is_dir() && name == "state" {
            for state_file in [
                "snapshot.json",
                "snapshot.json.tmp",
                "upgrade.request",
                "upgrade.request.tmp",
            ] {
                let sp = path.join(state_file);
                if let Ok(sm) = std::fs::symlink_metadata(&sp)
                    && (sm.is_file() || sm.file_type().is_symlink())
                {
                    std::fs::remove_file(&sp)
                        .map_err(|e| format!("failed to remove '{}': {e}", sp.display()))?;
                    removed.push(format!("state/{state_file}"));
                }
            }
            if std::fs::read_dir(&path)
                .map(|mut it| it.next().is_none())
                .unwrap_or(false)
                && std::fs::remove_dir(&path).is_ok()
            {
                removed.push("state".to_owned());
            }
        }
    }
    let dir_removed = if std::fs::read_dir(dir)
        .map(|mut it| it.next().is_none())
        .unwrap_or(false)
    {
        std::fs::remove_dir(dir).is_ok()
    } else {
        false
    };
    Ok((removed, dir_removed))
}

#[cfg(any(unix, test))]
/// Detects whether a systemd unit runs Rose in `agent` mode (`rose run -m agent`).
pub fn detect_service_mode_from_unit(unit_content: &str) -> &'static str {
    for line in unit_content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("ExecStart=") {
            continue;
        }
        let tokens: Vec<&str> = trimmed["ExecStart=".len()..].split_whitespace().collect();
        for (i, tok) in tokens.iter().enumerate() {
            if (*tok == "-m" || *tok == "--mode")
                && tokens.get(i + 1).is_some_and(|v| v.eq_ignore_ascii_case("agent"))
            {
                return "agent";
            }
            if let Some(v) = tok
                .strip_prefix("--mode=")
                .or_else(|| tok.strip_prefix("-m="))
                && v.eq_ignore_ascii_case("agent")
            {
                return "agent";
            }
        }
    }
    "standalone"
}

#[cfg(any(unix, test))]
/// Extracts a release tag from a GitHub `/releases/tag/<tag>` redirect URL.
pub fn extract_tag_from_redirect_url(url: &str) -> Option<String> {
    let (_, after) = url.split_once("/releases/tag/")?;
    let tag = after.split(['?', '#', '/']).next()?.trim();
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_owned())
    }
}

#[cfg(any(unix, test))]
/// Extracts `tag_name` from a GitHub `/releases/latest` JSON payload.
pub fn extract_tag_from_api_json(raw: &str) -> Option<String> {
    let val = crate::json::parse(raw).ok()?;
    let tag = val.as_object()?.get("tag_name")?.as_str()?.trim();
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_owned())
    }
}

#[cfg(any(unix, test))]
/// Extracts the expected SHA-256 hex digest for `archive_name` from a `SHA256SUMS.txt` file.
pub fn parse_sha256_entry(sums_content: &str, archive_name: &str) -> Option<String> {
    for line in sums_content.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?;
        let normalized = name.strip_prefix('*').unwrap_or(name);
        if normalized == archive_name && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

#[cfg(any(unix, test))]
/// Checks `signature` over the checksum file `sums` against `public_key` (64 hex digits).
fn verify_release_signature(
    public_key: &str,
    sums: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let public_key = public_key.trim();
    let mut key = [0u8; 32];
    if public_key.len() != 64 || !public_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the release key built into this binary is not 64 hex digits".to_owned());
    }
    for (byte, pair) in key.iter_mut().zip(public_key.as_bytes().chunks(2)) {
        *byte = std::str::from_utf8(pair)
            .ok()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .ok_or("the release key built into this binary is invalid")?;
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(&key)
        .map_err(|e| format!("the release key built into this binary is invalid: {e}"))?;
    let signature = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|_| "the release signature is malformed".to_owned())?;
    key.verify_strict(sums, &signature)
        .map_err(|_| "the release signature does not match its checksum file".to_owned())
}

#[cfg(not(unix))]
pub fn run_upgrade(_args: UpgradeArgs, _current_version: &str) -> Result<(), String> {
    Err("`rose upgrade` is only supported on Linux/Unix systems.".to_owned())
}

#[cfg(not(unix))]
pub fn run_uninstall(_args: UninstallArgs) -> Result<(), String> {
    Err("`rose uninstall` is only supported on Linux/Unix systems.".to_owned())
}

#[cfg(unix)]
struct TempDirGuard(PathBuf);

#[cfg(unix)]
impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{ts}", std::process::id()));
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create temp dir '{}': {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(unix)]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
pub fn require_root(action: &str) -> Result<(), String> {
    // SAFETY: `geteuid` is always safe to call on Unix.
    if unsafe { libc::geteuid() } != 0 {
        return Err(format!(
            "`rose {action}` requires root privileges; please run with `sudo rose {action}`."
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn command_exists(cmd: &str) -> bool {
    std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {cmd} >/dev/null 2>&1"))
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(unix)]
pub fn has_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir() && command_exists("systemctl")
}

#[cfg(unix)]
pub fn resolve_install_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(d) = explicit {
        return d;
    }
    if let Ok(exe) = std::env::current_exe() {
        let canonical = std::fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(parent) = canonical.parent()
            && is_safe_purge_dir(parent)
        {
            return parent.to_path_buf();
        }
    }
    PathBuf::from(DEFAULT_INSTALL_DIR)
}

#[cfg(unix)]
fn http_download(url: &str, out_path: &Path) -> Result<(), String> {
    let status = if command_exists("curl") {
        std::process::Command::new("curl")
            .args(["-fsSL", "--retry", "3", "--retry-delay", "1", "-o"])
            .arg(out_path)
            .arg(url)
            .status()
            .map_err(|e| format!("failed to run curl: {e}"))?
    } else if command_exists("wget") {
        std::process::Command::new("wget")
            .arg("-qO")
            .arg(out_path)
            .arg(url)
            .status()
            .map_err(|e| format!("failed to run wget: {e}"))?
    } else {
        return Err("neither 'curl' nor 'wget' is installed on this host".to_owned());
    };
    if status.success() {
        Ok(())
    } else {
        Err(format!("download failed for {url} (exit status: {status})"))
    }
}

#[cfg(unix)]
fn resolve_latest_tag(repo: &str, tmp_dir: &Path) -> Result<String, String> {
    // 1. Prefer redirect URL on /releases/latest (avoids GitHub API rate limits)
    if command_exists("curl") {
        let out = std::process::Command::new("curl")
            .args([
                "-fsSL",
                "-o",
                "/dev/null",
                "-w",
                "%{url_effective}",
                &format!("https://github.com/{repo}/releases/latest"),
            ])
            .output();
        if let Ok(o) = out
            && o.status.success()
        {
            let eff = String::from_utf8_lossy(&o.stdout);
            if let Some(tag) = extract_tag_from_redirect_url(eff.trim()) {
                return Ok(tag);
            }
        }
    }

    // 2. Fallback to GitHub Releases API
    let api_file = tmp_dir.join("latest.json");
    http_download(
        &format!("https://api.github.com/repos/{repo}/releases/latest"),
        &api_file,
    )?;
    let raw = std::fs::read_to_string(&api_file)
        .map_err(|e| format!("failed to read release metadata: {e}"))?;
    extract_tag_from_api_json(&raw).ok_or_else(|| {
        format!("failed to determine latest release tag for {repo}; pass `--version vX.Y.Z`")
    })
}

#[cfg(any(unix, test))]
fn compute_file_sha256(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("failed to open '{}' for SHA256: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read '{}' for SHA256: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

#[cfg(unix)]
fn find_file_recursive(dir: &Path, target_name: &str, max_depth: usize) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().is_some_and(|n| n == target_name) {
            return Some(p);
        }
        if max_depth > 0 && p.is_dir()
            && let Some(found) = find_file_recursive(&p, target_name, max_depth - 1)
        {
            return Some(found);
        }
    }
    None
}

#[cfg(unix)]
fn ensure_symlink(bin_path: &Path) {
    let link = Path::new(SYMLINK_PATH);
    if link == bin_path {
        return;
    }
    if let Ok(meta) = std::fs::symlink_metadata(link) {
        if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(link);
        } else {
            return;
        }
    }
    if let Some(parent) = link.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::os::unix::fs::symlink(bin_path, link);
}

#[cfg(unix)]
fn apply_owner(path: &Path, uid_gid: Option<(u32, u32)>) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if let Some((uid, gid)) = uid_gid
        && let Ok(c_path) = CString::new(path.as_os_str().as_bytes())
    {
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        let _ = unsafe { libc::chown(c_path.as_ptr(), uid, gid) };
    }
}

#[cfg(unix)]
fn rollback_upgrade(
    backup_path: &Path,
    bin_path: &Path,
    install_dir: &Path,
    uid_gid: Option<(u32, u32)>,
    restart_service: bool,
) {
    use std::os::unix::fs::PermissionsExt;
    if !backup_path.exists() {
        return;
    }
    eprintln!("[WARN] Rolling back to previous rose binary...");
    let rb = install_dir.join("rose.rollback");
    if std::fs::copy(backup_path, &rb).is_ok() {
        let _ = std::fs::set_permissions(&rb, std::fs::Permissions::from_mode(0o755));
        apply_owner(&rb, uid_gid);
        if std::fs::rename(&rb, bin_path).is_ok() && restart_service && has_systemd() {
            let _ = std::process::Command::new("systemctl")
                .args(["restart", SERVICE_NAME])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

#[cfg(unix)]
pub fn run_upgrade(args: UpgradeArgs, current_version: &str) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    require_root("upgrade")?;

    let pkg_arch = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        (os, arch) => {
            return Err(format!(
                "unsupported platform {os}/{arch}; official releases support linux/x86_64 and linux/aarch64"
            ));
        }
    };

    if !command_exists("tar") {
        return Err("'tar' is required for `rose upgrade` but was not found".to_owned());
    }

    let install_dir = resolve_install_dir(args.install_dir);
    let bin_path = install_dir.join("rose");

    let current_edition = if cfg!(feature = "agent") {
        "full"
    } else {
        "standalone"
    };
    let explicit_edition = args.edition.is_some();
    let edition = match args.edition.as_deref() {
        Some("full") => "full",
        Some("standalone") => "standalone",
        Some(other) => {
            return Err(format!(
                "invalid edition '{other}': expected 'full' or 'standalone'"
            ));
        }
        None => current_edition,
    };

    let tmp = TempDirGuard::new("rose-upgrade")?;
    let target_tag = match args.version {
        Some(v) => v,
        None => {
            println!("[INFO] Checking latest release for {}...", args.repo);
            resolve_latest_tag(&args.repo, tmp.path())?
        }
    };

    let norm_current = current_version.trim_start_matches('v');
    let current_tag = format!("v{norm_current}");
    if !args.force
        && edition == current_edition
        && (target_tag == current_tag || target_tag == norm_current)
    {
        println!(
            "[INFO] rose is already up to date ({current_tag}, edition: {current_edition}). Pass `--force` to reinstall."
        );
        enable_remote_upgrade(&install_dir);
        return Ok(());
    }

    let base_url = format!(
        "https://github.com/{}/releases/download/{}",
        args.repo, target_tag
    );
    let mut archive_name = if edition == "standalone" {
        format!("rose-standalone-{target_tag}-{pkg_arch}.tar.gz")
    } else {
        format!("rose-{target_tag}-{pkg_arch}.tar.gz")
    };
    let mut archive_path = tmp.path().join(&archive_name);

    println!("[INFO] Downloading {base_url}/{archive_name}...");
    if let Err(first_err) = http_download(&format!("{base_url}/{archive_name}"), &archive_path) {
        if edition == "standalone" && !explicit_edition {
            eprintln!("[WARN] {archive_name} not found; falling back to full edition...");
            archive_name = format!("rose-{target_tag}-{pkg_arch}.tar.gz");
            archive_path = tmp.path().join(&archive_name);
            http_download(&format!("{base_url}/{archive_name}"), &archive_path)?;
        } else {
            return Err(first_err);
        }
    }

    // Verify SHA-256 checksum (fail closed if checksum manifest is missing/unreachable).
    let release_key = RELEASE_PUBLIC_KEY.filter(|key| !key.trim().is_empty());
    let sums_path = tmp.path().join("SHA256SUMS.txt");
    let sums_ok = http_download(&format!("{base_url}/SHA256SUMS.txt"), &sums_path).is_ok()
        || (release_key.is_none()
            && http_download(&format!("{base_url}/{archive_name}.sha256"), &sums_path).is_ok());
    if !sums_ok {
        return Err(format!(
            "failed to download SHA256 checksum manifest for release {target_tag}; aborting upgrade"
        ));
    }
    let sums_raw = std::fs::read_to_string(&sums_path)
        .map_err(|e| format!("failed to read checksum file: {e}"))?;
    match release_key {
        Some(key) if args.repo == DEFAULT_REPO => {
            let sig_path = tmp.path().join("SHA256SUMS.txt.sig");
            http_download(&format!("{base_url}/SHA256SUMS.txt.sig"), &sig_path).map_err(|e| {
                format!("release {target_tag} has no signature; aborting upgrade ({e})")
            })?;
            let signature = std::fs::read(&sig_path)
                .map_err(|e| format!("failed to read the release signature: {e}"))?;
            verify_release_signature(key, sums_raw.as_bytes(), &signature)?;
            println!("[INFO] Release signature verified: {target_tag}");
        }
        Some(_) => eprintln!(
            "[WARN] {} is not the official repository; its release signature is not checked",
            args.repo
        ),
        None => {}
    }
    let expected = parse_sha256_entry(&sums_raw, &archive_name)
        .ok_or_else(|| format!("checksum entry for '{archive_name}' not found"))?;
    let actual = compute_file_sha256(&archive_path)?;
    if actual != expected {
        return Err(format!(
            "SHA256 mismatch for {archive_name}: expected {expected}, got {actual}"
        ));
    }
    println!("[INFO] SHA256 verified: {archive_name}");

    // Extract archive
    let extract_dir = tmp.path().join("extract");
    std::fs::create_dir_all(&extract_dir)
        .map_err(|e| format!("failed to create extract dir: {e}"))?;
    let tar_status = std::process::Command::new("tar")
        .arg("-xzf")
        .arg(&archive_path)
        .arg("-C")
        .arg(&extract_dir)
        .status()
        .map_err(|e| format!("failed to execute tar: {e}"))?;
    if !tar_status.success() {
        return Err(format!("tar extraction failed ({tar_status})"));
    }

    let extracted_bin = find_file_recursive(&extract_dir, "rose", 3)
        .ok_or_else(|| "could not locate 'rose' binary inside release archive".to_owned())?;

    std::fs::create_dir_all(&install_dir)
        .map_err(|e| format!("failed to create '{}': {e}", install_dir.display()))?;

    // Capture original install_dir ownership so we can harden it to root:root (0755)
    // and migrate legacy non-root agent snapshots into a dedicated writable `state/` dir.
    let orig_dir_owner = std::fs::metadata(&install_dir)
        .ok()
        .map(|m| (m.uid(), m.gid()));

    // Always keep the installed executable owned by root:root (0755) so a non-root
    // service account can never replace the binary that root-run admin commands invoke.
    let bin_owner = Some((0u32, 0u32));

    // Stage the new binary and run pre-flight `check` BEFORE overwriting `bin_path`!
    let staging_path = install_dir.join("rose.new");
    std::fs::copy(&extracted_bin, &staging_path)
        .map_err(|e| format!("failed to stage new binary: {e}"))?;
    std::fs::set_permissions(&staging_path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("failed to chmod staged binary: {e}"))?;
    apply_owner(&staging_path, bin_owner);

    let service_mode = std::fs::read_to_string(SERVICE_FILE)
        .ok()
        .map(|s| detect_service_mode_from_unit(&s));
    let config_file = install_dir.join("config.json");
    let agent_file = install_dir.join("agent.json");

    let check_target = match service_mode {
        Some("agent") if agent_file.exists() => Some(("agent", agent_file.as_path())),
        Some("standalone") if config_file.exists() => Some(("standalone", config_file.as_path())),
        _ if agent_file.exists() && !config_file.exists() => Some(("agent", agent_file.as_path())),
        _ if config_file.exists() => Some(("standalone", config_file.as_path())),
        _ => None,
    };

    // Always verify the staged binary can execute (`--version`) and passes config check BEFORE rename!
    let ver_res = std::process::Command::new(&staging_path)
        .arg("--version")
        .output();
    let ver_out = match ver_res {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        Ok(o) => {
            let _ = std::fs::remove_file(&staging_path);
            return Err(format!(
                "staged binary failed `--version` ({}); existing binary untouched",
                o.status
            ));
        }
        Err(e) => {
            let _ = std::fs::remove_file(&staging_path);
            return Err(format!(
                "staged binary failed to execute ({e}); existing binary untouched"
            ));
        }
    };

    if let Some((mode, cfg_path)) = check_target {
        let check_res = std::process::Command::new(&staging_path)
            .args(["check", "-m", mode, "-c"])
            .arg(cfg_path)
            .output();
        match check_res {
            Ok(o) if o.status.success() => {
                println!("[INFO] Configuration validated ({mode}).");
            }
            Ok(o) => {
                let _ = std::fs::remove_file(&staging_path);
                let detail = String::from_utf8_lossy(&o.stderr).trim().to_owned();
                let suffix = if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                };
                return Err(format!(
                    "staged binary failed `rose check -m {mode} -c {}` ({}){suffix}; existing binary untouched",
                    cfg_path.display(),
                    o.status
                ));
            }
            Err(e) => {
                let _ = std::fs::remove_file(&staging_path);
                return Err(format!(
                    "failed to run `rose check` on staged binary ({e}); existing binary untouched"
                ));
            }
        }
    }

    // Back up existing binary (and agent.json if migrated) so we can roll back if restart fails.
    let backup_path = tmp.path().join("rose.backup");
    let had_backup = if bin_path.exists() {
        std::fs::copy(&bin_path, &backup_path)
            .map_err(|e| format!("failed to backup existing binary: {e}"))?;
        true
    } else {
        false
    };

    // Harden legacy non-root `install_dir` to root:root (0755) so the service account cannot
    // delete/replace `/usr/local/bin/Rose/rose`, migrating legacy agent snapshots to `state/`.
    let agent_backup_path = tmp.path().join("agent.json.backup");
    let mut agent_migrated = false;
    let mut legacy_snapshot_copied = false;
    let legacy_snapshot = install_dir.join("snapshot.json");
    if let Some((orig_uid, orig_gid)) = orig_dir_owner
        && (orig_uid != 0 || orig_gid != 0)
    {
        if agent_file.exists() {
            let state_dir = install_dir.join("state");
            let new_snapshot = state_dir.join("snapshot.json");
            if std::fs::create_dir_all(&state_dir).is_ok() {
                let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o750));
                apply_owner(&state_dir, Some((orig_uid, orig_gid)));
                if legacy_snapshot.exists() && !new_snapshot.exists()
                    && std::fs::copy(&legacy_snapshot, &new_snapshot).is_ok()
                {
                    let _ = std::fs::set_permissions(
                        &new_snapshot,
                        std::fs::Permissions::from_mode(0o600),
                    );
                    apply_owner(&new_snapshot, Some((orig_uid, orig_gid)));
                    legacy_snapshot_copied = true;
                }
                if let Ok(raw_agent) = std::fs::read_to_string(&agent_file) {
                    let old_pat = format!("\"{}\"", legacy_snapshot.display());
                    let new_pat = format!("\"{}\"", new_snapshot.display());
                    if raw_agent.contains(&old_pat) {
                        let _ = std::fs::copy(&agent_file, &agent_backup_path);
                        let updated = raw_agent.replace(&old_pat, &new_pat);
                        let tmp_agent = install_dir.join("agent.json.new");
                        if std::fs::write(&tmp_agent, updated).is_ok() {
                            let _ = std::fs::set_permissions(
                                &tmp_agent,
                                std::fs::Permissions::from_mode(0o640),
                            );
                            apply_owner(&tmp_agent, Some((0, orig_gid)));
                            if std::fs::rename(&tmp_agent, &agent_file).is_ok() {
                                agent_migrated = true;
                            }
                        }
                    }
                }
            }
        }
        apply_owner(&install_dir, bin_owner);
        let _ = std::fs::set_permissions(&install_dir, std::fs::Permissions::from_mode(0o755));
        println!(
            "[INFO] Hardened directory ownership to root:root (0755): {}",
            install_dir.display()
        );
    }

    std::fs::rename(&staging_path, &bin_path)
        .map_err(|e| format!("failed to replace '{}': {e}", bin_path.display()))?;
    ensure_symlink(&bin_path);
    println!("[INFO] Upgraded binary: {} ({ver_out})", bin_path.display());

    if has_systemd() && Path::new(SERVICE_FILE).exists() {
        let was_active = std::process::Command::new("systemctl")
            .args(["is-active", "--quiet", SERVICE_NAME])
            .status()
            .is_ok_and(|s| s.success());
        if was_active {
            println!("[INFO] Restarting systemd service '{SERVICE_NAME}'...");
            let restart_ok = std::process::Command::new("systemctl")
                .args(["restart", SERVICE_NAME])
                .status()
                .is_ok_and(|s| s.success());
            // Long enough to catch a binary that starts and then crashes: systemd waits 3 s
            // before it starts the service again.
            let stayed_active = restart_ok
                && (0..5).all(|_| {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    std::process::Command::new("systemctl")
                        .args(["is-active", "--quiet", SERVICE_NAME])
                        .status()
                        .is_ok_and(|s| s.success())
                });
            if !stayed_active {
                if agent_migrated && agent_backup_path.exists() {
                    let _ = std::fs::copy(&agent_backup_path, &agent_file);
                }
                if orig_dir_owner.is_some_and(|(u, g)| u != 0 || g != 0) {
                    apply_owner(&install_dir, orig_dir_owner);
                }
                if had_backup {
                    rollback_upgrade(&backup_path, &bin_path, &install_dir, bin_owner, true);
                }
                return Err(format!(
                    "service '{SERVICE_NAME}' failed to stay active after upgrade; rolled back to previous binary"
                ));
            }
            println!("[INFO] Service '{SERVICE_NAME}' restarted and active.");
        }
    }

    if legacy_snapshot_copied {
        let _ = std::fs::remove_file(&legacy_snapshot);
        let _ = std::fs::remove_file(install_dir.join("snapshot.json.tmp"));
    }

    enable_remote_upgrade(&install_dir);
    println!("[INFO] Rose upgrade complete!");
    Ok(())
}

/// Lets the panel upgrade this host from now on, if it runs the agent. Not worth failing
/// an upgrade over.
#[cfg(unix)]
fn enable_remote_upgrade(install_dir: &Path) {
    #[cfg(feature = "agent")]
    if let Err(e) = crate::remote_upgrade::enable(install_dir) {
        eprintln!("[WARN] The panel cannot upgrade this host: {e}");
    }
    #[cfg(not(feature = "agent"))]
    let _ = install_dir;
}

#[cfg(unix)]
pub fn run_uninstall(args: UninstallArgs) -> Result<(), String> {
    require_root("uninstall")?;

    let install_dir = match args.install_dir {
        Some(d) => {
            if !is_safe_purge_dir(&d) {
                return Err(format!(
                    "refusing to uninstall from unsafe or relative directory '{}'",
                    d.display()
                ));
            }
            d
        }
        None => {
            let candidate = resolve_install_dir(None);
            if is_safe_purge_dir(&candidate) {
                candidate
            } else {
                PathBuf::from(DEFAULT_INSTALL_DIR)
            }
        }
    };

    println!("[INFO] Uninstalling Rose from {}...", install_dir.display());

    // 1. Stop and disable systemd service + remove unit file
    if has_systemd() {
        let _ = std::process::Command::new("systemctl")
            .args(["stop", SERVICE_NAME])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let _ = std::process::Command::new("systemctl")
            .args(["disable", SERVICE_NAME])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    let svc = Path::new(SERVICE_FILE);
    if svc.exists() {
        std::fs::remove_file(svc)
            .map_err(|e| format!("failed to remove '{SERVICE_FILE}': {e}"))?;
        println!("[INFO] Removed {SERVICE_FILE}");
    }
    for unit in REMOTE_UPGRADE_UNITS {
        let file = Path::new("/etc/systemd/system").join(unit);
        if !file.exists() {
            continue;
        }
        if has_systemd() {
            let _ = std::process::Command::new("systemctl")
                .args(["disable", "--now", unit])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        std::fs::remove_file(&file)
            .map_err(|e| format!("failed to remove '{}': {e}", file.display()))?;
        println!("[INFO] Removed {}", file.display());
    }

    if has_systemd() {
        let _ = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let _ = std::process::Command::new("systemctl")
            .args(["reset-failed", SERVICE_NAME])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    // 2. Remove PATH symlink `/usr/local/bin/rose`
    let link = Path::new(SYMLINK_PATH);
    if let Ok(meta) = std::fs::symlink_metadata(link)
        && (meta.file_type().is_symlink() || link == install_dir.join("rose"))
    {
        std::fs::remove_file(link)
            .map_err(|e| format!("failed to remove '{SYMLINK_PATH}': {e}"))?;
        println!("[INFO] Removed {SYMLINK_PATH}");
    }

    // 3. Remove ONLY known Rose files inside `install_dir`, and remove `install_dir`
    //    only once it is completely empty (never blindly `rm -rf` arbitrary user files!).
    if install_dir.exists() {
        let (removed, dir_removed) = remove_rose_install_files(&install_dir)?;
        for f in &removed {
            println!("[INFO] Removed {}/{}", install_dir.display(), f);
        }
        if dir_removed {
            println!("[INFO] Removed directory {}", install_dir.display());
        } else {
            eprintln!(
                "[WARN] Kept non-empty directory '{}' because it contains non-Rose files.",
                install_dir.display()
            );
        }
    }

    println!("[INFO] Rose has been completely uninstalled.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_safe_purge_directories() {
        assert!(is_safe_purge_dir(Path::new("/usr/local/bin/Rose")));
        assert!(is_safe_purge_dir(Path::new("/opt/rose")));
        assert!(is_safe_purge_dir(Path::new("/home/alex/Rose")));
        assert!(!is_safe_purge_dir(Path::new("/")));
        assert!(!is_safe_purge_dir(Path::new("/usr/local/bin")));
        assert!(!is_safe_purge_dir(Path::new("/usr/local/bin/")));
        assert!(!is_safe_purge_dir(Path::new("/etc")));
        assert!(!is_safe_purge_dir(Path::new("/etc/.")));
        assert!(!is_safe_purge_dir(Path::new("/usr/local/bin/../bin")));
        assert!(!is_safe_purge_dir(Path::new("/etc/foo/..")));
        assert!(!is_safe_purge_dir(Path::new("/home")));
        assert!(!is_safe_purge_dir(Path::new("/home/alex")));
        assert!(!is_safe_purge_dir(Path::new(".")));
        assert!(!is_safe_purge_dir(Path::new("relative/Rose")));
    }

    #[test]
    fn remove_rose_install_files_never_deletes_unrelated_user_files() {
        let base = std::env::temp_dir().join(format!("rose-uninstall-test-{}", std::process::id()));
        let pure_dir = base.join("pure-rose");
        let mixed_dir = base.join("mixed-work");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&pure_dir).unwrap();
        std::fs::create_dir_all(&mixed_dir).unwrap();

        // 1. Dedicated Rose directory: all known files + directory itself removed cleanly.
        for f in ["rose", "config.json", "agent.json", "snapshot.json"] {
            std::fs::write(pure_dir.join(f), b"x").unwrap();
        }
        let (removed, dir_removed) = remove_rose_install_files(&pure_dir).unwrap();
        assert_eq!(removed.len(), 4);
        assert!(dir_removed);
        assert!(!pure_dir.exists());

        // 2. Mixed directory: only known Rose files removed; user's files & directory preserved!
        std::fs::write(mixed_dir.join("rose"), b"bin").unwrap();
        std::fs::write(mixed_dir.join("my-important-work.txt"), b"keep-me").unwrap();
        let (removed2, dir_removed2) = remove_rose_install_files(&mixed_dir).unwrap();
        assert_eq!(removed2, vec!["rose".to_owned()]);
        assert!(!dir_removed2);
        assert!(mixed_dir.join("my-important-work.txt").exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn detects_service_mode_strictly_from_rose_run_flag() {
        let agent_unit = "[Service]\nExecStart=/usr/local/bin/Rose/rose run -m agent -c /usr/local/bin/Rose/agent.json\n";
        assert_eq!(detect_service_mode_from_unit(agent_unit), "agent");

        let agent_eq = "[Service]\nExecStart=/usr/local/bin/Rose/rose run --mode=agent -c /usr/local/bin/Rose/agent.json\n";
        assert_eq!(detect_service_mode_from_unit(agent_eq), "agent");

        let standalone_unit = "[Service]\nExecStart=/usr/local/bin/Rose/rose run -m standalone -c /usr/local/bin/Rose/config.json\n";
        assert_eq!(detect_service_mode_from_unit(standalone_unit), "standalone");
    }

    #[test]
    fn parses_github_tags_and_sha256_sums() {
        assert_eq!(
            extract_tag_from_redirect_url("https://github.com/BitrateLLC/Rose/releases/tag/v0.2.0?foo=1"),
            Some("v0.2.0".to_owned())
        );
        assert_eq!(
            extract_tag_from_api_json(r#"{"tag_name":"v0.2.1","draft":false}"#),
            Some("v0.2.1".to_owned())
        );
        let sums = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  rose-v0.2.0-linux-amd64.tar.gz\n\
                    fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *rose-standalone-v0.2.0-linux-arm64.tar.gz\n";
        assert_eq!(
            parse_sha256_entry(sums, "rose-v0.2.0-linux-amd64.tar.gz"),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned())
        );
        assert_eq!(
            parse_sha256_entry(sums, "rose-standalone-v0.2.0-linux-arm64.tar.gz"),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_owned())
        );
        assert_eq!(parse_sha256_entry(sums, "missing.tar.gz"), None);

        let fpath = std::env::temp_dir().join(format!("rose-sha256-test-{}.bin", std::process::id()));
        std::fs::write(&fpath, b"abc").unwrap();
        let digest = compute_file_sha256(&fpath).unwrap();
        let _ = std::fs::remove_file(&fpath);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// Made with the `openssl` commands the release workflow and the README use.
    #[test]
    fn release_signatures_cover_the_whole_checksum_file() {
        let key = "25c5c5ae80913d2c504b94a228e5022c318a9b016eca2a9d53eb9b037676e442";
        let sums = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  rose-v0.2.0-linux-amd64.tar.gz\n";
        let signature: Vec<u8> = "38aa4111eea716eb56cddf6bdc52d3f2703aaaf3bc6907ccb135e9ecb1e3fc40d0348906a756428531e77bf6a30ea61519281caafbb6eb85fce82d67975f6c0d"
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
        assert_eq!(verify_release_signature(key, sums, &signature), Ok(()));

        let mut other = sums.to_vec();
        other[0] = b'1';
        assert!(verify_release_signature(key, &other, &signature).is_err());
        let mut forged = signature.clone();
        forged[0] ^= 1;
        assert!(verify_release_signature(key, sums, &forged).is_err());
        assert!(verify_release_signature(key, sums, &signature[..63]).is_err());
        assert!(verify_release_signature(key, sums, b"").is_err());
        assert!(verify_release_signature("", sums, &signature).is_err());
        assert!(verify_release_signature(&"0".repeat(64), sums, &signature).is_err());
    }
}
