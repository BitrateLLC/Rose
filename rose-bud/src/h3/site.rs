//! The web site of the HTTP/3 appearance: a directory of files read into memory once,
//! and what a GET or HEAD for a path is answered with.
//!
//! Nothing is read from disk while requests are served. A request path is looked up
//! in a table whose keys were made when the directory was read, so no path somebody
//! sends is ever given to the file system.

use crate::{Error, Result};
use bytes::Bytes;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The largest file a site may hold.
pub const MAX_SITE_FILE: u64 = 16 << 20;
/// The most all files of a site may come to.
pub const MAX_SITE_BYTES: u64 = 32 << 20;
/// The most files a site may hold.
pub const MAX_SITE_FILES: usize = 1024;
/// How deep below the site directory a file may be.
const MAX_SITE_DEPTH: usize = 16;

const NOT_FOUND_PAGE: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n\
    <center><h1>404 Not Found</h1></center>\r\n</body>\r\n</html>\r\n";
const NOT_ALLOWED_PAGE: &str = "<html>\r\n<head><title>405 Not Allowed</title></head>\r\n<body>\r\n\
    <center><h1>405 Not Allowed</h1></center>\r\n</body>\r\n</html>\r\n";
const MOVED_PAGE: &str = "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n\
    <center><h1>301 Moved Permanently</h1></center>\r\n</body>\r\n</html>\r\n";
const HTML: &str = "text/html; charset=utf-8";

/// What a request is answered with, before it is written as HTTP/3 or HTTP/1.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) content_type: &'static str,
    pub(crate) body: Bytes,
    /// The `location` of a redirect.
    pub(crate) location: Option<String>,
    /// Whether the response names the methods the server takes (`allow`).
    pub(crate) allow: bool,
}

impl Response {
    fn page(status: u16, page: &'static str) -> Self {
        Self {
            status,
            content_type: HTML,
            body: Bytes::from_static(page.as_bytes()),
            location: None,
            allow: false,
        }
    }

    /// The one answer to every request that is neither GET nor HEAD and did not
    /// authenticate, whatever its path and whatever came with it.
    pub(crate) fn method_not_allowed() -> Self {
        Self {
            allow: true,
            ..Self::page(405, NOT_ALLOWED_PAGE)
        }
    }

    /// The answer to an authentication the server could not hand on.
    pub(crate) fn unavailable() -> Self {
        Self {
            status: 503,
            content_type: HTML,
            body: Bytes::new(),
            location: None,
            allow: false,
        }
    }

    /// The fields of the response after the status, in the order they are sent.
    pub(crate) fn fields(&self, date: &str) -> Vec<(&'static str, String)> {
        let mut fields = vec![
            ("date", date.to_owned()),
            ("content-type", self.content_type.to_owned()),
            ("content-length", self.body.len().to_string()),
        ];
        if let Some(location) = &self.location {
            fields.push(("location", location.clone()));
        }
        if self.allow {
            fields.push(("allow", "GET, HEAD".to_owned()));
        }
        fields
    }
}

struct SiteFile {
    content_type: &'static str,
    body: Bytes,
}

/// A directory of files, held in memory.
pub(crate) struct StaticSite {
    /// By URL path: `/index.html`, `/css/site.css`.
    files: HashMap<String, SiteFile>,
    /// The URL paths of the directories, without the slash at the end; the root is
    /// the empty string.
    directories: HashSet<String>,
    bytes: u64,
}

impl std::fmt::Debug for StaticSite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticSite")
            .field("files", &self.files.len())
            .field("bytes", &self.bytes)
            .finish()
    }
}

fn site_error(path: &Path, what: impl std::fmt::Display) -> Error {
    Error::Site(format!("{}: {what}", path.display()))
}

impl StaticSite {
    /// Reads the files of `dir`.
    ///
    /// The directory has an `index.html`. Names that begin with a dot are left out.
    /// A symbolic link is followed when it leads to a file inside the directory that
    /// is not left out itself, and is an error otherwise: to a directory, to
    /// anything outside, to a name that begins with a dot or a file below one. So
    /// are a file over [`MAX_SITE_FILE`], more than [`MAX_SITE_FILES`] files, more than
    /// [`MAX_SITE_BYTES`] in all, and a name that is not text.
    pub(crate) fn load(dir: &Path) -> Result<Self> {
        let root = fs::canonicalize(dir).map_err(|e| site_error(dir, e))?;
        if !root.is_dir() {
            return Err(site_error(dir, "not a directory"));
        }
        let mut site = Self {
            files: HashMap::new(),
            directories: HashSet::new(),
            bytes: 0,
        };
        site.read_directory(&root, &root, String::new(), 0)?;
        if !site.files.contains_key("/index.html") {
            return Err(site_error(dir, "the site has no index.html"));
        }
        Ok(site)
    }

    fn read_directory(&mut self, root: &Path, dir: &Path, url: String, depth: usize) -> Result<()> {
        if depth > MAX_SITE_DEPTH {
            return Err(site_error(dir, "directories nested too deep"));
        }
        self.directories.insert(url.clone());
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|e| site_error(dir, e))?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<_>>()
            .map_err(|e| site_error(dir, e))?;
        entries.sort();
        for path in entries {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| site_error(&path, "the name is not UTF-8"))?
                .to_owned();
            if name.starts_with('.') {
                continue;
            }
            let entry_url = format!("{url}/{name}");
            let kind = fs::symlink_metadata(&path)
                .map_err(|e| site_error(&path, e))?
                .file_type();
            if kind.is_dir() {
                self.read_directory(root, &path, entry_url, depth + 1)?;
                continue;
            }
            // Where the entry really is. For a plain file that is the entry itself; a
            // link may lead anywhere, and only a file below the root is taken.
            let real = fs::canonicalize(&path).map_err(|e| site_error(&path, e))?;
            let Ok(below) = real.strip_prefix(root) else {
                return Err(site_error(&path, "a link that leads out of the site"));
            };
            // Nor to what the site leaves out: a name that begins with a dot, or a
            // file below a directory of such a name.
            let hidden = below.components().any(|part| match part {
                Component::Normal(name) => name.to_str().is_none_or(|name| name.starts_with('.')),
                _ => true,
            });
            if hidden {
                return Err(site_error(&path, "a link that leads to a hidden file"));
            }
            let metadata = fs::metadata(&real).map_err(|e| site_error(&path, e))?;
            if !metadata.is_file() {
                return Err(site_error(&path, "neither a file nor a directory"));
            }
            if self.files.len() >= MAX_SITE_FILES {
                return Err(site_error(root, "more than 1024 files"));
            }
            if metadata.len() > MAX_SITE_FILE {
                return Err(site_error(&path, "larger than 16 MiB"));
            }
            // The size is asked for again by reading: a file can grow in between.
            let mut body = Vec::with_capacity(metadata.len() as usize);
            fs::File::open(&real)
                .and_then(|file| file.take(MAX_SITE_FILE + 1).read_to_end(&mut body))
                .map_err(|e| site_error(&path, e))?;
            if body.len() as u64 > MAX_SITE_FILE {
                return Err(site_error(&path, "larger than 16 MiB"));
            }
            self.bytes += body.len() as u64;
            if self.bytes > MAX_SITE_BYTES {
                return Err(site_error(root, "more than 32 MiB in all"));
            }
            self.files.insert(
                entry_url,
                SiteFile {
                    content_type: content_type(&name),
                    body: Bytes::from(body),
                },
            );
        }
        Ok(())
    }

    /// How many files the site holds, and how many bytes.
    #[cfg(test)]
    pub(crate) fn size(&self) -> (usize, u64) {
        (self.files.len(), self.bytes)
    }

    /// The answer to a GET for `target`, the path of the request with its query. A
    /// HEAD gets the same without the body.
    pub(crate) fn get(&self, target: &str) -> Response {
        let Some(path) = normalize(target) else {
            return self.not_found();
        };
        if let Some(directory) = path.strip_suffix('/') {
            return match self.files.get(&format!("{directory}/index.html")) {
                Some(file) if self.directories.contains(directory) => Self::found(file),
                _ => self.not_found(),
            };
        }
        if let Some(file) = self.files.get(&path) {
            return Self::found(file);
        }
        if self.directories.contains(&path) {
            // The path as it was asked for: what is sent back is what came in.
            let asked = target.split(['?', '#']).next().unwrap_or(target);
            return Response {
                location: Some(format!("{asked}/")),
                ..Response::page(301, MOVED_PAGE)
            };
        }
        self.not_found()
    }

    fn found(file: &SiteFile) -> Response {
        Response {
            status: 200,
            content_type: file.content_type,
            body: file.body.clone(),
            location: None,
            allow: false,
        }
    }

    fn not_found(&self) -> Response {
        match self.files.get("/404.html") {
            Some(page) => Response {
                status: 404,
                ..Self::found(page)
            },
            None => Response::page(404, NOT_FOUND_PAGE),
        }
    }
}

/// The key a request target is looked up under: the path without query, with its
/// percent-encoding undone. `None` for what can name no file of a site: no leading
/// slash, an empty segment or one of dots, a backslash or a control character, an
/// encoding that is not one or does not give text.
fn normalize(target: &str) -> Option<String> {
    let path = target.split(['?', '#']).next()?;
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hex = [bytes.next()?, bytes.next()?];
            // Two hex digits and nothing a number parser would also take.
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let hex = std::str::from_utf8(&hex).ok()?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
        } else {
            decoded.push(byte);
        }
    }
    let path = String::from_utf8(decoded).ok()?;
    let rest = path.strip_prefix('/')?;
    if path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return None;
    }
    let mut segments = rest.split('/').peekable();
    while let Some(segment) = segments.next() {
        // The one empty segment a path may have is the one after a slash at its end.
        let last = segments.peek().is_none();
        if (segment.is_empty() && !last) || segment.starts_with('.') {
            return None;
        }
    }
    Some(path)
}

fn content_type(name: &str) -> &'static str {
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    match extension.as_deref().unwrap_or("") {
        "html" | "htm" => HTML,
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" => "text/plain",
        "xml" => "text/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        _ => "application/octet-stream",
    }
}

/// The time now as a `date` field has it: `Tue, 08 Dec 2026 17:00:00 GMT`.
pub(crate) fn http_date_now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    http_date(seconds)
}

/// `seconds` after the start of 1970 as a `date` field has it.
pub(crate) fn http_date(seconds: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = seconds / 86_400;
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    // Days to a date of the proleptic Gregorian calendar, in years that begin in March
    // so that the leap day is the last day of one.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{}, {day:02} {} {year} {hour:02}:{minute:02}:{second:02} GMT",
        DAYS[(days % 7) as usize],
        MONTHS[(month - 1) as usize],
    )
}

#[cfg(test)]
#[path = "../../tests/unit/h3_site.rs"]
mod tests;
