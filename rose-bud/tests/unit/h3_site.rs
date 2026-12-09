use super::*;
use crate::h3::support::TempDir;

fn load(dir: &TempDir) -> Result<StaticSite> {
    StaticSite::load(&dir.0)
}

fn site() -> (TempDir, StaticSite) {
    let dir = TempDir::new();
    dir.write("index.html", b"<h1>home</h1>");
    dir.write("css/site.css", b"body{}");
    dir.write("docs/index.html", b"<h1>docs</h1>");
    dir.write("docs/a b.txt", b"spaced");
    dir.write(".hidden", b"secret");
    dir.write("docs/.htaccess", b"secret");
    let site = load(&dir).unwrap();
    (dir, site)
}

fn site_message(result: Result<StaticSite>) -> String {
    match result {
        Err(Error::Site(message)) => message,
        other => panic!("expected a site error, got {other:?}"),
    }
}

#[test]
fn files_are_served_by_their_path_with_a_type() {
    let (_dir, site) = site();
    assert_eq!(site.size(), (4, 13 + 6 + 13 + 6));

    let home = site.get("/index.html");
    assert_eq!(
        (home.status, home.content_type),
        (200, "text/html; charset=utf-8")
    );
    assert_eq!(&home.body[..], b"<h1>home</h1>");
    assert_eq!(site.get("/"), home);
    // A query and a fragment are no part of the name.
    assert_eq!(site.get("/?utm=1"), home);
    assert_eq!(site.get("/index.html?x=/../y#top"), home);

    let css = site.get("/css/site.css");
    assert_eq!(
        (css.status, css.content_type, &css.body[..]),
        (200, "text/css", &b"body{}"[..])
    );
    // Percent-encoding is undone.
    assert_eq!(&site.get("/docs/a%20b.txt").body[..], b"spaced");
    assert_eq!(&site.get("/%64ocs/").body[..], b"<h1>docs</h1>");
}

#[test]
fn a_directory_is_its_index_and_is_asked_for_with_a_slash() {
    let (_dir, site) = site();
    assert_eq!(&site.get("/docs/").body[..], b"<h1>docs</h1>");
    let moved = site.get("/docs?page=2");
    assert_eq!(
        (moved.status, moved.location.as_deref()),
        (301, Some("/docs/"))
    );
    // A directory without an index is not listed.
    let css = site.get("/css/");
    assert_eq!(css.status, 404);
    assert_eq!(site.get("/css").status, 301);
    // A file is no directory.
    assert_eq!(site.get("/index.html/").status, 404);
}

#[test]
fn nothing_outside_the_site_and_nothing_hidden_has_a_name() {
    let (_dir, site) = site();
    for target in [
        "",
        "index.html",
        "//index.html",
        "/docs//index.html",
        "/../index.html",
        "/docs/../index.html",
        "/docs/./index.html",
        "/%2e%2e/index.html",
        "/docs/%2e%2e/index.html",
        "/docs%2f..%2findex.html",
        "/.hidden",
        "/docs/.htaccess",
        "/docs\\index.html",
        "/docs/%5cindex.html",
        "/index.html%00",
        "/index.html%",
        "/index.html%zz",
        "/%ff",
        "/missing.html",
        "https://bud.test/index.html",
        "*",
    ] {
        let response = site.get(target);
        assert_eq!(response.status, 404, "{target:?}");
        assert!(response.body.starts_with(b"<html>"), "{target:?}");
    }
}

#[test]
fn a_site_can_bring_its_own_page_for_what_is_not_there() {
    let dir = TempDir::new();
    dir.write("index.html", b"home");
    dir.write("404.html", b"nothing here");
    let site = load(&dir).unwrap();
    let missing = site.get("/missing");
    assert_eq!(
        (missing.status, &missing.body[..]),
        (404, &b"nothing here"[..])
    );
    assert_eq!(site.get("/404.html").status, 200);
}

#[test]
fn a_site_needs_an_index() {
    let dir = TempDir::new();
    dir.write("other.html", b"x");
    assert!(site_message(load(&dir)).contains("no index.html"));
    // In a directory below is not enough.
    dir.write("sub/index.html", b"x");
    assert!(site_message(load(&dir)).contains("no index.html"));

    let missing = dir.0.join("not-there");
    assert!(matches!(StaticSite::load(&missing), Err(Error::Site(_))));
    let file = dir.write("index.html", b"x");
    assert!(site_message(StaticSite::load(&file)).contains("not a directory"));
}

#[cfg(unix)]
#[test]
fn links_are_followed_to_files_inside_the_site_only() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new();
    let secret = outside.write("secret.txt", b"secret");

    let dir = TempDir::new();
    dir.write("index.html", b"home");
    dir.write("real/page.html", b"page");
    symlink(dir.0.join("real/page.html"), dir.0.join("alias.html")).unwrap();
    let site = load(&dir).unwrap();
    assert_eq!(&site.get("/alias.html").body[..], b"page");

    // To a file outside.
    symlink(&secret, dir.0.join("leak.txt")).unwrap();
    assert!(site_message(load(&dir)).contains("leads out of the site"));
    fs::remove_file(dir.0.join("leak.txt")).unwrap();

    // To a directory, inside or outside: a link is no directory of the site.
    symlink(dir.0.join("real"), dir.0.join("also")).unwrap();
    assert!(site_message(load(&dir)).contains("neither a file nor a directory"));
    fs::remove_file(dir.0.join("also")).unwrap();
    symlink(&outside.0, dir.0.join("out")).unwrap();
    assert!(site_message(load(&dir)).contains("leads out of the site"));
    fs::remove_file(dir.0.join("out")).unwrap();

    // One that leads nowhere.
    symlink(dir.0.join("gone"), dir.0.join("dangling")).unwrap();
    assert!(matches!(load(&dir), Err(Error::Site(_))));
    fs::remove_file(dir.0.join("dangling")).unwrap();

    // A hidden link is not looked at.
    symlink(&secret, dir.0.join(".leak")).unwrap();
    assert!(load(&dir).is_ok());

    // To what the site leaves out: a hidden file, or a file in a hidden directory,
    // would be served under the name of the link.
    dir.write(".env", b"key");
    dir.write(".git/config", b"remote");
    dir.write("real/.draft", b"draft");
    assert_eq!(load(&dir).unwrap().size().0, 3);
    for hidden in [".env", ".git/config", "real/.draft"] {
        symlink(dir.0.join(hidden), dir.0.join("latest.txt")).unwrap();
        assert!(
            site_message(load(&dir)).contains("leads to a hidden file"),
            "{hidden}"
        );
        fs::remove_file(dir.0.join("latest.txt")).unwrap();
    }
    // A link in a directory, to a file of another: both are of the site.
    symlink(dir.0.join("index.html"), dir.0.join("real/home.html")).unwrap();
    assert_eq!(
        &load(&dir).unwrap().get("/real/home.html").body[..],
        b"home"
    );
    fs::remove_file(dir.0.join("real/home.html")).unwrap();

    // The root itself may be reached through a link.
    let through = outside.0.join("site");
    symlink(&dir.0, &through).unwrap();
    assert_eq!(StaticSite::load(&through).unwrap().size().0, 3);
}

#[test]
fn a_site_is_bounded_in_files_and_bytes() {
    let dir = TempDir::new();
    dir.write("index.html", b"home");
    for index in 0..MAX_SITE_FILES - 1 {
        dir.write(&format!("files/{index}.txt"), b"x");
    }
    assert_eq!(load(&dir).unwrap().size().0, MAX_SITE_FILES);
    dir.write("one-more.txt", b"x");
    assert!(site_message(load(&dir)).contains("more than 1024 files"));
}

#[test]
fn a_file_is_bounded_and_so_is_the_whole() {
    let dir = TempDir::new();
    dir.write("index.html", b"home");
    let big = vec![0u8; MAX_SITE_FILE as usize];
    dir.write("a.bin", &big);
    assert_eq!(load(&dir).unwrap().size(), (2, MAX_SITE_FILE + 4));

    // One byte more in one file.
    let mut larger = big.clone();
    larger.push(0);
    let path = dir.write("b.bin", &larger);
    assert!(site_message(load(&dir)).contains("larger than 16 MiB"));
    fs::remove_file(path).unwrap();

    // 32 MiB and four bytes in all.
    dir.write("c.bin", &big);
    assert!(site_message(load(&dir)).contains("more than 32 MiB"));
}

#[test]
fn directories_are_not_followed_without_end() {
    let dir = TempDir::new();
    dir.write("index.html", b"home");
    let deep = "d/".repeat(MAX_SITE_DEPTH + 1);
    dir.write(&format!("{deep}file.txt"), b"x");
    assert!(site_message(load(&dir)).contains("nested too deep"));
}

#[test]
fn types_go_by_the_extension() {
    assert_eq!(content_type("a.HTML"), "text/html; charset=utf-8");
    assert_eq!(content_type("a.min.js"), "application/javascript");
    assert_eq!(content_type("photo.JPG"), "image/jpeg");
    assert_eq!(content_type("font.woff2"), "font/woff2");
    assert_eq!(content_type("README"), "application/octet-stream");
    assert_eq!(content_type("archive.tar.gz"), "application/octet-stream");
}

#[test]
fn dates_are_written_as_http_writes_them() {
    assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(http_date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    // A leap day, and the last second of a year.
    assert_eq!(http_date(1_709_164_800), "Thu, 29 Feb 2024 00:00:00 GMT");
    assert_eq!(http_date(1_798_761_599), "Thu, 31 Dec 2026 23:59:59 GMT");
    assert_eq!(http_date_now().len(), 29);
}

#[test]
fn the_answer_to_what_is_not_allowed_names_what_is() {
    let response = Response::method_not_allowed();
    assert_eq!(response.status, 405);
    let fields = response.fields("Thu, 01 Jan 1970 00:00:00 GMT");
    let names: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, ["date", "content-type", "content-length", "allow"]);
    assert_eq!(fields[3].1, "GET, HEAD");
    assert_eq!(fields[2].1, response.body.len().to_string());

    let moved = Response {
        location: Some("/docs/".into()),
        ..Response::page(301, MOVED_PAGE)
    };
    assert_eq!(moved.fields("x")[3], ("location", "/docs/".to_owned()));
}
