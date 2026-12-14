#!/usr/bin/env python3
"""Print release notes for a tag: the commits since the previous tag, grouped by type.

GitHub's generated notes only list merged pull requests, so a project that pushes
commits directly gets nothing but a "Full Changelog" link. This reads the commits
instead and groups them by their Conventional Commit type (feat, fix, ...).

Usage: release_notes.py <tag> [owner/repo]
The repository defaults to $GITHUB_REPOSITORY. Needs the full history and tags
(actions/checkout with fetch-depth: 0).
"""

import os
import re
import subprocess
import sys

GROUPS = [
    ("feat", "New Features"),
    ("fix", "Bug Fixes"),
    ("perf", "Performance"),
    ("refactor", "Refactor"),
    ("docs", "Documentation"),
    ("test", "Tests"),
    ("ci", "CI"),
    ("other", "Other"),
]
# Types that share a group with another type.
ALIASES = {"build": "ci"}

ENTRY = re.compile(r"^(?P<type>[a-z]+)(?:\((?P<scope>[^)]*)\))?(?P<bang>!)?:\s*(?P<desc>\S.*)$")
# A subject may hold several entries: "feat(a): one; fix(b): two".
SPLIT = re.compile(r";\s+(?=[a-z]+(?:\([^)]*\))?!?:\s)")
# Version bump commits carry no news for readers.
BUMP = re.compile(r"^(?:(?:ci|chore|build)(?:\([^)]*\))?:\s*)?bump\b", re.IGNORECASE)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def previous_tag(tag: str) -> str:
    """The tag before `tag`; a stable release skips pre-releases in between."""
    args = ["describe", "--tags", "--abbrev=0", "--match", "v*"]
    if "-" not in tag:
        args += ["--exclude", "v*-*"]
    try:
        return git(*args, f"{tag}^").strip()
    except subprocess.CalledProcessError:
        return ""


def repo_slug() -> str:
    if os.environ.get("GITHUB_REPOSITORY"):
        return os.environ["GITHUB_REPOSITORY"]
    try:
        url = git("remote", "get-url", "origin").strip()
    except subprocess.CalledProcessError:
        return ""
    match = re.search(r"github\.com[:/](.+?)(?:\.git)?$", url)
    return match.group(1) if match else ""


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit("usage: release_notes.py <tag> [owner/repo]")
    tag = sys.argv[1]
    repo = sys.argv[2] if len(sys.argv) > 2 else repo_slug()
    prev = previous_tag(tag)

    log = git("log", "--no-merges", "--format=%h%x1f%s%x1f%b%x1e", f"{prev}..{tag}" if prev else tag)
    grouped = {key: [] for key, _ in GROUPS}
    breaking = []
    for record in filter(None, (r.strip("\n") for r in log.split("\x1e"))):
        sha, subject, body = (record.split("\x1f") + ["", ""])[:3]
        if BUMP.match(subject):
            continue
        for part in SPLIT.split(subject):
            m = ENTRY.match(part.strip())
            if not m:
                grouped["other"].append(f"- {part.strip()} ({sha})")
                continue
            kind = ALIASES.get(m["type"], m["type"])
            scope = f"**{m['scope']}:** " if m["scope"] else ""
            line = f"- {scope}{m['desc']} ({sha})"
            grouped[kind if kind in grouped else "other"].append(line)
            if m["bang"] or "BREAKING CHANGE" in body:
                breaking.append(line)

    out = []
    if breaking:
        out += ["### ⚠️ 不兼容变更", "", *breaking, ""]
    for key, title in GROUPS:
        if grouped[key]:
            out += [f"### {title}", "", *grouped[key], ""]
    if not out:
        out += ["本版本没有新的提交。", ""]
    if prev and repo:
        out.append(f"**Full Changelog**: https://github.com/{repo}/compare/{prev}...{tag}")
    elif not prev:
        out.append("首个版本，包含此前的全部提交。")
    print("\n".join(out).rstrip())


if __name__ == "__main__":
    main()
