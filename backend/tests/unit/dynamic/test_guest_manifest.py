"""Tests for the offline Windows guest tooling manifest and reviewed scripts.

Verifies that every repository-shipped script listed in guest/windows/tools-manifest.json
matches its pinned SHA-256 hash and that no guest script downloads external tools at runtime.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
GUEST_DIR = REPO_ROOT / "guest" / "windows"
MANIFEST_PATH = GUEST_DIR / "tools-manifest.json"


def test_guest_manifest_hashes_match_committed_files():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    scripts = manifest["reviewed_scripts"]
    assert set(scripts) >= {
        "sysmon-config.xml",
        "preflight-check.ps1",
        "export-sysmon.ps1",
        "launch-sample.ps1",
        "install-guest-tools.ps1",
    }
    for name, entry in scripts.items():
        path = REPO_ROOT / entry["repo_path"]
        assert path.is_file(), f"missing guest file {name}: {path}"
        actual = hashlib.sha256(path.read_bytes()).hexdigest().lower()
        assert actual == entry["sha256"].lower(), f"SHA-256 mismatch for {name}"


def test_guest_manifest_hashes_are_canonical_lowercase_sha256():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    for name, entry in manifest["reviewed_scripts"].items():
        digest = entry["sha256"]
        assert digest == digest.lower(), f"{name} hash must be lowercase"
        assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest), (
            f"{name} hash is not a SHA-256 hex digest"
        )


def test_reviewed_guest_scripts_use_lf_line_endings():
    """The pinned bytes are LF. CRLF would change the hash and fail the guest check."""
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    for name, entry in manifest["reviewed_scripts"].items():
        data = (REPO_ROOT / entry["repo_path"]).read_bytes()
        assert b"\r\n" not in data, (
            f"{name} contains CRLF; guest tooling must stay byte-identical (LF) to the pinned hash"
        )


def _gitattributes_rules() -> list[tuple[str, str]]:
    path = REPO_ROOT / ".gitattributes"
    rules: list[tuple[str, str]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            rules.append((parts[0], " ".join(parts[1:])))
    return rules


def test_gitattributes_pins_guest_tooling_to_lf():
    """core.autocrlf=true rewrites LF to CRLF on checkout and would break every pinned hash."""
    import fnmatch

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    rules = _gitattributes_rules()
    for name, entry in manifest["reviewed_scripts"].items():
        repo_path = entry["repo_path"]
        attrs = [value for pattern, value in rules if fnmatch.fnmatch(repo_path, pattern)]
        assert attrs, f"{name} ({repo_path}) is not covered by .gitattributes"
        assert any("eol=lf" in value for value in attrs), (
            f"{name} ({repo_path}) must be pinned to LF in .gitattributes"
        )



def test_guest_scripts_never_download_tools_at_runtime():
    forbidden = ("invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "webclient", "curl ", "wget ")
    for ps_file in GUEST_DIR.rglob("*.ps1"):
        content = ps_file.read_text(encoding="utf-8").lower()
        for token in forbidden:
            assert token not in content, f"{ps_file.name} must not contain '{token.strip()}'"
