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


def test_guest_scripts_never_download_tools_at_runtime():
    forbidden = ("invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "webclient", "curl ", "wget ")
    for ps_file in GUEST_DIR.rglob("*.ps1"):
        content = ps_file.read_text(encoding="utf-8").lower()
        for token in forbidden:
            assert token not in content, f"{ps_file.name} must not contain '{token.strip()}'"
