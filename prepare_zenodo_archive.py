#!/usr/bin/env python3
"""Build the Zenodo package of the current version from the research workspace."""

from __future__ import annotations

import hashlib
import json
import re
import stat
import sys
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DEST = ROOT / "zenodo_draft"
VERSION = "v1.2.0"
# DOI reserved in Zenodo for this version.
DOI = "10.5281/zenodo.25584656"
ARCHIVE = DEST / f"ciso-reproducibility-{VERSION}.zip"
ROOT_FILES = ("README.md", "REPRODUCE.md", "LICENSE", "DATA_RIGHTS.md",
              "THIRD_PARTY_NOTICES.md", "ATTACK_LICENSE.txt", "NIST_DATA_NOTICE.txt",
              "reproduce.sh", "requirements-lock.txt",
              "prepare_zenodo_archive.py")
DIRS = ("scenario", "llm-annotation", "data", "web-force", "docs", "official_costs_v2")
SKIP_DIRS = {".venv", "__pycache__", ".pytest_cache", ".vscode", ".git", ".mpl"}
SKIP_FILES = {".DS_Store", "company_state.json"}
LOCAL_PREFIX = (str(ROOT) + "/").encode()
LOCAL_PYTHON = str(Path.home() / "anaconda3/bin/python").encode()
REDACT_SUFFIXES = {".csv", ".json", ".log", ".md", ".txt", ".py", ".sh", ".ipynb"}
TOKEN_PATTERN = re.compile(
    rb"(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    rb"AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)
API_KEY_PATTERN = re.compile(rb"sk-[A-Za-z0-9_-]{24,}")


def sources() -> list[Path]:
    files = [ROOT / name for name in ROOT_FILES]
    for name in DIRS:
        for path in (ROOT / name).rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(ROOT)
            if any(part in SKIP_DIRS for part in relative.parts):
                continue
            if relative.parts[:3] == ("scenario", "data", "1-ENISA") and path.suffix.lower() == ".pdf":
                continue
            if relative.parts[:2] == ("official_costs_v2", "work"):
                continue
            if path.name in SKIP_FILES or path.name.endswith((".pyc", ".pyo")):
                continue
            files.append(path)
    return sorted(files, key=lambda p: p.relative_to(ROOT).as_posix())


def transformed(path: Path) -> tuple[bytes, bool]:
    data = path.read_bytes()
    if path.suffix.lower() not in REDACT_SUFFIXES:
        return data, False
    if TOKEN_PATTERN.search(data) or (
        path.suffix.lower() in {".py", ".sh", ".md", ".txt"}
        and API_KEY_PATTERN.search(data)
    ):
        raise ValueError(f"Potential credential in {path.relative_to(ROOT)}; review before packaging")
    changed = LOCAL_PREFIX in data or LOCAL_PYTHON in data
    data = data.replace(LOCAL_PREFIX, b"").replace(LOCAL_PYTHON, b"python")
    if (str(Path.home()) + "/").encode() in data:
        raise ValueError(f"Unreviewed local path in {path.relative_to(ROOT)}")
    return data, changed


def main() -> None:
    if DOI == "PENDING":
        raise SystemExit("Set DOI in this script to the DOI reserved in Zenodo for " + VERSION)
    if ARCHIVE.exists():
        raise SystemExit(f"Package already exists: {ARCHIVE}. Move it before rebuilding.")
    files = sources()
    if any(not path.is_file() for path in files):
        raise SystemExit("Required root file missing")
    DEST.mkdir(exist_ok=True)
    checksums = []
    changed = []
    total_bytes = 0
    package_readme = (
        f"# Reproducibility package {VERSION}\n\n"
        "This package contains the application source, archived mappings, "
        "analysis scripts, judge labels, and input snapshots needed by "
        "`reproduce.sh`. The downstream pipeline begins with saved mappings; "
        "it does not regenerate embeddings or call judge APIs.\n\n"
        "Build commands and output paths are in `REPRODUCE.md`. Model revision "
        "evidence is in `scenario/MODEL_PROVENANCE.md`.\n\n"
        "Local absolute paths in experiment manifests, logs, and breadth metadata "
        "were made relative in this package. Source files in the workspace were "
        "not changed. Virtual environments, caches, the saved organization "
        "profile, and the outdated LaTeX tree are excluded. ENISA PDFs are "
        "replaced by official download links and archived-copy checksums.\n\n"
        f"Version {VERSION}, DOI: https://doi.org/{DOI}. "
        "The costs, budgets, and plans of the paper are in `official_costs_v2/`. "
        "Rights are described in `DATA_RIGHTS.md` and `THIRD_PARTY_NOTICES.md`.\n"
    ).encode()
    try:
        with zipfile.ZipFile(ARCHIVE, "w", compression=zipfile.ZIP_DEFLATED,
                             compresslevel=6, allowZip64=True) as archive:
            for path in files:
                name = path.relative_to(ROOT).as_posix()
                data, modified = transformed(path)
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = (stat.S_IFREG | (path.stat().st_mode & 0o777)) << 16
                archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED,
                                 compresslevel=6)
                checksums.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
                total_bytes += len(data)
                if modified:
                    changed.append(name)
            archive.writestr("PACKAGE_README.md", package_readme)
            checksums.append(f"{hashlib.sha256(package_readme).hexdigest()}  PACKAGE_README.md")
            archive.writestr("SHA256SUMS.txt", "\n".join(checksums) + "\n")
    except Exception:
        ARCHIVE.unlink(missing_ok=True)
        raise
    with ARCHIVE.open("rb") as stream:
        archive_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    report = {
        "status": "built locally, not uploaded by this script",
        "archive": ARCHIVE.name,
        "archive_sha256": archive_sha256,
        "files": len(files) + 2,
        "uncompressed_bytes": total_bytes + len(package_readme),
        "archive_bytes": ARCHIVE.stat().st_size,
        "relative_path_rewrites": changed,
        "excluded": ["latex/", "web-annotation/", "publication-review/", ".venv/",
                     "__pycache__/", ".DS_Store", ".vscode/", "data/company_state.json",
                     "official_costs/", "official_costs_v2/work/",
                     "scenario/data/1-ENISA/*.pdf"],
        "reserved_doi": DOI,
        "pending": ["verify creators and reserved DOI in Zenodo draft", "enter mixed rights in Zenodo",
                    "Zenodo publication"],
    }
    (DEST / "build_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Package: {ARCHIVE} ({ARCHIVE.stat().st_size:,} bytes, {len(files) + 2} files)")
    print(f"SHA-256: {report['archive_sha256']}")


if __name__ == "__main__":
    main()
