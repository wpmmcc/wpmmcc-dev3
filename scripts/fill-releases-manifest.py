#!/usr/bin/env python3
"""Fill apps/web-portal/public/releases/manifest.json from a signed artifact directory (G3 / D01).

Usage:
  python3 scripts/fill-releases-manifest.py \\
    --artifacts-dir /path/to/signed/packages \\
    --version 0.1.0 \\
    --publisher wpmmcc-dev \\
    [--write] [--strict]

Without --write, prints the would-be manifest JSON to stdout.
Looks for filenames matching wpmmcc-dev_<target>.(exe|dmg|deb), strictly validates
container size & binary magic BEFORE marking available=True, and computes SHA-256.
Exits non-zero if any present artifact fails validation, or if --strict is set and
any target artifact is missing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import tempfile
from pathlib import Path

TARGETS = [
    ("win-x64", "wpmmcc-dev_win-x64.exe", "Windows x64 (NSIS)"),
    ("win-arm64", "wpmmcc-dev_win-arm64.exe", "Windows ARM64 (NSIS)"),
    ("darwin-x64", "wpmmcc-dev_darwin-x64.dmg", "macOS Intel (DMG)"),
    ("darwin-arm64", "wpmmcc-dev_darwin-arm64.dmg", "macOS Apple Silicon (DMG)"),
    ("linux-x64", "wpmmcc-dev_linux-x64.deb", "Linux x64 (.deb)"),
    ("linux-arm64", "wpmmcc-dev_linux-arm64.deb", "Linux ARM64 (.deb)"),
]

MIN_EXE_BYTES = 4096
MIN_DMG_BYTES = 4096
MIN_DEB_BYTES = 1024


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def human_size(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.1f} {unit}"
        val /= 1024
    return f"{val:.1f} GB"


def validate_exe(path: Path, size: int) -> str | None:
    if size == 0:
        return "empty file (0 bytes)"
    if size < MIN_EXE_BYTES:
        return f"undersized .exe artifact ({size} bytes < {MIN_EXE_BYTES} minimum)"
    with path.open("rb") as f:
        dos_header = f.read(64)
        if len(dos_header) < 64 or not dos_header.startswith(b"MZ"):
            return "invalid .exe magic: missing MZ DOS header"
        (pe_offset,) = struct.unpack_from("<I", dos_header, 0x3C)
        if pe_offset < 64 or pe_offset + 4 > size:
            return f"invalid .exe PE header offset: {pe_offset} (file size {size})"
        f.seek(pe_offset)
        pe_sig = f.read(4)
        if pe_sig != b"PE\x00\x00":
            return f"invalid .exe PE signature at offset {pe_offset}: expected PE\\0\\0"
    return None


def validate_dmg(path: Path, size: int) -> str | None:
    if size == 0:
        return "empty file (0 bytes)"
    if size < MIN_DMG_BYTES:
        return f"undersized .dmg artifact ({size} bytes < {MIN_DMG_BYTES} minimum)"
    with path.open("rb") as f:
        head = f.read(1040)
        # Check UDIF koly trailer (last 512 bytes start with b"koly")
        f.seek(size - 512)
        trailer = f.read(512)
        if len(trailer) == 512 and trailer[:4] == b"koly":
            return None
        # Check supported DMG / compressed / filesystem container headers
        if head.startswith((b"\x78\x01", b"\x78\x9c", b"\x78\xda", b"BZh", b"\xfd7zXZ", b"xar!")):
            return None
        # Raw APFS container superblock (NXSB at offset 32) or HFS+ volume header (H+/HX at offset 1024)
        if len(head) >= 36 and head[32:36] == b"NXSB":
            return None
        if len(head) >= 1026 and head[1024:1026] in (b"H+", b"HX"):
            return None
    return "invalid .dmg container: missing UDIF koly trailer or supported DMG/HFS+/APFS header"


def validate_deb(path: Path, size: int) -> str | None:
    if size == 0:
        return "empty file (0 bytes)"
    if size < MIN_DEB_BYTES:
        return f"undersized .deb artifact ({size} bytes < {MIN_DEB_BYTES} minimum)"
    with path.open("rb") as f:
        head = f.read(256)
    if not head.startswith(b"!<arch>\n"):
        return "invalid .deb magic: missing ar archive header (!<arch>\\n)"
    if b"debian-binary" not in head:
        return "invalid .deb archive: missing debian-binary member in first 256 bytes"
    return None


def validate_artifact(path: Path, filename: str) -> str | None:
    size = path.stat().st_size
    lower = filename.lower()
    if lower.endswith(".exe"):
        return validate_exe(path, size)
    if lower.endswith(".dmg"):
        return validate_dmg(path, size)
    if lower.endswith(".deb"):
        return validate_deb(path, size)
    return f"unsupported artifact extension: {filename}"


def atomic_write_text(dest: Path, text: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifacts-dir", required=True, type=Path)
    ap.add_argument("--version", required=True)
    ap.add_argument("--publisher", default="wpmmcc-dev")
    ap.add_argument(
        "--write",
        action="store_true",
        help="Write to apps/web-portal/public/releases/manifest.json",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional explicit output path (implies write)",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help="Fail with exit code 1 if any of the 6 target artifacts is missing (in addition to failing on invalid artifacts)",
    )
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    artifacts_dir: Path = args.artifacts_dir
    if not artifacts_dir.is_dir():
        print(f"error: artifacts dir not found: {artifacts_dir}", file=sys.stderr)
        return 1

    rows = []
    missing = []
    invalid: list[tuple[str, str]] = []
    for tid, filename, label in TARGETS:
        path = artifacts_dir / filename
        if not path.is_file():
            missing.append(filename)
            rows.append(
                {
                    "id": tid,
                    "label": label,
                    "filename": filename,
                    "sha256": "",
                    "sizeLabel": "—",
                    "available": False,
                }
            )
            continue
        size = path.stat().st_size
        err = validate_artifact(path, filename)
        if err is not None:
            invalid.append((filename, err))
            print(f"error: invalid artifact {filename}: {err}", file=sys.stderr)
            rows.append(
                {
                    "id": tid,
                    "label": label,
                    "filename": filename,
                    "sha256": "",
                    "sizeLabel": human_size(size),
                    "available": False,
                    "validationError": err,
                }
            )
            continue
        digest = sha256_file(path)
        rows.append(
            {
                "id": tid,
                "label": label,
                "filename": filename,
                "sha256": digest,
                "sizeLabel": human_size(size),
                "available": True,
            }
        )

    body = {
        "version": args.version,
        "publisher": args.publisher,
        "artifacts": rows,
    }
    text = json.dumps(body, indent=2, ensure_ascii=False) + "\n"
    out_path = args.out
    if args.write or out_path is not None:
        dest = out_path or (root / "apps/web-portal/public/releases/manifest.json")
        atomic_write_text(dest, text)
        print(f"wrote {dest}", file=sys.stderr)
    else:
        sys.stdout.write(text)

    if missing:
        level = "error" if args.strict else "warning"
        print(f"{level}: missing artifacts: {', '.join(missing)}", file=sys.stderr)

    if invalid:
        print(
            f"error: {len(invalid)} artifact(s) failed binary validation; refusing exit 0",
            file=sys.stderr,
        )
        return 1
    if args.strict and missing:
        print(
            f"error: --strict mode requires all {len(TARGETS)} target artifacts ({len(missing)} missing)",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
