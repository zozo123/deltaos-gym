#!/usr/bin/env python3
"""Write a reproducible zip of the tree plus RELEASE-MANIFEST.sha256 into dist/.

File order, timestamps and modes are fixed, so the same tree gives the same archive.
"""
import argparse
import hashlib
import json
import pathlib
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))
import deltaos_harness as H  # noqa: E402

SKIP_DIRS = {".git", "__pycache__", "dist", ".pytest_cache"}
SKIP_FILES = {".DS_Store", ".git"}


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    name = f"deltaos-gym-{H.VERSION}"
    manifest_name = "RELEASE-MANIFEST.sha256"
    files = sorted(p for p in ROOT.rglob("*")
                   if not (set(p.relative_to(ROOT).parts[:-1]) & SKIP_DIRS)
                   and p.name not in SKIP_FILES and p.suffix != ".pyc"
                   and p != ROOT / manifest_name and not p.is_symlink() and p.is_file())
    entries = [(p.relative_to(ROOT).as_posix(), p.read_bytes(),
                0o755 if p.suffix == ".sh" else 0o644) for p in files]
    manifest = "".join(f"{hashlib.sha256(data).hexdigest()}  {rel}\n" for rel, data, _ in entries)
    entries.append((manifest_name, manifest.encode(), 0o644))
    out_dir = ROOT / "dist"
    out_dir.mkdir(exist_ok=True)
    out = out_dir / f"{name}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for rel, data, mode in sorted(entries):
            info = zipfile.ZipInfo(f"{name}/{rel}", date_time=(2026, 11, 24, 0, 0, 0))
            info.create_system = 3  # Unix file modes, regardless of build host.
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = mode << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    print(json.dumps({"zip": str(out), "files": len(files) + 1, "bytes": out.stat().st_size,
                      "sha256": hashlib.sha256(out.read_bytes()).hexdigest()}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        sys.exit(f"make_release.py: {exc}")
