#!/usr/bin/env python3
"""Build the ship artifact: dist/NetForge-Reach13-<version>.zip + release-manifest.json.

Deterministic zip entry timestamps (2026-12-31) so rebuilds of unchanged
inputs produce identical archives. Manifest records SHA-256 + size for the
deliverable and each payload file. Stdlib only.
"""
import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "1.5.0"
FIXED_DATE = (2026, 12, 31, 0, 0, 0)
PAYLOAD = [
    "NetForge-Reach13.ps1",
    "README.md",
    "docs/ARCHITECTURE.md",
    "docs/REACH13_EVIDENCE.md",
    "docs/XDP_EBPF_VERDICT.md",
    "docs/XDP_EBPF_CUSTOM.md",
    "docs/PARITY_2022.md",
    "src/ebpf/r13_xdp_shield.c",
    "src/daemon/NetForge.cs",
]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    h.update(p.read_bytes())
    return h.hexdigest()


def main():
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    zip_name = "NetForge-Reach13-%s.zip" % VERSION
    zip_path = dist / zip_name
    files = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in PAYLOAD:
            p = ROOT / rel
            if not p.exists():
                print("missing payload: %s" % rel)
                return 1
            info = zipfile.ZipInfo(rel, date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            data = p.read_bytes()
            zf.writestr(info, data)
            files.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    manifest = {
        "product": "NetForge-Reach13",
        "version": VERSION,
        "built_utc": "2026-12-31",
        "zip": zip_name,
        "zip_sha256": sha256_file(zip_path),
        "zip_bytes": zip_path.stat().st_size,
        "files": files,
        "install": "Unzip, open Terminal (Admin) or plain PowerShell, run: powershell -ExecutionPolicy Bypass -File .\\NetForge-Reach13.ps1 -Mode Audit",
        "uninstall": "powershell -ExecutionPolicy Bypass -File .\\NetForge-Reach13.ps1 -Mode Uninstall",
    }
    (ROOT / "release-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("built %s (%d bytes, sha256:%s...)" % (zip_path, manifest["zip_bytes"], manifest["zip_sha256"][:16]))
    print("manifest -> release-manifest.json (%d payload files)" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
