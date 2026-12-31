#!/usr/bin/env python3
"""Build the single-file NetForge-Reach13.ps1 from src/ps/*.ps1 modules.

Fixed concatenation order (00..05). Embeds a header with per-module SHA-256
so the copy on the Windows PC can be verified against the repo. --check
rebuilds in memory and compares to the committed deliverable byte-for-byte.
Stdlib only.
"""

import argparse
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "ps"
OUT = ROOT / "NetForge-Reach13.ps1"
ORDER = [
    "00-Header.ps1",
    "01-Util.ps1",
    "02-Audit.ps1",
    "03-Profiles.ps1",
    "04-XdpProbe.ps1",
    "05-Main.ps1",
    "06-Benchmark.ps1",
    "08-Daemon.ps1",
    "09-EbpfXdp.ps1",
    "10-DaemonEmbed.ps1",
    "11-InstallAll.ps1",
    "07-Dispatch.ps1",
]


def build() -> str:
    chunks = []
    digests = []
    for name in ORDER:
        p = SRC / name
        if not p.exists():
            raise SystemExit(f"missing module: {p}")
        body = p.read_text(encoding="utf-8").replace("\r\n", "\n")
        if any(ord(c) > 127 for c in body):
            raise SystemExit(f"non-ASCII in {name}: PS 5.1 without BOM would misread it")
        digests.append("{} sha256:{}".format(name, hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]))
        chunks.append(body.rstrip("\n"))
    header = (
        "# NetForge-Reach13.ps1 - BUILT FILE, do not edit directly.\n"
        "# Source modules: src/ps modules + embedded daemon C# (src/daemon/NetForge.cs) via tools/build_ps1.py via tools/build_ps1.py\n"
        "# " + " | ".join(digests) + "\n"
    )
    body = "\n".join(chunks) + "\n"
    # Inject the embedded access-daemon C# source (base64) into module 10.
    import base64 as _b64

    cs_path = ROOT / "src" / "daemon" / "NetForge.cs"
    if not cs_path.exists():
        raise SystemExit(f"missing daemon source: {cs_path}")
    blob = _b64.b64encode(cs_path.read_bytes()).decode("ascii")
    wrapped = "\n".join(blob[i : i + 76] for i in range(0, len(blob), 76))
    if "__NETFORGE_CS_B64__" not in body:
        raise SystemExit("daemon base64 placeholder not found in modules")
    body = body.replace("__NETFORGE_CS_B64__", wrapped)
    return header + body


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build/check NetForge-Reach13.ps1")
    ap.add_argument("--check", action="store_true", help="Verify committed file matches modules")
    args = ap.parse_args(argv)
    built = build()
    if args.check:
        if not OUT.exists():
            print(f"CHECK_FAIL missing {OUT}")
            return 1
        current = OUT.read_text(encoding="utf-8").replace("\r\n", "\n")
        if current != built:
            print("CHECK_FAIL NetForge-Reach13.ps1 is stale; run tools/build_ps1.py")
            return 1
        print(f"CHECK_OK NetForge-Reach13.ps1 matches {len(ORDER)} modules ({len(built.encode('utf-8'))} bytes)")
        return 0
    OUT.write_text(built.replace("\n", "\r\n"), encoding="utf-8")
    print(f"built {OUT} ({len(built.encode('utf-8'))} bytes, {len(ORDER)} modules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
