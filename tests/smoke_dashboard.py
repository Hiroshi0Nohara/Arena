#!/usr/bin/env python3
"""Live HTTP smoke: start dashboard, probe with ops/browser_probe.py, kill it."""

import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    port = free_port()
    env = dict(os.environ)
    env["R13_DASHBOARD_PORT"] = str(port)
    env.setdefault("ARENA_ROOT", str(ROOT))
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "tools" / "dashboard.py")],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.time() + 20
        up = False
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                    if r.status == 200:
                        up = True
                        break
            except Exception:
                time.sleep(0.3)
        if not up:
            out = ""
            try:
                out = proc.stdout.read(2000) if proc.stdout else ""
            except Exception:
                out = ""
            print(f"[SMOKE_FAIL] dashboard did not come up: {out}")
            return 1
        probe = subprocess.run(
            [
                sys.executable,
                str(ROOT / "ops" / "browser_probe.py"),
                "--http",
                f"http://127.0.0.1:{port}/",
                "--expect",
                "NetForge Reach13",
            ],
            cwd=str(ROOT),
            env=env,
            timeout=60,
            capture_output=True,
            text=True,
        )
        sys.stdout.write(probe.stdout)
        sys.stderr.write(probe.stderr)
        if probe.returncode != 0:
            print(f"[SMOKE_FAIL] browser_probe exit {probe.returncode}")
            return 1
        print("[SMOKE_PASS] dashboard HTTP 200 with expected Reach13 content")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
