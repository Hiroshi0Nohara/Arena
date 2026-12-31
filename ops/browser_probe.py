#!/usr/bin/env python3
"""
Modal-Safe HTTP & Headless CDP Smoke Probe (/home/user/ops/browser_probe.py)
Verifies live running local services inside Arena bash sandbox with zero external deps.
"""
import argparse, json, re, shutil, sys, time, urllib.error, urllib.request

CRASH_PATTERNS = [
    re.compile(r"Internal Server Error", re.IGNORECASE),
    re.compile(r"Application error: a client-side exception", re.IGNORECASE),
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"ReferenceError:|TypeError:|SyntaxError:"),
    re.compile(r"__next_error__"),
]

def probe_http(url: str, retries: int, delay: float, expect_substring: str):
    last_err = None
    for attempt in range(1, retries + 1):
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ArenaPlatinumProbe/2026"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                status = resp.status
                body = resp.read(200_000).decode("utf-8", errors="ignore")
                ms = round((time.monotonic() - t0) * 1000, 1)
                if status < 200 or status >= 400:
                    sys.exit(f"[PROBE_FAIL] HTTP {status} from {url} ({ms}ms)")
                if not body.strip():
                    sys.exit(f"[PROBE_FAIL] Empty response body from {url}")
                for pat in CRASH_PATTERNS:
                    if pat.search(body):
                        sys.exit(f"[PROBE_FAIL] Crash signature '{pat.pattern}' found in {url} response")
                if expect_substring and expect_substring not in body:
                    sys.exit(f"[PROBE_FAIL] Expected substring '{expect_substring}' not found in {url}")
                print(json.dumps({
                    "status": "PROBE_PASS",
                    "url": url,
                    "http_status": status,
                    "latency_ms": ms,
                    "bytes": len(body.encode("utf-8")),
                    "attempt": attempt
                }))
                return
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            last_err = str(e)
            if attempt < retries:
                time.sleep(delay)
    sys.exit(f"[PROBE_FAIL] Unreachable after {retries} attempts ({url}): {last_err}")

def discover_cdp():
    bins = {name: shutil.which(name) for name in ("chromium", "chromium-browser", "google-chrome", "playwright")}
    cdp_active = False
    try:
        with urllib.request.urlopen("http://127.0.0.1:9222/json/version", timeout=2) as r:
            cdp_active = (r.status == 200)
    except Exception:
        cdp_active = False
    print(json.dumps({"browser_binaries": bins, "cdp_9222_active": cdp_active}, indent=2))

def main():
    p = argparse.ArgumentParser(description="Arena Platinum Smoke & CDP Discovery Probe")
    p.add_argument("--http", help="Target HTTP(S) URL to smoke test")
    p.add_argument("--retries", type=int, default=15)
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--expect", default="", help="Optional substring required in response body")
    p.add_argument("--discover-cdp", action="store_true", help="Inspect available headless Chromium/CDP primitives")
    args = p.parse_args()
    if args.discover_cdp:
        discover_cdp()
    if args.http:
        probe_http(args.http, args.retries, args.delay, args.expect)
    if not args.http and not args.discover_cdp:
        p.print_help()
        sys.exit(2)

if __name__ == "__main__":
    main()
