#!/usr/bin/env python3
"""Stdlib HTTP dashboard for the Reach13 audit report.

Serves the offline audit of fixtures/sample_snapshot.json as HTML + JSON.
Binds 0.0.0.0:$PORT (default 18765, override R13_DASHBOARD_PORT) so the
Arena preview proxy and local browser_probe both work. Read-only: it never
touches the Windows machine whose snapshot it displays.
"""

from __future__ import annotations

import html
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import MappingProxyType
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import audit_snapshot  # noqa: E402
import benchmark  # noqa: E402

SNAP: Path = ROOT / "fixtures" / "sample_snapshot.json"
CSS: str = (
    "body{font-family:system-ui,sans-serif;margin:2rem;background:#0b0f14;color:#e6edf3}"
    "table{border-collapse:collapse;width:100%}td,th{border:1px solid #30363d;padding:.5rem;vertical-align:top}"
    "code{background:#161b22;padding:.1rem .3rem}"
)


def _load_snapshot() -> dict[str, Any]:
    return json.loads(SNAP.read_text(encoding="utf-8"))


def build_report() -> dict[str, Any]:
    return audit_snapshot.audit(_load_snapshot())


def build_benchmark() -> dict[str, Any]:
    matrix = benchmark.run_matrix(365)
    return {
        "snapshot_dns_vs_stock": benchmark.score_snapshot(_load_snapshot())["dns_vs_stock"],
        "matrix_all_pass": matrix["all_pass"],
        "violations": len(matrix["violations"]),
        "per_scenario": {
            name: {"wins": verdict["wins"], "losses": verdict["losses"], "factors": verdict["factors"]}
            for name, verdict in matrix["scenario_verdicts"].items()
        },
    }


def render_html(report: dict[str, Any]) -> str:
    rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(str(f['code']))}</td>"
        f"<td>{html.escape(str(f['severity']))}</td>"
        f"<td>{html.escape(str(f['finding']))}</td>"
        f"<td>{html.escape(str(f['action']))}</td>"
        "</tr>"
        for f in report["findings"]
    )
    driver = html.escape(str(report["known_latest_driver"]))
    budget = html.escape(str(report["battery_6h_budget_w_at_85pct"]))
    count = html.escape(str(report["finding_count"]))
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        "<title>NetForge Reach13 Audit</title>"
        f"<style>{CSS}</style></head><body>"
        "<h1>NetForge Reach13 — snapshot audit</h1>"
        f"<p>Known latest RTL8822CE driver: <code>{driver}</code> · "
        f"6h battery budget at 85% health: <code>{budget} W</code> · "
        f"findings: <code>{count}</code></p>"
        "<table><thead><tr><th>Code</th><th>Severity</th><th>Finding</th><th>Action</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        '<p><a href="/api/report.json">/api/report.json</a> · '
        '<a href="/health">/health</a></p></body></html>'
    )


_HEALTH = MappingProxyType({"status": "ok", "service": "netforge-reach13-dashboard"})


class Handler(BaseHTTPRequestHandler):
    """Read-only GET handler: HTML report, JSON APIs, health probe."""

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write(f"dashboard {fmt % args}\n")

    def _send(self, body: str | bytes, ctype: str = "application/json", code: int = 200) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            self._send(render_html(build_report()), "text/html; charset=utf-8")
        elif self.path == "/api/report.json":
            self._send(json.dumps(build_report(), indent=2))
        elif self.path == "/api/benchmark.json":
            self._send(json.dumps(build_benchmark(), indent=2))
        elif self.path == "/health":
            self._send(json.dumps(dict(_HEALTH)))
        else:
            self._send(json.dumps({"error": "not found"}), code=404)


def main() -> int:
    port = int(os.environ.get("R13_DASHBOARD_PORT", "18765"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"dashboard listening on 0.0.0.0:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
