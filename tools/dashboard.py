#!/usr/bin/env python3
"""Stdlib HTTP dashboard for the Reach13 audit report.

Serves the offline audit of fixtures/sample_snapshot.json as HTML + JSON.
Binds 0.0.0.0:$PORT (default 18765, override R13_DASHBOARD_PORT) so the
Arena preview proxy and local browser_probe both work. Read-only: it never
touches the Windows machine whose snapshot it displays.
"""
import html
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import audit_snapshot  # noqa: E402
import benchmark  # noqa: E402

SNAP = ROOT / "fixtures" / "sample_snapshot.json"


def build_report():
    snap = json.loads(SNAP.read_text(encoding="utf-8"))
    return audit_snapshot.audit(snap)


def build_benchmark():
    snap = json.loads(SNAP.read_text(encoding="utf-8"))
    matrix = benchmark.run_matrix(365)
    return {
        "snapshot_dns_vs_stock": benchmark.score_snapshot(snap)["dns_vs_stock"],
        "matrix_all_pass": matrix["all_pass"],
        "violations": len(matrix["violations"]),
        "per_scenario": {k: {"wins": v["wins"], "losses": v["losses"], "factors": v["factors"]}
                         for k, v in matrix["scenario_verdicts"].items()},
    }


def render_html(report):
    rows = "\n".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            html.escape(f["code"]), html.escape(f["severity"]),
            html.escape(f["finding"]), html.escape(f["action"]))
        for f in report["findings"])
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>NetForge Reach13 Audit</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:2rem;background:#0b0f14;color:#e6edf3}"
        "table{border-collapse:collapse;width:100%}td,th{border:1px solid #30363d;padding:.5rem;vertical-align:top}"
        "code{background:#161b22;padding:.1rem .3rem}</style></head><body>"
        "<h1>NetForge Reach13 — snapshot audit</h1>"
        "<p>Known latest RTL8822CE driver: <code>" + html.escape(report["known_latest_driver"]) + "</code> · "
        "6h battery budget at 85% health: <code>" + str(report["battery_6h_budget_w_at_85pct"]) + " W</code> · "
        "findings: <code>" + str(report["finding_count"]) + "</code></p>"
        "<table><thead><tr><th>Code</th><th>Severity</th><th>Finding</th><th>Action</th></tr></thead>"
        "<tbody>" + rows + "</tbody></table>"
        "<p><a href=\"/api/report.json\">/api/report.json</a> · "
        "<a href=\"/health\">/health</a></p></body></html>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("dashboard %s\n" % (fmt % args))

    def _send(self, body, ctype="application/json", code=200):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(render_html(build_report()), "text/html; charset=utf-8")
        elif self.path == "/api/report.json":
            self._send(json.dumps(build_report(), indent=2))
        elif self.path == "/api/benchmark.json":
            self._send(json.dumps(build_benchmark(), indent=2))
        elif self.path == "/health":
            self._send(json.dumps({"status": "ok", "service": "netforge-reach13-dashboard"}))
        else:
            self._send(json.dumps({"error": "not found"}), code=404)


def main():
    port = int(os.environ.get("R13_DASHBOARD_PORT", "18765"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print("dashboard listening on 0.0.0.0:%d" % port, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
