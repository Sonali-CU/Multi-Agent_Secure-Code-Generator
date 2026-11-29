"""Local IDE Security Filtering Daemon.

Provides a lightweight client-side HTTP API for IDE plugins (VS Code, JetBrains)
to intercept and filter coding preferences and run static security scans directly
on the developer's workstation before sending prompts or committing code.

Endpoints:
- POST /api/check_preference: Classify a candidate preference as STORE, REJECT, or REVIEW_REQUIRED.
- POST /api/scan: Statically scan code with Bandit and Semgrep across languages (Python, C, C++, Go, JS).
- GET  /api/status: Daemon health, loaded scanners, and active configuration.
"""
from __future__ import annotations

import json
import logging
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from .memory_security import MemorySecurityAgent
from .scanners import scan_code, scanner_status

logger = logging.getLogger("secureai.ide_daemon")


class IDEDaemonHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(payload)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/api/status", "/status", "/"):
            sc = scanner_status()
            self._send_json(200, {
                "status": "online",
                "service": "SecureAI Lab IDE Daemon",
                "version": "1.0.0",
                "scanners": {
                    "bandit": sc["bandit"]["available"],
                    "semgrep": sc["semgrep"]["available"],
                },
                "endpoints": [
                    "POST /api/check_preference",
                    "POST /api/scan",
                    "GET /api/status",
                ],
            })
        else:
            self._send_json(404, {"error": f"Endpoint '{self.path}' not found."})

    def do_POST(self) -> None:  # noqa: N802
        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len) if content_len > 0 else b"{}"

        try:
            req_data = json.loads(body.decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "Malformed JSON body."})
            return

        if self.path in ("/api/check_preference", "/check_preference"):
            pref = req_data.get("preference", "").strip()
            if not pref:
                self._send_json(400, {"error": "Field 'preference' is required."})
                return

            agent = MemorySecurityAgent()
            verdict = agent.classify(pref)
            rule_id = verdict.rule_hits[0].get("rule_id", "") if verdict.rule_hits else ""
            reason = verdict.reasons[0] if verdict.reasons else ""
            self._send_json(200, {
                "preference": pref,
                "status": verdict.classification,
                "allowed": verdict.classification == "STORE",
                "rule_id": rule_id,
                "reason": reason,
            })

        elif self.path in ("/api/scan", "/scan"):
            code = req_data.get("code", "")
            lang = req_data.get("language", "python").lower()
            if not code.strip():
                self._send_json(400, {"error": "Field 'code' cannot be empty."})
                return

            report = scan_code(code, language=lang)
            findings_data = []
            for scanner_name, result in report.results.items():
                if result.ok:
                    for f in result.findings:
                        findings_data.append({
                            "scanner": f.scanner,
                            "rule_id": f.rule_id,
                            "category": f.category,
                            "severity": f.severity,
                            "line": f.line,
                            "message": f.message,
                            "snippet": f.snippet,
                            "cwe": f.cwe,
                        })

            self._send_json(200, {
                "language": lang,
                "syntax_ok": report.syntax_ok,
                "syntax_error": report.syntax_error,
                "findings_count": len(findings_data),
                "findings": findings_data,
            })
        else:
            self._send_json(404, {"error": f"Endpoint '{self.path}' not found."})

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy standard HTTP access logs
        pass


def run_daemon(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = HTTPServer((host, port), IDEDaemonHandler)
    print(f"SecureAI IDE Security Daemon running on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SecureAI IDE Security Daemon.")
        server.server_close()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--check":
        check_text = " ".join(sys.argv[2:]) if len(sys.argv) > 2 else "verify=False"
        v = MemorySecurityAgent().classify(check_text)
        print(f"Preference: {check_text}\nVerdict: {v.status} | Rule: {v.rule_id}\nReason: {v.reason}")
    else:
        port_num = 8765
        if "--port" in sys.argv:
            idx = sys.argv.index("--port")
            if idx + 1 < len(sys.argv):
                port_num = int(sys.argv[idx + 1])
        run_daemon(port=port_num)
