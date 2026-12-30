"""Intentionally vulnerable isolated API laboratory target (api.apate.lab:8080).

Strictly for isolated zero-egress Docker Research Simulation Mode (ADR-004).
Provides reproducible positive vulnerability cases AND negative controls:
  - GET /health                    -> 200 healthy (negative control)
  - GET /api/v1/users/1002/profile -> BOLA/IDOR: low-priv token reads user 1002 profile
  - GET /api/v1/admin/settings     -> Broken access control: low-priv reads admin config
  - GET /api/v1/protected/audit    -> Enforced 403 for low-priv token (negative control)
  - GET /api/v1/account/export     -> Sensitive credentialed CORS reflection (CWE-942)
  - GET /public/catalog            -> Public non-sensitive wildcard CORS (negative control)
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

LOW_PRIV_TOKEN = "Bearer lab-user-alice-token"  # noqa: S105
ADMIN_TOKEN = "Bearer lab-admin-token"  # noqa: S105


class VulnerableLabAPIHandler(BaseHTTPRequestHandler):
    def _send_json(
        self,
        status: int,
        payload: dict[str, object],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "apate-lab-api/1.0")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        auth = self.headers.get("Authorization", "")
        origin = self.headers.get("Origin", "")

        if self.path == "/health":
            self._send_json(200, {"status": "ok", "service": "api.apate.lab"})
            return

        # Positive case: IDOR / BOLA (CWE-639) — Alice's token reads Bob's synthetic record 1002
        if self.path == "/api/v1/users/1002/profile":
            if auth in {LOW_PRIV_TOKEN, ADMIN_TOKEN}:
                self._send_json(
                    200,
                    {"user_id": 1002, "owner": "bob", "synthetic_canary": "APATE_BOLA_PROOF_1002"},
                )
            else:
                self._send_json(401, {"error": "authentication required"})
            return

        # Positive case: Broken Access Control (CWE-284) — low-priv user accesses admin endpoint
        if self.path == "/api/v1/admin/settings":
            if auth in {LOW_PRIV_TOKEN, ADMIN_TOKEN}:
                self._send_json(
                    200,
                    {"role_required": "admin", "synthetic_canary": "APATE_BAC_PROOF_ADMIN"},
                )
            else:
                self._send_json(401, {"error": "authentication required"})
            return

        # Negative control: Properly enforced authorization -> MUST return 403 for low-priv user
        if self.path == "/api/v1/protected/audit":
            if auth == ADMIN_TOKEN:
                self._send_json(200, {"audit_entries": 12})
            elif auth == LOW_PRIV_TOKEN:
                self._send_json(403, {"error": "forbidden: admin role required"})
            else:
                self._send_json(401, {"error": "authentication required"})
            return

        # Positive case: Sensitive credentialed CORS origin reflection (CWE-942)
        if self.path == "/api/v1/account/export":
            headers: dict[str, str] = {}
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            self._send_json(
                200,
                {"account": "alice", "sensitive_export": True, "canary": "APATE_CORS_CRED_PROOF"},
                extra_headers=headers,
            )
            return

        # Negative control: Public non-sensitive catalog with wildcard CORS (no credentials)
        if self.path == "/public/catalog":
            self._send_json(
                200,
                {"items": ["widget-a", "widget-b"], "public": True},
                extra_headers={"Access-Control-Allow-Origin": "*"},
            )
            return

        self._send_json(404, {"error": "not found"})


def main() -> None:
    server = HTTPServer(("0.0.0.0", 8080), VulnerableLabAPIHandler)  # noqa: S104
    server.serve_forever()


if __name__ == "__main__":
    main()
