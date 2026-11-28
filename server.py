"""HTTP server serving the single-file UI and Helpdesk REST API."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from engine import HelpdeskEngine
from llm import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent
ENGINE = HelpdeskEngine()


class HelpdeskHandler(BaseHTTPRequestHandler):
    """Serve index.html and JSON API endpoints."""

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, path: Path) -> None:
        if not path.exists():
            self.send_error(HTTPStatus.NOT_FOUND, "index.html not found")
            return
        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/", "/index.html"):
            self._send_html(ROOT_DIR / "index.html")
        elif self.path == "/api/state":
            self._send_json(ENGINE.get_dashboard_state())
        elif self.path == "/api/health":
            load_dotenv()
            self._send_json(
                {
                    "status": "ok",
                    "gemini_configured": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
                    "gemini_model": os.environ.get("GEMINI_MODEL", ENGINE.policy["llm"]["default_model"]),
                }
            )
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Unknown route")

    def do_POST(self) -> None:  # noqa: N802
        try:
            body = self._read_json()
        except json.JSONDecodeError:
            self._send_json({"error": "Invalid JSON body"}, status=400)
            return

        if self.path == "/api/chat":
            user = str(body.get("user", "")).strip()
            message = str(body.get("message", "")).strip()
            simulate_timeout = bool(body.get("simulate_timeout", False))
            if not user or not message:
                self._send_json({"error": "Both 'user' and 'message' are required."}, status=400)
                return
            self._send_json(
                ENGINE.handle_message(
                    logged_in_user=user,
                    message=message,
                    simulate_timeout_after_create=simulate_timeout,
                )
            )
            return

        if self.path == "/api/tickets/escalate":
            conv_id = str(body.get("conversation_id", "")).strip()
            if not conv_id:
                self._send_json({"error": "'conversation_id' is required."}, status=400)
                return
            try:
                self._send_json(ENGINE.escalate_ticket(conv_id))
            except KeyError as exc:
                self._send_json({"error": str(exc)}, status=404)
            return

        if self.path == "/api/conversations/override":
            conv_id = str(body.get("conversation_id", "")).strip()
            if not conv_id:
                self._send_json({"error": "'conversation_id' is required."}, status=400)
                return
            try:
                self._send_json(
                    ENGINE.override_decision(
                        conversation_id=conv_id,
                        actor=str(body.get("actor", "")),
                        category=body.get("category"),
                        priority=body.get("priority"),
                        outcome=body.get("outcome"),
                        reason=str(body.get("reason", "")),
                    )
                )
            except KeyError as exc:
                self._send_json({"error": str(exc)}, status=404)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
            return

        self._send_json({"error": "Unknown POST route"}, status=404)

    def log_message(self, format: str, *args: Any) -> None:
        return


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    server = ThreadingHTTPServer((host, port), HelpdeskHandler)
    print(f"IT Helpdesk AI Assistant running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server(
        host=os.environ.get("HELPDESK_HOST", "127.0.0.1"),
        port=int(os.environ.get("HELPDESK_PORT", "8000")),
    )
