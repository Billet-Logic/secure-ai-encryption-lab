#!/usr/bin/env python3
"""
v0.4 — Lightweight Mock Ollama-Compatible AI Server for CT 103 (encryption-lab)

Pure Python 3 stdlib. Runs inside Room 2 sandbox CT 103 (198.51.100.20) so you can
safely rehearse Observe -> Encrypt -> Verify with Caddy HTTPS + Bearer Auth
before touching CT 100 (private-ai-node).

Usage:
  # Step 1 (OBSERVE plaintext briefly inside Room 2 only):
  python3 mock_ai_server.py --host 198.51.100.20 --port 11434

  # Step 2 (ENCRYPTED mode — locked to loopback behind Caddy HTTPS):
  python3 mock_ai_server.py --host 127.0.0.1 --port 11434
"""
from __future__ import annotations

import argparse
import http.server
import json
import sys


class MockOllamaHandler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path in ("/", "/api/tags"):
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "ct103-mock-ai",
                    "models": [{"name": "mock-secure-llm:latest"}],
                },
            )
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/api/generate":
            self._send_json(404, {"error": "use POST /api/generate or GET /api/tags"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(min(length, 65536))
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid json"})
            return
        prompt = str(data.get("prompt", ""))
        self._send_json(
            200,
            {
                "model": data.get("model", "mock-secure-llm:latest"),
                "response": f"[CT 103 Mock AI] Safely received prompt ({len(prompt)} chars).",
                "done": True,
            },
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Mock Ollama server for CT 103 sandbox.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind IP (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=11434, help="Bind port (default: 11434)")
    args = parser.parse_args()

    if args.host.startswith("192.0.2."):
        print("[!] Refusing to bind Room 2 mock server to Room 1 home LAN IP.", file=sys.stderr)
        return 1

    srv = http.server.ThreadingHTTPServer((args.host, args.port), MockOllamaHandler)
    print(f"[+] CT 103 Mock AI listening on http://{args.host}:{args.port} (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Mock AI stopped.")
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
