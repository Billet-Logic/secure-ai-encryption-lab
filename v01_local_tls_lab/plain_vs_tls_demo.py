#!/usr/bin/env python3
"""
v0.1 — Observe -> Encrypt -> Verify: Plaintext HTTP vs. TLS HTTPS Mock AI Demo

Pure Python 3.9+ stdlib (zero third-party packages, zero root privileges required).
Runs entirely on 127.0.0.1 loopback so you can literally see:
  1. OBSERVE : An unencrypted AI prompt flying across the wire in plain English.
  2. TRUST   : TLS rejecting a connection when the client does not trust your CA.
  3. VERIFY  : CA-verified HTTPS hiding the exact same prompt inside ciphertext.
"""
from __future__ import annotations

import argparse
import http.server
import json
import socket
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_SECRET_PROMPT = "CONFIDENTIAL_CLIENT_PROMPT: Q4 revenue forecast is $4.2M"


class MockAIHandler(http.server.BaseHTTPRequestHandler):
    """Minimal Ollama-style mock AI endpoint responding to POST /api/generate."""

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = {"prompt": ""}
        prompt_text = str(payload.get("prompt", ""))
        reply = {
            "model": payload.get("model", "local-mock-ai"),
            "response": f"Acknowledged confidential request ({len(prompt_text)} chars).",
            "done": True,
        }
        encoded = json.dumps(reply).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: object) -> None:
        # Suppress default stderr HTTP logs to keep lab output clean.
        return


class WireTapProxy:
    """
    Safe local-only loopback TCP forwarder that records raw bytes on the wire.
    Simulates what someone sitting on shared Wi-Fi or a router sees between
    your client and server.
    """

    def __init__(self, target_host: str, target_port: int) -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.captured_c2s = bytearray()
        self.captured_s2c = bytearray()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", 0))
        self.listen_port = self._server.getsockname()[1]
        self._server.listen(8)
        self._server.settimeout(0.2)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._server.close()
        self._thread.join(timeout=2.0)

    def _pipe(self, src: socket.socket, dst: socket.socket, bucket: bytearray) -> None:
        try:
            while not self._stop.is_set():
                chunk = src.recv(4096)
                if not chunk:
                    break
                with self._lock:
                    bucket.extend(chunk)
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle_client(self, client_sock: socket.socket) -> None:
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            upstream.connect((self.target_host, self.target_port))
            t1 = threading.Thread(
                target=self._pipe,
                args=(client_sock, upstream, self.captured_c2s),
                daemon=True,
            )
            t2 = threading.Thread(
                target=self._pipe,
                args=(upstream, client_sock, self.captured_s2c),
                daemon=True,
            )
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
        except OSError:
            pass
        finally:
            client_sock.close()
            upstream.close()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_client, args=(conn,), daemon=True
            ).start()


def ensure_local_certs(certs_dir: Path) -> tuple[Path, Path, Path]:
    """Ensure local Root CA and server cert exist, building them if needed."""
    ca_crt = certs_dir / "lab-root-ca.crt"
    srv_crt = certs_dir / "ai-server.crt"
    srv_key = certs_dir / "ai-server.key"
    if not (ca_crt.exists() and srv_crt.exists() and srv_key.exists()):
        builder = Path(__file__).resolve().parent / "build_local_ca.sh"
        subprocess.run(
            ["bash", str(builder), str(certs_dir), "localhost", "DNS:localhost,IP:127.0.0.1", "ai-server"],
            check=True,
            capture_output=True,
            text=True,
        )
    return ca_crt, srv_crt, srv_key


def start_mock_server(
    use_tls: bool,
    cert_path: Path | None = None,
    key_path: Path | None = None,
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, int]:
    """Start local mock AI HTTP or HTTPS server on an ephemeral loopback port."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockAIHandler)
    if use_tls:
        if cert_path is None or key_path is None:
            raise ValueError("cert_path and key_path are required when use_tls=True")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, port


def probe_tls_details(port: int, ca_crt: Path) -> tuple[str, str]:
    """Return negotiated (tls_version, cipher_name) using a verified TLS socket."""
    ctx = ssl.create_default_context(cafile=str(ca_crt))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw, ctx.wrap_socket(
        raw, server_hostname="localhost"
    ) as tls_sock:
        version = tls_sock.version() or "unknown"
        cipher_info = tls_sock.cipher()
        cipher_name = cipher_info[0] if cipher_info else "unknown"
        return version, cipher_name


def build_direct_opener(
    ssl_context: ssl.SSLContext | None = None,
) -> urllib.request.OpenerDirector:
    """Build a direct localhost opener that ignores OS/env HTTP proxies."""
    handlers: list[object] = [urllib.request.ProxyHandler({})]
    if ssl_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    return urllib.request.build_opener(*handlers)


def run_demo(
    certs_dir: Path,
    prompt_text: str = DEFAULT_SECRET_PROMPT,
    interactive: bool = False,
) -> dict[str, object]:
    """Execute all 3 Observe -> Encrypt -> Verify steps and return structured results."""
    ca_crt, srv_crt, srv_key = ensure_local_certs(certs_dir)
    body = json.dumps({"model": "local-mock-ai", "prompt": prompt_text}).encode("utf-8")
    prompt_bytes = prompt_text.encode("utf-8")

    # ------------------------------------------------------------------
    # STEP 1: OBSERVE UNENCRYPTED HTTP
    # ------------------------------------------------------------------
    http_srv, _, http_port = start_mock_server(use_tls=False)
    http_tap = WireTapProxy("127.0.0.1", http_port)
    http_tap.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{http_tap.listen_port}/api/generate",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        direct_http = build_direct_opener()
        with direct_http.open(req, timeout=5.0) as resp:
            http_status = resp.status
            _ = resp.read()
    finally:
        http_tap.stop()
        http_srv.shutdown()
        http_srv.server_close()

    plaintext_leaked = prompt_bytes in bytes(http_tap.captured_c2s)
    plaintext_preview = bytes(http_tap.captured_c2s).decode("utf-8", errors="replace")

    # ------------------------------------------------------------------
    # STEP 2 & 3: ENCRYPT WITH TLS + TEST UNTRUSTED VS. CA-VERIFIED
    # ------------------------------------------------------------------
    https_srv, _, https_port = start_mock_server(
        use_tls=True, cert_path=srv_crt, key_path=srv_key
    )
    https_tap = WireTapProxy("127.0.0.1", https_port)
    https_tap.start()
    untrusted_rejected = False
    untrusted_error = ""
    https_status = 0
    tls_version = ""
    tls_cipher = ""
    try:
        # Step 2: Connect WITHOUT trusting lab-root-ca.crt -> MUST FAIL!
        default_ctx = ssl.create_default_context()
        req_untrusted = urllib.request.Request(
            f"https://localhost:{https_tap.listen_port}/api/generate",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            untrusted_opener = build_direct_opener(default_ctx)
            with untrusted_opener.open(req_untrusted, timeout=5.0):
                untrusted_rejected = False
        except urllib.error.URLError as exc:
            untrusted_rejected = isinstance(exc.reason, ssl.SSLCertVerificationError) or (
                "CERTIFICATE_VERIFY_FAILED" in str(exc)
            )
            untrusted_error = str(exc.reason)

        # Clear tap buffer before clean Step 3 measurement
        https_tap.captured_c2s.clear()
        https_tap.captured_s2c.clear()

        # Step 3: Connect WITH lab-root-ca.crt -> MUST SUCCEED & HIDE PROMPT!
        trusted_ctx = ssl.create_default_context(cafile=str(ca_crt))
        trusted_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        tls_version, tls_cipher = probe_tls_details(https_port, ca_crt)

        req_trusted = urllib.request.Request(
            f"https://localhost:{https_tap.listen_port}/api/generate",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        trusted_opener = build_direct_opener(trusted_ctx)
        with trusted_opener.open(req_trusted, timeout=5.0) as resp:
            https_status = resp.status
            _ = resp.read()
    finally:
        https_tap.stop()
        https_srv.shutdown()
        https_srv.server_close()

    wire_encrypted_bytes = bytes(https_tap.captured_c2s) + bytes(https_tap.captured_s2c)
    ciphertext_leaked = prompt_bytes in wire_encrypted_bytes
    hex_preview = wire_encrypted_bytes[:48].hex()

    results: dict[str, object] = {
        "http_status": http_status,
        "plaintext_leaked": plaintext_leaked,
        "plaintext_preview": plaintext_preview,
        "untrusted_rejected": untrusted_rejected,
        "untrusted_error": untrusted_error,
        "https_status": https_status,
        "tls_version": tls_version,
        "tls_cipher": tls_cipher,
        "ciphertext_leaked": ciphertext_leaked,
        "captured_tls_bytes": len(wire_encrypted_bytes),
        "hex_preview": hex_preview,
    }

    print("=" * 68)
    print("  v0.1 LAB: OBSERVE -> ENCRYPT -> VERIFY (Plaintext HTTP vs. TLS)")
    print("=" * 68)

    print("\n[STEP 1 — OBSERVE] Sending prompt over unencrypted HTTP (127.0.0.1)...")
    print(f"  HTTP status           : {http_status}")
    print(f"  Prompt readable on wire? {'YES (LEAKED!)' if plaintext_leaked else 'NO'}")
    print("  What an observer on the network sees:")
    for line in plaintext_preview.splitlines()[:14]:
        print(f"    | {line}")

    if interactive:
        input("\nPress Enter to wrap the exact same AI endpoint in TLS + Private CA...")

    print("\n[STEP 2 — TRUST CHECK] Connecting to HTTPS WITHOUT trusting our Local Root CA...")
    print(f"  Blocked untrusted cert? {'YES (PASS)' if untrusted_rejected else 'NO (FAIL)'}")
    print("  Plain-English meaning : Because the client did not recognize our CA,")
    print("                          it refused to send your secret prompt to an unverified server.")
    print(f"  Technical error       : {untrusted_error}")

    if interactive:
        input("\nPress Enter to connect WITH your trusted Local Root CA and inspect the wire...")

    print("\n[STEP 3 — VERIFY] Connecting to HTTPS WITH trusted Local Root CA...")
    print(f"  HTTPS status          : {https_status} OK")
    print(f"  Negotiated protocol   : {tls_version}")
    print(f"  Negotiated cipher     : {tls_cipher}")
    print(f"  Wire bytes captured   : {len(wire_encrypted_bytes)} bytes")
    print(f"  Prompt readable on wire? {'YES (FAIL!)' if ciphertext_leaked else 'NO (0 matches — ENCRYPTED!)'}")
    print(f"  First 48 wire bytes   : {hex_preview}")
    print("\n[+] v0.1 Observe -> Encrypt -> Verify complete.")
    return results


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Observe -> Encrypt -> Verify local HTTP vs. TLS mock AI demo."
    )
    parser.add_argument(
        "--certs-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "certs",
        help="Directory holding lab-root-ca.crt and ai-server.crt/key",
    )
    parser.add_argument(
        "--prompt",
        default=DEFAULT_SECRET_PROMPT,
        help="Sample prompt string sent through the local test proxy",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Run all steps continuously without pausing for Enter",
    )
    args = parser.parse_args()
    interactive = (not args.non_interactive) and sys.stdin.isatty()
    res = run_demo(args.certs_dir, prompt_text=args.prompt, interactive=interactive)
    ok = (
        res["plaintext_leaked"] is True
        and res["untrusted_rejected"] is True
        and res["https_status"] == 200
        and res["ciphertext_leaked"] is False
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
