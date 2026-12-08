"""Automated contract tests for Milestone v0.5 (AI Node Caddyfile & Offline PKI)."""
from __future__ import annotations

import os
import stat
import subprocess
import unittest
from datetime import datetime
from pathlib import Path

LAB_ROOT = Path(__file__).resolve().parent.parent
CADDYFILE_CT103 = LAB_ROOT / "v04_ct103_sandbox" / "Caddyfile.ct103"
CADDYFILE_AI_NODE = LAB_ROOT / "v05_ai_node_https" / "Caddyfile.ai-node"
AI_NODE_CERTS_DIR = LAB_ROOT / "certs" / "ai-node"
GITIGNORE_PATH = LAB_ROOT / ".gitignore"


class TestV05AiNodeConfig(unittest.TestCase):
    def test_caddyfile_ai_node_contract(self) -> None:
        self.assertTrue(
            CADDYFILE_AI_NODE.is_file(),
            f"Missing Caddyfile.ai-node at {CADDYFILE_AI_NODE}",
        )
        raw = CADDYFILE_AI_NODE.read_text(encoding="utf-8")
        # Strip inline/full-line comments so directives must be active, not commented out.
        active_lines = [line.split("#", 1)[0].strip() for line in raw.splitlines()]
        active_text = "\n".join(line for line in active_lines if line)

        # Global options: auto_https off & admin off
        self.assertRegex(active_text, r"(?m)^auto_https\s+off$")
        self.assertRegex(active_text, r"(?m)^admin\s+off$")

        # Site block serves both LAN IP and .local hostname on :8443
        site_headers = [
            line for line in active_lines if line.endswith("{") and "https://" in line
        ]
        self.assertTrue(
            any(
                "https://192.0.2.20:8443" in h
                and "https://private-ai-node.local:8443" in h
                for h in site_headers
            ),
            f"Expected site header serving both https://192.0.2.20:8443 and "
            f"https://private-ai-node.local:8443; found {site_headers}",
        )

        # TLS cert, key, and protocol floor/ceiling
        self.assertRegex(
            active_text,
            r"(?m)^tls\s+/etc/caddy/certs/ai-server\.crt\s+/etc/caddy/certs/ai-server\.key\s*\{",
        )
        self.assertRegex(active_text, r"(?m)^protocols\s+tls1\.2\s+tls1\.3$")

        # Bearer token guard returning HTTP 401
        self.assertIn("Bearer {$AI_API_TOKEN}", active_text)
        self.assertRegex(
            active_text,
            r'(?m)^not\s+header\s+Authorization\s+"Bearer \{\$AI_API_TOKEN\}"$',
        )
        self.assertRegex(active_text, r"(?m)^respond\s+@unauthorized\s+.+\s+401$")

        # Upstream Ollama reverse proxy with Host rewrite for allowedHostsMiddleware
        self.assertRegex(active_text, r"(?m)^reverse_proxy\s+127\.0\.0\.1:11434\s*\{")
        self.assertRegex(active_text, r"(?m)^header_up\s+Host\s+127\.0\.0\.1:11434$")

    def test_caddyfile_ct103_contract(self) -> None:
        self.assertTrue(
            CADDYFILE_CT103.is_file(),
            f"Missing Caddyfile.ct103 at {CADDYFILE_CT103}",
        )
        raw = CADDYFILE_CT103.read_text(encoding="utf-8")
        active_lines = [line.split("#", 1)[0].strip() for line in raw.splitlines()]
        active_text = "\n".join(line for line in active_lines if line)

        self.assertRegex(active_text, r"(?m)^auto_https\s+off$")
        self.assertRegex(active_text, r"(?m)^admin\s+off$")
        self.assertRegex(active_text, r"(?m)^http://198\.51\.100\.20:8080\s*\{$")
        self.assertRegex(
            active_text, r"(?m)^redir\s+https://198\.51\.100\.20:8443\{uri\}\s+permanent$"
        )
        self.assertRegex(active_text, r"(?m)^https://198\.51\.100\.20:8443\s*\{$")
        self.assertRegex(
            active_text,
            r"(?m)^tls\s+/etc/caddy/certs/ct103-server\.crt\s+/etc/caddy/certs/ct103-server\.key\s*\{",
        )
        self.assertRegex(active_text, r"(?m)^protocols\s+tls1\.2\s+tls1\.3$")
        self.assertRegex(
            active_text,
            r'(?m)^not\s+header\s+Authorization\s+"Bearer \{\$AI_API_TOKEN\}"$',
        )
        self.assertRegex(active_text, r"(?m)^respond\s+@unauthorized\s+.+\s+401$")
        self.assertRegex(active_text, r"(?m)^reverse_proxy\s+127\.0\.0\.1:11434$")

    def test_ai_node_pki_artifacts_permissions_and_san(self) -> None:
        if not AI_NODE_CERTS_DIR.is_dir():
            self.skipTest(
                f"Local offline PKI directory not present ({AI_NODE_CERTS_DIR}); "
                "certs/ is intentionally gitignored."
            )
        self.assertEqual(
            stat.S_IMODE(os.stat(AI_NODE_CERTS_DIR).st_mode),
            0o700,
            f"Expected {AI_NODE_CERTS_DIR} to have mode 0700",
        )

        ca_key = AI_NODE_CERTS_DIR / "lab-root-ca.key"
        ca_crt = AI_NODE_CERTS_DIR / "lab-root-ca.crt"
        ai_node_ca_crt = AI_NODE_CERTS_DIR / "ai-node-root-ca.crt"
        srv_key = AI_NODE_CERTS_DIR / "ai-server.key"
        srv_crt = AI_NODE_CERTS_DIR / "ai-server.crt"

        for artifact in (ca_key, ca_crt, ai_node_ca_crt, srv_key, srv_crt):
            self.assertTrue(artifact.is_file(), f"Missing PKI artifact: {artifact}")

        # Private keys MUST be owner-only 0600; public certs MUST be 0644
        for key_path in (ca_key, srv_key):
            self.assertEqual(
                stat.S_IMODE(os.stat(key_path).st_mode),
                0o600,
                f"Expected private key {key_path} to have mode 0600",
            )
        for crt_path in (ca_crt, ai_node_ca_crt, srv_crt):
            self.assertEqual(
                stat.S_IMODE(os.stat(crt_path).st_mode),
                0o644,
                f"Expected certificate {crt_path} to have mode 0644",
            )

        # Distinct AirDrop copy must be byte-for-byte identical to lab-root-ca.crt
        self.assertEqual(
            ai_node_ca_crt.read_bytes(),
            ca_crt.read_bytes(),
            "ai-node-root-ca.crt bytes do not match lab-root-ca.crt",
        )

        # Verify leaf certificate chain against ai-node-root-ca.crt
        verify_proc = subprocess.run(
            ["openssl", "verify", "-CAfile", str(ai_node_ca_crt), str(srv_crt)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            verify_proc.returncode,
            0,
            f"openssl verify failed: {verify_proc.stdout} {verify_proc.stderr}",
        )
        self.assertIn("OK", verify_proc.stdout)

        # Inspect X.509 extensions & SANs
        x509_text = subprocess.run(
            ["openssl", "x509", "-in", str(srv_crt), "-noout", "-text"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("CA:FALSE", x509_text)
        self.assertIn("TLS Web Server Authentication", x509_text)
        self.assertIn("IP Address:192.0.2.20", x509_text)
        self.assertIn("DNS:private-ai-node.local", x509_text)

        # Verify Apple HT210176 leaf validity span (365 days, strictly <= 398 days)
        dates_out = subprocess.run(
            ["openssl", "x509", "-in", str(srv_crt), "-noout", "-dates"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        parsed = {}
        for line in dates_out.strip().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                parsed[k.strip()] = " ".join(v.strip().split())
        self.assertIn("notBefore", parsed)
        self.assertIn("notAfter", parsed)
        not_before = datetime.strptime(parsed["notBefore"], "%b %d %H:%M:%S %Y %Z")
        not_after = datetime.strptime(parsed["notAfter"], "%b %d %H:%M:%S %Y %Z")
        span = not_after - not_before
        self.assertEqual(span.days, 365)
        self.assertLessEqual(span.total_seconds() / 86400.0, 398.0)

    def test_gitignore_blocks_private_keys_and_certs(self) -> None:
        self.assertTrue(GITIGNORE_PATH.is_file(), f"Missing .gitignore at {GITIGNORE_PATH}")
        patterns = {
            line.strip()
            for line in GITIGNORE_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for required_pattern in ("certs/", "*.key", "*.crt", "*.srl", ".env"):
            self.assertIn(
                required_pattern,
                patterns,
                f"Expected {required_pattern!r} in .gitignore; found {sorted(patterns)}",
            )


if __name__ == "__main__":
    unittest.main()
