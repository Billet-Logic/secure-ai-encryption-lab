"""Automated Day-1 verification tests for Milestone v0.1 (Local CA & TLS Lab)."""
from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LAB_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB_ROOT / "v01_local_tls_lab"))

import plain_vs_tls_demo as tls_demo


class TestV01LocalTlsLab(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.certs_dir = Path(self.tmp_dir.name) / "certs"
        self.builder = LAB_ROOT / "v01_local_tls_lab" / "build_local_ca.sh"

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_build_local_ca_permissions_and_chain(self) -> None:
        proc = subprocess.run(
            [
                "bash",
                str(self.builder),
                str(self.certs_dir),
                "localhost",
                "DNS:localhost,IP:127.0.0.1",
                "ai-server",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK", proc.stdout)

        ca_key = self.certs_dir / "lab-root-ca.key"
        srv_key = self.certs_dir / "ai-server.key"
        ca_crt = self.certs_dir / "lab-root-ca.crt"
        srv_crt = self.certs_dir / "ai-server.crt"

        for p in (ca_key, srv_key, ca_crt, srv_crt):
            self.assertTrue(p.exists(), f"Missing generated artifact: {p}")

        # Verify owner-only 0600 permissions on private keys
        self.assertEqual(stat.S_IMODE(os.stat(ca_key).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(srv_key).st_mode), 0o600)

        # Verify SAN extension is embedded in the leaf cert
        x509_out = subprocess.run(
            ["openssl", "x509", "-in", str(srv_crt), "-noout", "-text"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("DNS:localhost", x509_out)
        self.assertIn("IP Address:127.0.0.1", x509_out)

    def test_observe_encrypt_verify_demo(self) -> None:
        secret = "UNIQUE_AI_SECRET_TOKEN_987654"
        results = tls_demo.run_demo(
            self.certs_dir,
            prompt_text=secret,
            interactive=False,
        )
        # Step 1: Unencrypted HTTP MUST expose the secret on the local tap
        self.assertEqual(results["http_status"], 200)
        self.assertTrue(results["plaintext_leaked"])

        # Step 2: Untrusted TLS client MUST reject the custom CA certificate
        self.assertTrue(results["untrusted_rejected"])

        # Step 3: CA-trusted TLS client MUST succeed and hide all plaintext
        self.assertEqual(results["https_status"], 200)
        self.assertIn(results["tls_version"], ("TLSv1.2", "TLSv1.3"))
        self.assertFalse(results["ciphertext_leaked"])
        self.assertGreater(int(results["captured_tls_bytes"]), 100)


if __name__ == "__main__":
    unittest.main()
