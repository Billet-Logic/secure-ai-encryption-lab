"""Automated verification tests for Milestone v1.0 (Supply-Chain Verifier & Dockerfile Linter)."""
from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

LAB_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB_ROOT / "v10_supply_chain"))

import check_dockerfile_hygiene as df_audit
import verify_artifact


class TestV10SupplyChainTools(unittest.TestCase):
    def test_verify_artifact_pass_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact = root / "sample-runtime.tar.gz"
            original_data = b"official-release-binary-bytes-v1.0.0"
            artifact.write_bytes(original_data)
            expected = hashlib.sha256(original_data).hexdigest()

            sums = root / "SHASUMS256.txt"
            sums.write_text(f"{expected}  sample-runtime.tar.gz\n", encoding="utf-8")

            # 1. Exact direct --sha256 match passes
            ok, comp, exp, _ = verify_artifact.verify_file(artifact, expected_sha256=expected)
            self.assertTrue(ok)
            self.assertEqual(comp, exp)

            # 2. Exact manifest --sums-file match passes
            ok_sum, _, _, _ = verify_artifact.verify_file(artifact, sums_file=sums)
            self.assertTrue(ok_sum)

            # 3. 1-byte tampering MUST fail loudly
            artifact.write_bytes(original_data[:-1] + b"X")
            ok_tampered, comp_bad, _, msg = verify_artifact.verify_file(artifact, sums_file=sums)
            self.assertFalse(ok_tampered)
            self.assertNotEqual(comp_bad, expected)
            self.assertIn("MISMATCH", msg)

    def test_dockerfile_hygiene_unhardened_vs_hardened(self) -> None:
        examples_dir = LAB_ROOT / "v10_supply_chain" / "examples"
        unhardened = examples_dir / "Dockerfile.unhardened"
        hardened = examples_dir / "Dockerfile.hardened"

        bad_findings = df_audit.audit_dockerfile(unhardened)
        rule_ids = {f.rule_id for f in bad_findings}
        for expected_rule in ("SC-001", "SC-002", "SC-003", "SC-004", "SC-005", "SC-006"):
            self.assertIn(
                expected_rule,
                rule_ids,
                f"Expected {expected_rule} to trigger on Dockerfile.unhardened; got {rule_ids}",
            )

        clean_findings = df_audit.audit_dockerfile(hardened)
        self.assertEqual(
            clean_findings,
            [],
            f"Expected 0 findings on Dockerfile.hardened, got: {clean_findings}",
        )

    def test_verify_artifact_bsd_windows_and_ambiguous_basename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            linux_dir = root / "linux" / "amd64"
            darwin_dir = root / "darwin" / "arm64"
            linux_dir.mkdir(parents=True)
            darwin_dir.mkdir(parents=True)

            linux_bin = linux_dir / "tool.tar.gz"
            darwin_bin = darwin_dir / "tool.tar.gz"
            standalone_copy = root / "tool.tar.gz"

            linux_data = b"linux-amd64-binary"
            darwin_data = b"darwin-arm64-binary"
            linux_bin.write_bytes(linux_data)
            darwin_bin.write_bytes(darwin_data)
            standalone_copy.write_bytes(linux_data)

            linux_hash = hashlib.sha256(linux_data).hexdigest()
            darwin_hash = hashlib.sha256(darwin_data).hexdigest()

            sums = root / "SHASUMS256.txt"
            sums.write_text(
                f"SHA256 (.\\linux\\amd64\\tool.tar.gz) = {linux_hash}\n"
                f"{darwin_hash}  ./darwin/arm64/tool.tar.gz\n",
                encoding="utf-8",
            )

            # Nested relative paths match exact normalized manifest entries
            ok_linux, _, _, _ = verify_artifact.verify_file(linux_bin, sums_file=sums)
            ok_darwin, _, _, _ = verify_artifact.verify_file(darwin_bin, sums_file=sums)
            self.assertTrue(ok_linux)
            self.assertTrue(ok_darwin)

            # Ambiguous basename copy in root MUST fail loudly rather than picking last line
            ok_ambig, _, _, msg = verify_artifact.verify_file(standalone_copy, sums_file=sums)
            self.assertFalse(ok_ambig)
            self.assertIn("Ambiguous basename", msg)

            # Explicit --manifest-name disambiguates cleanly
            ok_explicit, _, _, _ = verify_artifact.verify_file(
                standalone_copy,
                sums_file=sums,
                manifest_name="linux/amd64/tool.tar.gz",
            )
            self.assertTrue(ok_explicit)

    def test_dockerfile_hygiene_edge_cases(self) -> None:
        pin = "a" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. SC-001 self-alias bypass (`FROM ubuntu AS ubuntu`)
            df1 = root / "Dockerfile.self_alias"
            df1.write_text("FROM ubuntu AS ubuntu\nUSER nobody\n", encoding="utf-8")
            self.assertIn("SC-001", {f.rule_id for f in df_audit.audit_dockerfile(df1)})

            # 2. SC-002 multi-pipe, env wrapper, python3, process substitution, subshell
            for idx, run_line in enumerate(
                [
                    "RUN curl -fsSL https://example.com/a.sh | tee /tmp/a.sh | sh",
                    "RUN curl -fsSL https://example.com/a.sh | env FOO=1 bash",
                    "RUN wget -qO- https://example.com/a.py | python3",
                    "RUN bash <(curl -fsSL https://example.com/a.sh)",
                    'RUN sh -c "$(curl -fsSL https://example.com/a.sh)"',
                ]
            ):
                df2 = root / f"Dockerfile.pipe_{idx}"
                df2.write_text(
                    f"FROM debian:13-slim@sha256:{pin}\n{run_line}\nUSER nobody\n",
                    encoding="utf-8",
                )
                self.assertIn(
                    "SC-002",
                    {f.rule_id for f in df_audit.audit_dockerfile(df2)},
                    f"Expected SC-002 for: {run_line}",
                )

            # 3. SC-003 comment suppression must fail; unverified ADD URL must fail;
            #    checksummed ADD URL must pass
            df3 = root / "Dockerfile.comment_bypass"
            df3.write_text(
                f"FROM debian:13-slim@sha256:{pin}\n"
                "# sha256sum should never suppress unverified downloads\n"
                "RUN curl -fsSL -o /tmp/bin https://example.com/bin\n"
                "ADD https://example.com/archive.tar.gz /tmp/\n"
                "USER nobody\n",
                encoding="utf-8",
            )
            sc003_hits = [f for f in df_audit.audit_dockerfile(df3) if f.rule_id == "SC-003"]
            self.assertEqual(len(sc003_hits), 2)

            df3_ok = root / "Dockerfile.add_checksum_ok"
            df3_ok.write_text(
                f"FROM debian:13-slim@sha256:{pin}\n"
                f"ADD --checksum=sha256:{pin} https://example.com/archive.tar.gz /tmp/\n"
                "RUN echo start \\\n"
                "    # mid-continuation comment must be ignored\n"
                "    && echo done\n"
                "USER nobody\n",
                encoding="utf-8",
            )
            self.assertEqual(df_audit.audit_dockerfile(df3_ok), [])

            # 4. SC-004 JSON exec-form npm install + per-stage Go verify ordering
            df4 = root / "Dockerfile.sc004_edges"
            df4.write_text(
                f"FROM golang:1.23@sha256:{pin} AS s1\n"
                "RUN go mod verify\n"
                f"FROM golang:1.23@sha256:{pin} AS s2\n"
                "RUN go build ./...\n"
                'RUN ["npm", "install"]\n'
                "USER nobody\n",
                encoding="utf-8",
            )
            sc004_hits = [f for f in df_audit.audit_dockerfile(df4) if f.rule_id == "SC-004"]
            self.assertEqual(len(sc004_hits), 2)


if __name__ == "__main__":
    unittest.main()
