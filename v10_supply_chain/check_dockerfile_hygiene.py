#!/usr/bin/env python3
"""
v1.0 — Static Dockerfile Supply-Chain Hygiene Auditor (DevSecOps)

Pure Python 3.9+ stdlib. Audits any legitimate project's Dockerfile BEFORE you
build or deploy it, checking for common software supply-chain hazards:
  - SC-001 (HIGH)   : Base image not pinned to an immutable @sha256:... digest
  - SC-002 (HIGH)   : Unverified pipe-to-shell download (curl/wget | sh/bash)
  - SC-003 (HIGH)   : Remote binary/archive fetch without checksum or GPG verification
  - SC-004 (MEDIUM) : Unpinned dependency install (npm install instead of npm ci,
                      or go build without go mod verify)
  - SC-005 (MEDIUM) : Suspicious auto-update / silent self-update flags
  - SC-006 (MEDIUM) : Final container stage runs as root (missing non-root USER)

Exit code: 0 if clean (0 findings), 1 if any findings are flagged.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class Finding:
    rule_id: str
    severity: str
    line: int
    message: str
    snippet: str


DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}\b")
PIPE_SHELL_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n]*\|\s*(?:(?:sudo|env(?:\s+[A-Za-z_]\w*=\S+)*)\s+)*"
    r"(?:(?:ba|da|z|a)?sh|python3?|perl)\b)"
    r"|(?:\b(?:ba|da|z|a)?sh\b[^\n]*(?:<\(\s*(?:curl|wget)\b|-c\s+[\"']?\$\(\s*(?:curl|wget)\b))",
    re.IGNORECASE,
)
REMOTE_FETCH_RE = re.compile(r"\b(?:curl|wget)\b[^\n]*(?:https?://\S+)", re.IGNORECASE)
ADD_URL_RE = re.compile(r"^ADD\b(?:\s+--\S+)*\s+https?://\S+", re.IGNORECASE)
ADD_CHECKSUM_RE = re.compile(r"--checksum=sha256:[0-9a-fA-F]{64}\b", re.IGNORECASE)
VERIFY_WORD_RE = re.compile(
    r"\b(?:sha256sum|shasum|gpg\s+--verify|gpgv|cosign\s+verify)\b", re.IGNORECASE
)
AUTO_UPDATE_RE = re.compile(
    r"(?:--auto-update|self-update|check-update|AUTO_UPDATE\s*=\s*true)", re.IGNORECASE
)
NPM_INSTALL_RE = re.compile(r"\bnpm\s+(?:i|install)\b")
GO_BUILD_RE = re.compile(r"\bgo\s+build\b")
GO_VERIFY_RE = re.compile(r"\bgo\s+mod\s+verify\b")


def join_continuations(raw_text: str) -> list[tuple[int, str]]:
    """Collapse Dockerfile backslash continuations, ignoring comment lines inside them."""
    logical_lines: list[tuple[int, str]] = []
    buf = ""
    start_line = 0
    for idx, raw in enumerate(raw_text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not buf:
            start_line = idx
        if stripped.endswith("\\"):
            buf += stripped[:-1].rstrip() + " "
        else:
            buf += stripped
            logical_lines.append((start_line, buf.strip()))
            buf = ""
    if buf:
        logical_lines.append((start_line, buf.strip()))
    return logical_lines


def _extract_run_command(stmt: str) -> str:
    """Return the shell/command payload of a RUN instruction, normalizing JSON exec form."""
    body = stmt.split(None, 1)[1].strip() if " " in stmt else ""
    # Skip leading BuildKit mount/network/security flags like --mount=...
    while body.startswith("--"):
        parts = body.split(None, 1)
        body = parts[1].strip() if len(parts) > 1 else ""
    if body.startswith("[") and body.endswith("]"):
        try:
            parsed = json.loads(body)
            if isinstance(parsed, list) and all(isinstance(x, str) for x in parsed):
                return " ".join(parsed)
        except json.JSONDecodeError:
            pass
    return body


def audit_dockerfile(dockerfile_path: Path) -> list[Finding]:
    """Run all supply-chain hygiene checks against a Dockerfile and return findings."""
    text = dockerfile_path.read_text(encoding="utf-8", errors="replace")
    logical = join_continuations(text)
    findings: list[Finding] = []

    stage_aliases: set[str] = set()
    final_stage_users: list[str] = []
    stage_go_build_without_verify: list[int] = []
    stage_has_go_verify = False

    for idx_stmt, (line_no, stmt) in enumerate(logical):
        upper = stmt.upper()

        # Track FROM stages and check immutable @sha256 digest pinning
        if upper.startswith("FROM "):
            final_stage_users = []  # Reset USER tracking for each new stage
            stage_has_go_verify = False  # Reset Go verify tracking per stage
            parts = stmt.split()
            idx = 1
            while idx < len(parts) and parts[idx].startswith("--"):
                idx += 1
            if idx < len(parts):
                image_ref = parts[idx]
                # Check BEFORE registering this stage's alias so `FROM ubuntu AS ubuntu` cannot self-bypass
                if (
                    image_ref.lower() != "scratch"
                    and image_ref.lower() not in stage_aliases
                    and not DIGEST_RE.search(image_ref)
                ):
                    findings.append(
                        Finding(
                            rule_id="SC-001",
                            severity="HIGH",
                            line=line_no,
                            message=(
                                "Base image is not pinned by immutable @sha256 digest "
                                "(mutable tags can change upstream silently)."
                            ),
                            snippet=stmt[:110],
                        )
                    )
                for pos in range(idx + 1, len(parts) - 1):
                    if parts[pos].upper() == "AS":
                        stage_aliases.add(parts[pos + 1].lower())

        # Track non-root USER in current/final stage
        if upper.startswith("USER "):
            user_val = stmt.split(None, 1)[1].strip().split(":")[0].lower()
            final_stage_users.append(user_val)

        # Flag unverified remote ADD https://... without --checksum=sha256:...
        if ADD_URL_RE.match(stmt) and not ADD_CHECKSUM_RE.search(stmt):
            findings.append(
                Finding(
                    rule_id="SC-003",
                    severity="HIGH",
                    line=line_no,
                    message=(
                        "ADD fetches a remote URL without --checksum=sha256:... verification."
                    ),
                    snippet=stmt[:110],
                )
            )

        run_cmd = _extract_run_command(stmt) if upper.startswith("RUN ") else ""

        # Flag pipe-to-shell / subshell remote execution
        if run_cmd and PIPE_SHELL_RE.search(run_cmd):
            findings.append(
                Finding(
                    rule_id="SC-002",
                    severity="HIGH",
                    line=line_no,
                    message=(
                        "Pipes or passes a remote download directly into a shell/interpreter "
                        "without verifying its signature or SHA-256 checksum first."
                    ),
                    snippet=stmt[:110],
                )
            )
        elif run_cmd and REMOTE_FETCH_RE.search(run_cmd):
            # Require verification in the same RUN or immediately following RUN in the same stage
            next_run_verifies = False
            if idx_stmt + 1 < len(logical):
                next_stmt = logical[idx_stmt + 1][1]
                if next_stmt.upper().startswith("RUN "):
                    next_run_verifies = bool(VERIFY_WORD_RE.search(_extract_run_command(next_stmt)))
            if not VERIFY_WORD_RE.search(run_cmd) and not next_run_verifies:
                findings.append(
                    Finding(
                        rule_id="SC-003",
                        severity="HIGH",
                        line=line_no,
                        message=(
                            "Downloads a remote URL during build without sha256sum/shasum "
                            "or GPG/Cosign verification in the same or next RUN step."
                        ),
                        snippet=stmt[:110],
                    )
                )

        # Flag npm install instead of locked npm ci (both shell form and JSON exec form)
        if run_cmd and NPM_INSTALL_RE.search(run_cmd):
            findings.append(
                Finding(
                    rule_id="SC-004",
                    severity="MEDIUM",
                    line=line_no,
                    message=(
                        "Uses 'npm install' instead of locked 'npm ci' (npm ci enforces "
                        "exact package-lock.json hashes)."
                    ),
                    snippet=stmt[:110],
                )
            )

        # Require go mod verify before (or in the same RUN as) go build within the same stage
        if run_cmd and GO_VERIFY_RE.search(run_cmd):
            stage_has_go_verify = True
        if run_cmd and GO_BUILD_RE.search(run_cmd) and not stage_has_go_verify:
            stage_go_build_without_verify.append(line_no)

        # Flag suspicious auto-update flags or scripts
        check_target = run_cmd if run_cmd else stmt
        if AUTO_UPDATE_RE.search(check_target):
            findings.append(
                Finding(
                    rule_id="SC-005",
                    severity="MEDIUM",
                    line=line_no,
                    message=(
                        "Auto-update or self-update mechanism detected; disable silent "
                        "runtime updates and rebuild verified pinned images instead."
                    ),
                    snippet=stmt[:110],
                )
            )

    for go_line in stage_go_build_without_verify:
        findings.append(
            Finding(
                rule_id="SC-004",
                severity="MEDIUM",
                line=go_line,
                message=(
                    "Runs 'go build' without prior 'go mod verify' in the same stage "
                    "(verify module hashes against go.sum before compiling)."
                ),
                snippet="go build (missing prior 'go mod verify')",
            )
        )

    if not final_stage_users or final_stage_users[-1] in ("root", "0"):
        findings.append(
            Finding(
                rule_id="SC-006",
                severity="MEDIUM",
                line=logical[-1][0] if logical else 1,
                message=(
                    "Final container stage runs as root (add a dedicated non-root USER "
                    "directive for least-privilege execution)."
                ),
                snippet="Missing non-root USER in final stage",
            )
        )

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit a Dockerfile for software supply-chain security hygiene."
    )
    parser.add_argument("dockerfile", type=Path, help="Path to Dockerfile to audit")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    args = parser.parse_args()

    if not args.dockerfile.is_file():
        print(f"[!] File not found: {args.dockerfile}", file=sys.stderr)
        return 2

    findings = audit_dockerfile(args.dockerfile)
    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
        return 0 if not findings else 1

    print("=" * 68)
    print(f"  v1.0 DOCKERFILE SUPPLY-CHAIN AUDIT: {args.dockerfile.name}")
    print("=" * 68)
    if not findings:
        print("  PASS: 0 supply-chain hygiene issues found.")
        print("  (Digest-pinned base images, verified downloads, locked deps, non-root user.)")
        return 0

    print(f"  FAIL: {len(findings)} issue(s) found before building:\n")
    for f in findings:
        print(f"  [{f.severity}] {f.rule_id} (line {f.line}): {f.message}")
        print(f"      -> {f.snippet}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
