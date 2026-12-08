#!/usr/bin/env python3
"""
v1.0 — Software Supply-Chain SHA-256 Artifact Verifier

Pure Python 3.9+ stdlib. Computes a file's SHA-256 cryptographic fingerprint and
compares it in constant time against either an explicit digest (--sha256) or an
official publisher checksum manifest (--sums-file, e.g. SHASUMS256.txt).

Usage:
  python3 verify_artifact.py <artifact_path> --sha256 <expected_64_hex>
  python3 verify_artifact.py <artifact_path> --sums-file <SHASUMS256.txt> [--manifest-name <path>]

Note: Always authenticate the checksum manifest itself (e.g., gpg --verify or
cosign verify-blob) before trusting its digests.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import re
from pathlib import Path

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
BSD_SUM_RE = re.compile(r"^SHA256\s*\((.+)\)\s*=\s*([0-9a-fA-F]{64})$")


def compute_sha256(file_path: Path) -> str:
    """Stream-hash a file in 64 KiB chunks to support large binaries cleanly."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def _normalize_manifest_path(raw_name: str) -> str:
    """Normalize manifest entry names across GNU/BSD/Windows formats."""
    name = raw_name.strip().removeprefix("*").replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    return name


def parse_sums_entries(sums_path: Path) -> list[tuple[str, str]]:
    """
    Parse GNU (`<sha256>  [*]<path>`) and BSD (`SHA256 (<path>) = <sha256>`)
    manifests, preserving every (normalized_path, digest) pair without silently
    overwriting duplicate basenames.
    """
    entries: list[tuple[str, str]] = []
    for raw_line in sums_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        bsd = BSD_SUM_RE.match(line)
        if bsd:
            name = _normalize_manifest_path(bsd.group(1))
            digest = bsd.group(2).lower()
            if name:
                entries.append((name, digest))
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, raw_name = parts[0].lower(), parts[1]
        if HEX64_RE.match(digest):
            name = _normalize_manifest_path(raw_name)
            if name:
                entries.append((name, digest))
    return entries


def parse_sums_file(sums_path: Path) -> dict[str, str]:
    """Return a dict mapping normalized manifest paths to lowercase SHA-256 digests."""
    return {name: digest for name, digest in parse_sums_entries(sums_path)}


def lookup_manifest_digest(
    sums_path: Path,
    artifact_path: Path,
    manifest_name: str | None = None,
) -> tuple[str | None, str]:
    """
    Resolve the expected SHA-256 digest for artifact_path from sums_path.
    Prefers exact manifest path matches and fails loudly on ambiguous basenames.
    """
    entries = parse_sums_entries(sums_path)
    by_exact: dict[str, set[str]] = {}
    by_basename: dict[str, list[tuple[str, str]]] = {}

    for norm_name, digest in entries:
        by_exact.setdefault(norm_name, set()).add(digest)
        base = norm_name.rsplit("/", 1)[-1]
        by_basename.setdefault(base, []).append((norm_name, digest))

    if manifest_name:
        target = _normalize_manifest_path(manifest_name)
        digests = by_exact.get(target, set())
        if len(digests) == 1:
            return next(iter(digests)), ""
        if len(digests) > 1:
            return (
                None,
                f"Conflicting digests for '{target}' in {sums_path.name}; inspect manifest.",
            )
        return None, f"Manifest entry '{target}' was not found in {sums_path.name}."

    # 1. Try exact relative path to the sums file directory (for nested multi-arch layouts)
    try:
        rel_norm = _normalize_manifest_path(
            str(artifact_path.resolve().relative_to(sums_path.resolve().parent))
        )
    except ValueError:
        rel_norm = ""

    if rel_norm and rel_norm in by_exact:
        digests = by_exact[rel_norm]
        if len(digests) == 1:
            return next(iter(digests)), ""
        return (
            None,
            f"Conflicting digests for '{rel_norm}' in {sums_path.name}; inspect manifest.",
        )

    # 2. Fall back to basename match, rejecting ambiguity across distinct digests
    base_matches = by_basename.get(artifact_path.name, [])
    if not base_matches:
        return None, f"Filename '{artifact_path.name}' was not found in {sums_path.name}."

    unique_digests = {digest for _, digest in base_matches}
    if len(unique_digests) > 1:
        names = ", ".join(name for name, _ in base_matches[:4])
        return (
            None,
            (
                f"Ambiguous basename '{artifact_path.name}' matches multiple distinct digests "
                f"in {sums_path.name} ({names}); pass --manifest-name <exact/path>."
            ),
        )
    return next(iter(unique_digests)), ""


def verify_file(
    artifact_path: Path,
    expected_sha256: str | None = None,
    sums_file: Path | None = None,
    manifest_name: str | None = None,
) -> tuple[bool, str, str, str]:
    """
    Verify an artifact file and return (passed, computed_hex, expected_hex, reason).
    """
    if not artifact_path.is_file():
        return False, "", "", f"Artifact file not found: {artifact_path}"

    expected = ""
    if expected_sha256:
        cleaned = expected_sha256.strip().lower()
        if not HEX64_RE.match(cleaned):
            return False, "", cleaned, "Invalid --sha256 format (expected 64 hex characters)."
        expected = cleaned
    elif sums_file:
        if not sums_file.is_file():
            return False, "", "", f"Checksum manifest not found: {sums_file}"
        found_digest, lookup_err = lookup_manifest_digest(
            sums_file, artifact_path, manifest_name=manifest_name
        )
        if not found_digest:
            return False, "", "", lookup_err
        expected = found_digest
    else:
        return False, "", "", "Provide either --sha256 or --sums-file."

    computed = compute_sha256(artifact_path)
    matched = hmac.compare_digest(computed, expected)
    if matched:
        return True, computed, expected, "Exact SHA-256 match: file is intact and unaltered."
    return (
        False,
        computed,
        expected,
        "CHECKSUM MISMATCH: file was corrupted or tampered with — DO NOT INSTALL OR RUN.",
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify a downloaded software artifact against its official SHA-256 digest."
    )
    parser.add_argument("artifact", type=Path, help="Path to the downloaded file to verify")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--sha256", help="Expected 64-character SHA-256 hex digest")
    group.add_argument("--sums-file", type=Path, help="Official SHA256SUMS / SHASUMS256.txt file")
    parser.add_argument(
        "--manifest-name",
        help="Exact path inside --sums-file when multiple entries share the same basename",
    )
    args = parser.parse_args()

    passed, computed, expected, reason = verify_file(
        args.artifact,
        expected_sha256=args.sha256,
        sums_file=args.sums_file,
        manifest_name=args.manifest_name,
    )

    print("=" * 68)
    print("  v1.0 SUPPLY-CHAIN ARTIFACT CHECKSUM VERIFIER")
    print("=" * 68)
    print(f"  Artifact : {args.artifact}")
    if expected:
        print(f"  Expected : {expected}")
    if computed:
        print(f"  Computed : {computed}")
    print(f"  Result   : {'PASS' if passed else 'FAIL'}")
    print(f"  Details  : {reason}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
