#!/usr/bin/env python3
"""
v0.2 — Read-Only DNS Privacy Checker (Plaintext UDP 53 vs. Encrypted DoH)

Pure Python 3.9+ stdlib. Safely inspects your current system DNS resolvers and
compares an unencrypted UDP port 53 lookup against an encrypted DNS-over-HTTPS
(DoH) lookup, with plain-English explanations for teaching others.
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"


def get_system_resolvers() -> list[str]:
    """Read configured DNS server IPs from macOS (scutil --dns) or Linux (/etc/resolv.conf)."""
    resolvers: list[str] = []
    seen = set()
    if platform.system() == "Darwin" and shutil.which("scutil"):
        proc = subprocess.run(
            ["scutil", "--dns"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        for line in proc.stdout.splitlines():
            match = re.search(r"nameserver\[\d+\]\s*:\s*(\S+)", line)
            if match:
                ip = match.group(1)
                if ip not in seen:
                    seen.add(ip)
                    resolvers.append(ip)
    else:
        resolv = Path("/etc/resolv.conf")
        if resolv.exists():
            for line in resolv.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line.startswith("nameserver "):
                    ip = line.split()[1]
                    if ip not in seen:
                        seen.add(ip)
                        resolvers.append(ip)
    return resolvers


def classify_resolver(ip: str) -> str:
    """Return a plain-English label describing who runs a given DNS IP."""
    known = {
        "1.1.1.1": "Cloudflare Public DNS",
        "1.0.0.1": "Cloudflare Public DNS (secondary)",
        "9.9.9.9": "Quad9 Security-Filtered DNS",
        "149.112.112.112": "Quad9 Secondary DNS",
        "8.8.8.8": "Google Public DNS",
        "8.8.4.4": "Google Public DNS (secondary)",
        "100.100.100.100": "Tailscale MagicDNS (encrypted tunnel aware)",
    }
    if ip in known:
        return known[ip]
    if ip.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.")):
        return "Local router / LAN resolver (usually plaintext UDP 53 unless DoH/DoT enabled)"
    if ip.startswith("127.") or ip == "::1":
        return "Localhost DNS stub/proxy (e.g., encrypted DNS daemon)"
    return "External / ISP resolver"


def run_udp_dig(domain: str) -> tuple[bool, str]:
    """Run a standard unencrypted UDP 53 DNS lookup with dig."""
    if not shutil.which("dig"):
        return False, "dig binary not installed"
    try:
        proc = subprocess.run(
            ["dig", "+short", "+time=3", "+tries=1", domain, "A"],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        out = proc.stdout.strip()
        if proc.returncode == 0 and out:
            return True, ", ".join(out.splitlines())
        return False, (proc.stderr.strip() or "No answer / offline")
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def run_doh_query(domain: str) -> tuple[bool, str]:
    """Run an encrypted DNS-over-HTTPS (TLS/443) JSON query."""
    url = f"{DOH_ENDPOINT}?name={domain}&type=A"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "EncryptionLab-DNSCheck/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            data: dict[str, object] = json.loads(resp.read().decode("utf-8"))
            answers = data.get("Answer", [])
            ips = [
                str(a.get("data"))
                for a in answers
                if isinstance(a, dict) and a.get("type") == 1 and "data" in a
            ]
            if ips:
                return True, ", ".join(ips)
            return False, "DoH succeeded but returned no A records"
    except urllib.error.URLError as exc:
        return False, f"Network/offline ({exc.reason})"
    except (OSError, ValueError) as exc:
        return False, str(exc)


def print_hardening_guide() -> None:
    print("\n--- Plain-English Guide: Turning On Encrypted DNS (macOS & iPhone) ---")
    print("  Why it matters:")
    print("    HTTPS seals the contents of your letter, but regular DNS (UDP port 53)")
    print("    still announces the website name on the outside of the envelope.")
    print("  Recommended zero-bloat setup (Apple native profiles):")
    print("    1. macOS & iPhone natively support DNS-over-HTTPS (DoH) & DNS-over-TLS (DoT)")
    print("       via Quad9's official signed Apple Configuration Profiles (.mobileconfig)")
    print("       at https://docs.quad9.net (choose 9.9.9.9 HTTPS; note current Apple")
    print("       profiles expire Jan 19, 2027 and Apple's 'Unverified' label is normal).")
    print("       Note: Cloudflare does not publish an official .mobileconfig (it uses the 1.1.1.1 app).")
    print("    2. Install on iPhone/macOS -> Settings -> General -> VPN & Device Management")
    print("       (or System Settings -> General -> Device Management) -> DNS -> Quad9.")
    print("    3. Verify live at https://on.quad9.net (temporarily turn Tailscale off and tap")
    print("       Safari's 'Show IP Address' if iCloud Private Relay is active; on macOS,")
    print("       scutil --dns and dig bypass mDNSResponder's encrypted DNS profile).")
    print("    4. Set browser 'Secure DNS' to OS Default or Quad9 (https://dns.quad9.net/dns-query).")
    print("    5. Inside Room 2 Lab (OpenWrt VM 101), keep WAN DNS pinned to 1.1.1.1 / 9.9.9.9")
    print("       with peerdns='0' so lab lookups never bridge to your home router.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only DNS privacy diagnostic (UDP 53 vs. encrypted DoH)."
    )
    parser.add_argument(
        "--domain",
        default="example.com",
        help="Domain name to test (default: example.com)",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Inspect local OS resolvers only without making external network queries",
    )
    args = parser.parse_args()

    print("=" * 68)
    print("  v0.2 LAB: DNS PRIVACY CHECK (Plaintext UDP 53 vs. Encrypted DoH)")
    print("=" * 68)

    resolvers = get_system_resolvers()
    print("\n[1] Current System DNS Resolvers (Read-Only):")
    if not resolvers:
        print("  (No active nameservers reported in this environment.)")
    else:
        for ip in resolvers:
            print(f"  - {ip:<18} -> {classify_resolver(ip)}")

    if not args.check_only:
        print(f"\n[2] Side-by-Side Lookup Comparison for '{args.domain}':")
        udp_ok, udp_res = run_udp_dig(args.domain)
        doh_ok, doh_res = run_doh_query(args.domain)
        print(f"  Plaintext UDP 53 (dig) : {'OK' if udp_ok else 'UNAVAILABLE'} -> {udp_res}")
        print("    * What local Wi-Fi/ISP sees: Full domain name in clear text.")
        print(f"  Encrypted DoH (HTTPS)  : {'OK' if doh_ok else 'UNAVAILABLE'} -> {doh_res}")
        print("    * What local Wi-Fi/ISP sees: Encrypted TLS stream to resolver IP only.")
    else:
        print("\n[2] External lookup skipped (--check-only mode).")

    print_hardening_guide()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
