<p align="center">
  <img src="assets/hero-banner.svg" alt="Billet Logic — Secure AI Encryption Lab" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Billet-Logic/secure-ai-encryption-lab/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/Encryption_Lab_CI-Actions_Workflow-10B981?style=flat-square&logo=githubactions&logoColor=white" alt="Encryption Lab CI Workflow" /></a>
  <img src="https://img.shields.io/badge/TLS-1.3_Verified-0EA5E9?style=flat-square" alt="TLS 1.3 Verified" />
  <img src="https://img.shields.io/badge/Python-3.9%2B_Stdlib_Only-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.9+ Stdlib Only" />
  <img src="https://img.shields.io/badge/Dependencies-Zero_pip_install-6366F1?style=flat-square" alt="Zero pip install" />
  <img src="https://img.shields.io/badge/License-Apache_2.0-F59E0B?style=flat-square" alt="Apache 2.0 License" />
</p>

# Secure AI Encryption Lab

> Built and maintained by **[Billet Logic](https://billetlogic.com)** — Florida AI & Hardware Product Invention Studio (*Machined Hardware + AI Intelligence*).

A hands-on, milestone-first (`v0.1` → `v1.0`) learning lab and reusable client playbook for mastering **network encryption**, **hardening local AI endpoints**, and **verifying software supply chains** — built for macOS and Proxmox VE (`Room 1` LAN + `CT 100 private-ai-node` + Tailscale, and `Room 2` Isolated Lab `vmbr1` + `VM 101` + `CT 102` + `CT 103`).

Every technical milestone follows the **Observe → Encrypt → Verify** method:
1. **Observe** what unencrypted data looks like on your own local loopback or isolated lab wire.
2. **Encrypt** the channel using real-world defensive standards (TLS 1.3, Offline Private CA/PKI, Encrypted DNS, `ed25519` SSH keys, WireGuard/Tailscale, and Bearer API authentication).
3. **Verify** with automated tests, supply-chain CI checks, and independent inspection tools that plaintext is gone and certificates/checksums are enforced.

---

## Architecture Diagrams

### Two-Room Security Architecture & Encrypted Private AI Path

```mermaid
flowchart LR
  subgraph Client["Trusted Client Devices (Quad9 DoH 9.9.9.9)"]
    Mac["Workstation (Offline Root CA Key 0600)"]
    Phone["mobile-client (Cellular + Tailscale 100.64.0.x)"]
  end

  subgraph PVE["Proxmox VE Host (hypervisor-host · 192.0.2.10)"]
    TS["Tailscale Subnet Router + fwbr+ Mark Fix"]
    FW["CT 100 Firewall 100.fw (ALLOW :8443 LAN / DROP :11434)"]
    subgraph R1["Room 1 — CT 100 (private-ai-node · 192.0.2.20)"]
      Caddy["Caddy HTTPS :8443 (TLS 1.3 + Bearer · --environ stripped)"]
      Ollama["Ollama 127.0.0.1:11434 (zz-bind-localhost.conf)"]
      WebUI["Open WebUI :8080 (loopback Ollama)"]
    end
    subgraph R2["Room 2 — Isolated Lab (vmbr1 · No Host IPv4 · IPv6 empty)"]
      OWRT["VM 101 OpenWrt (fw4 blocks LAN/CGNAT/IPv6)"]
      CT102["CT 102 omni-toolkit (198.51.100.10)"]
      CT103["CT 103 encryption-lab (198.51.100.20)"]
    end
  end

  Mac -->|"HTTPS :8443 + Bearer"| FW
  Phone -->|"WireGuard -> SNAT 192.0.2.10"| TS
  TS --> FW
  FW --> Caddy
  Caddy -->|"127.0.0.1:11434"| Ollama
  WebUI -->|"127.0.0.1:11434"| Ollama
  OWRT --- CT102
  OWRT --- CT103
```

### Observe → Encrypt → Verify & Automated Supply-Chain CI Flow

```mermaid
flowchart LR
  V01["v0.1 Loopback Proof (Plaintext Leak vs TLS)"] --> V02["v0.2 Quad9 DoH + ed25519 SSH + Tailscale"]
  V02 --> V04["v0.4 Room 2 Rehearsal (CT 103 Caddy Sandbox)"]
  V04 --> V05["v0.5 Live CT 100 Promotion (Offline CA + 100.fw + fwbr+ Fix)"]
  V05 --> V10["v1.0 Supply-Chain Gate (SHA-256 + Dockerfile Hygiene + Playbook)"]
  V10 --> CI["GitHub Actions CI (Ruff + Unittest + ShellCheck + Hadolint + actionlint + zizmor + Gitleaks)"]
```

---

## Verified Proof Cards (Before vs. After)

<details>
<summary><strong>v0.1 — Plaintext HTTP Prompt Leak vs. CA-Verified TLS Ciphertext</strong></summary>

```text
[STEP 1 — OBSERVE] Sending prompt over unencrypted HTTP (127.0.0.1)...
  HTTP status           : 200
  Prompt readable on wire? YES (LEAKED!)
  What an observer on the network sees:
    | POST /api/generate HTTP/1.1
    | {"model": "local-mock-ai", "prompt": "UNIQUE_AI_SECRET_TOKEN_987654"}

[STEP 2 — TRUST CHECK] Connecting to HTTPS WITHOUT trusting our Local Root CA...
  Blocked untrusted cert? YES (PASS)
  Technical error       : [SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer certificate

[STEP 3 — VERIFY] Connecting to HTTPS WITH trusted Local Root CA...
  HTTPS status          : 200 OK
  Negotiated protocol   : TLSv1.2
  Negotiated cipher     : ECDHE-RSA-CHACHA20-POLY1305
  Prompt readable on wire? NO (0 matches — ENCRYPTED!)
```

</details>

<details>
<summary><strong>v0.5 — Live CT 100 (private-ai-node) HTTPS, Firewall, Zero-Leak Logs &amp; Tailscale Proof</strong></summary>

```text
# Plaintext :11434 blocked (bound 127.0.0.1 + 100.fw IN DROP)
curl: (28) Connection timed out after 3003 milliseconds -> PASS: Plaintext 11434 blocked

# Untrusted CA rejected
curl: (60) SSL certificate problem: unable to get local issuer certificate -> PASS: Untrusted CA rejected

# TLS handshake verified against offline workstation Root CA (certs/ai-node/ai-node-root-ca.crt)
Protocol  : TLSv1.3
Cipher    : AEAD-CHACHA20-POLY1305-SHA256
Verify return code: 0 (ok)
HTTPS Verified : PASS (HTTP/2 401 )

# Service & log hygiene inside CT 100
LEAK_HITS=0  (Debian caddy.service --environ flag stripped)
OLLAMA_HOST=127.0.0.1:11434  (zz-bind-localhost.conf preserves OLLAMA_KEEP_ALIVE=5m + override.conf)

# Authenticated request (LAN workstation & mobile-client Cellular + Tailscale with fwbr+ mark fix)
Token length: 48 (expected 48) -> HTTP 200 {"models":[...]}
```

</details>

<details>
<summary><strong>v1.0 — 1-Bit SHA-256 Tamper Detection &amp; Static Dockerfile Audit (8 Issues → 0)</strong></summary>

```text
=== verify_artifact.py (Intact File vs. 1-Bit Flip) ===
  Expected : bd4960e8512f1b8adc41310b1a3216cb0977f75318ad12dbdd7578c471a6026b
  Computed : bd4960e8512f1b8adc41310b1a3216cb0977f75318ad12dbdd7578c471a6026b
  Result   : PASS  (Exact SHA-256 match: file is intact and unaltered.)

  Expected : bd4960e8512f1b8adc41310b1a3216cb0977f75318ad12dbdd7578c471a6026b
  Computed : 82f74db008f676f81dd8847781e1e9ab47cc7decf793194ec9f5e63176188835
  Result   : FAIL  (CHECKSUM MISMATCH: file was corrupted or tampered with — DO NOT INSTALL OR RUN.)

=== check_dockerfile_hygiene.py (Dockerfile.unhardened vs. Dockerfile.hardened) ===
  Dockerfile.unhardened -> FAIL: 8 issue(s) found (SC-001 through SC-006)
  Dockerfile.hardened   -> PASS: 0 supply-chain hygiene issues found.
```

</details>

---

## Milestone Roadmap

| Milestone | Scope | What You Build & Prove |
| :--- | :--- | :--- |
| **`v0.1`** | Local Workstation (`127.0.0.1`) | Create a local Root CA + server TLS certificate, watch a mock AI prompt leak in plaintext over HTTP, then prove TLS rejects untrusted certificates and turns wire traffic into unreadable ciphertext. |
| **`v0.2`** | Workstation, Mobile & Tailscale | Compare plaintext UDP DNS vs. encrypted DNS-over-HTTPS (`DoH`), audit/harden `ed25519` SSH keys, and verify WireGuard end-to-end encryption across Tailscale direct and DERP paths. |
| **`v0.4`** | Proxmox Room 2 (`CT 103`, `198.51.100.20`) | Provision an isolated Debian 13 sandbox container (`encryption-lab`), install GPG-verified `Caddy`, encrypt a mock AI API with your Local Private CA + Bearer token, and observe HTTP → TLS 1.3 live from `CT 102 (omni-toolkit)`. |
| **`v0.5`** | Proxmox Room 1 (`CT 100`, `192.0.2.20`) | Promote GPG-verified `Caddy` + offline workstation Private CA + Bearer-auth (`--environ` stripped) onto `CT 100 (private-ai-node)` with `Ollama` locked to `127.0.0.1:11434` via `zz-bind-localhost.conf`, Proxmox `100.fw` rules, `tailscale-proxmox-fwbr-fix.service`, and instant rollback. |
| **`v1.0`** | DevSecOps Toolkit, CI & Playbook | Run automated SHA-256 artifact checksum verification and static `Dockerfile` supply-chain auditing, enforce Security-First GitHub Actions CI (`ruff`, `unittest`, `shellcheck`, `hadolint`, `actionlint`, `zizmor`, `gitleaks`), and share the Plain-English Teaching & Client Playbook. |

---

## Quickstart (Safe on Local Workstation — Zero External Changes)

All copy-paste blocks below are safe for interactive macOS `zsh` (no `#` comment lines inside code fences):

1. **Run the full automated verification suite (`v0.1` TLS/CA + `v0.4`/`v0.5` config/PKI + `v1.0` Supply-Chain Toolkit):**

```zsh
cd ~/secure-ai-encryption-lab && python3 -m unittest discover -s tests -v
```

2. **Run the interactive Observe -> Encrypt -> Verify TLS lab:**

```zsh
cd ~/secure-ai-encryption-lab && python3 v01_local_tls_lab/plain_vs_tls_demo.py
```

3. **Inspect DNS privacy & SSH key posture (read-only):**

```zsh
cd ~/secure-ai-encryption-lab && python3 v02_dns_ssh_vpn/dns_privacy_check.py --check-only && bash v02_dns_ssh_vpn/ssh_key_audit.sh
```

4. **Run the Dockerfile supply-chain auditor on unhardened vs. hardened examples:**

```zsh
cd ~/secure-ai-encryption-lab && (python3 v10_supply_chain/check_dockerfile_hygiene.py v10_supply_chain/examples/Dockerfile.unhardened || true) && python3 v10_supply_chain/check_dockerfile_hygiene.py v10_supply_chain/examples/Dockerfile.hardened
```

---

## Folder Structure

- [`assets/`](assets/) — Vector hero banner (`hero-banner.svg`) validated by CI for GitHub SVG sanitizer safety.
- [`.github/`](.github/) — Security-First GitHub Actions CI (`workflows/ci.yml`, SHA-pinned + `zizmor` + `actionlint` dogfooding `verify_artifact.py`; `workflows/secret-scan.yml`, MIT Gitleaks CLI) and weekly `dependabot.yml` (7-day cooldown).
- [`v01_local_tls_lab/`](v01_local_tls_lab/) — Local Private CA builder, Observe → Encrypt → Verify HTTP-vs-TLS mock AI demo, and TLS certificate inspector script.
- [`v02_dns_ssh_vpn/`](v02_dns_ssh_vpn/) — DNS privacy check (`DoH` vs UDP 53), SSH `ed25519` key auditor, and Tailscale WireGuard verification guide.
- [`v04_ct103_sandbox/`](v04_ct103_sandbox/) — Dedicated Room 2 `CT 103` rehearsal container runbook (`< 2 KB` Proxmox shell blocks), mock AI backend, and `Caddyfile.ct103`.
- [`v05_ai_node_https/`](v05_ai_node_https/) — Production promotion runbook (`< 2 KB` Proxmox shell blocks + rollback) and `Caddyfile.ai-node` for `CT 100 (private-ai-node)`.
- [`v10_supply_chain/`](v10_supply_chain/) — Portable SHA-256 artifact checksum verifier, static `Dockerfile` hygiene auditor, and example Dockerfiles.
- [`playbook/NETWORK-ENCRYPTION-PLAYBOOK.md`](playbook/NETWORK-ENCRYPTION-PLAYBOOK.md) — Plain-English guide for personal/family security and forward-facing AI engineering client briefings.
- [`tests/`](tests/) — Automated Python `unittest` verification suite (Python 3.9+ stdlib only, zero `pip install`).

---

## Safety Guardrails
- **Private keys stay local:** `.gitignore` blocks `certs/`, `*.key`, `*.pem`, `*.crt`, `*.srl`, `secrets.env`, `.env`, and `*.mobileconfig` so private CA keys are never published, and Gitleaks scans full Git history in CI.
- **Authorized local/lab scope only:** Every script targets `127.0.0.1` loopback, your isolated Room 2 lab (`198.51.100.0/24`), or your own `CT 100 (private-ai-node)` container.

## License & Contact
- **License:** [Apache License 2.0](LICENSE) + [NOTICE](NOTICE) (Copyright © Billet Logic)
- **Developer Contact:** `dev@billetlogic.com` · **Security Disclosure:** `security@billetlogic.com` ([SECURITY.md](SECURITY.md)) · **Web:** [billetlogic.com](https://billetlogic.com)
