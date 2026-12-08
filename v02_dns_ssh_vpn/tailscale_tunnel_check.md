# v0.2 — WireGuard & Tailscale End-to-End Tunnel Verification

## Plain-English Mental Model: What Tailscale Actually Encrypts

Think of your **Tailscale** network (`hypervisor-host` at `100.64.0.10`, `mobile-client` at `100.64.0.20`, and your workstation) as **an armored underground tunnel** built using **WireGuard**:

1. **Key Exchange (`Curve25519`):** Each device generates its own private key that *never leaves the device*. Tailscale's coordination server only introduces your devices' **public keys** to each other — like handing out business cards, never house keys.
2. **Packet Encryption (`ChaCha20-Poly1305`):** Every IP packet traveling between your mobile device, workstation, and `hypervisor-host` is encrypted *before* it leaves your device and decrypted *only* on the destination device.
3. **Why DERP Relays Still Can't Read Your Data:** If a hotel or coffee-shop firewall blocks direct peer-to-peer UDP, Tailscale bounces packets through a **DERP relay server**. Even then, the relay only sees scrambled WireGuard ciphertext — it does not possess your private keys and cannot inspect the contents.

---

## Defense-in-Depth: Why We STILL Add HTTPS (`v0.5`) Even With Tailscale

A common beginner mistake is saying *"I have Tailscale, so I don't need HTTPS inside my LAN."* Here is why forward-facing AI engineers layer **both**:
- **Layer 4 (WireGuard / Tailscale):** Protects traffic crossing untrusted networks (cellular, hotel Wi-Fi, internet) into your home `hypervisor-host` host.
- **Layer 2 (TLS 1.3 HTTPS + Bearer Token on `private-ai-node`):** Protects traffic *inside* your Home LAN (`192.0.2.0/24`) from compromised smart-home/IoT devices or unauthorized local users, and proves the server's exact identity via your Private CA.

---

## Compact Verification Commands (Run on M4 iMac or Proxmox `pve`)

### 1. Check Live Encrypted Peers & Connection Mode
```bash
tailscale status
```
*What to look for:*
- Each device shows a `100.64.0.x` Tailscale IP and `direct <ip:port>` (peer-to-peer WireGuard) or `relay "<city>"` (encrypted via DERP).

### 2. Measure Direct vs. Relay Path to `hypervisor-host`
```bash
tailscale ping -c 3 100.64.0.10
```
*Plain English:* Shows whether packets are traveling directly over your local Wi-Fi/LAN or hopping through a relay, plus latency in milliseconds.

### 3. Verify Subnet Route & Exit-Node Boundaries (on `hypervisor-host` `>_ Shell`)
```bash
bash <<'TSCHECK'
tailscale status --peers=true | head -n 10
tailscale debug prefs | grep -E "AdvertiseRoutes|ExitNode" | head -n 5
TSCHECK
```
*Expected:* Approved subnet `192.0.2.0/24`, Exit Node disabled, and Room 2 (`198.51.100.0/24`) is **NOT** advertised.

### 4. Inspect Active WireGuard Public Keys (Read-Only)
```bash
tailscale status --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("Self :", d["Self"]["HostName"], d["Self"]["TailscaleIPs"], "PubKey:", d["Self"]["PublicKey"][:20] + "...")
for p in d.get("Peer", {}).values():
    print("Peer :", p["HostName"], p["TailscaleIPs"], "PubKey:", p["PublicKey"][:20] + "...")
'
```
*Plain English:* Confirms every peer is cryptographically bound to a unique WireGuard public key — nobody can spoof an IP on your tailnet without holding the matching private key.
