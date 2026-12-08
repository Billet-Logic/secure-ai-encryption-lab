# v0.5 — Promote Verified `Caddy` HTTPS + Offline Private CA to `CT 100 (private-ai-node)`

**Plain-English Goal:** Only run this *after* you have completed and verified `v0.4` (`CT 103`). This applies the proven `Caddy` + Private CA + Bearer Token setup to your Room 1 AI server **`CT 100 (private-ai-node)`** (`192.0.2.20`) so AI prompts from your workstation and mobile client never cross your network in plaintext.

- Keeps your master Root CA private key (`certs/ai-node/lab-root-ca.key`) **strictly offline** on your workstation (never copied to `hypervisor-host` or `CT 100`).
- Preserves existing `keepalive.conf` (`OLLAMA_KEEP_ALIVE=5m`) and `override.conf` tuning by using **`zz-bind-localhost.conf`** (which sorts alphabetically *after* `override.conf`).
- Strips Debian `caddy.service`'s `--environ` flag so `AI_API_TOKEN` never leaks into `journalctl`.
- Never touches Proxmox's `:8006` web UI or Room 2 (`vmbr1`).
- Every Proxmox `>_ Shell` block stays strictly **under 2 KB** (spaces only, `--no-pager`), every Mac `zsh` block contains **zero `#` comments**, and every `scp`/`read -rs` command is standalone.

---

## Step 1 — Read-Only Pre-Check on `CT 100` (`hypervisor-host -> >_ Shell`)

Checks `CT 100` status, `nesting=1`, disk space, listening ports, existing Ollama drop-ins (spotting any `override.conf`), all 4 Proxmox firewall layers, and Tailscale routing flags without modifying anything:

```bash
bash <<'PRE100'
set -euo pipefail
pct status 100
pct config 100 | grep -E "unprivileged|net0|features|ostype|memory|rootfs" || true
if pct status 100 | grep -q running; then
  pct exec 100 -- grep -E "^PRETTY_NAME=" /etc/os-release || true
  pct exec 100 -- df -h / | tail -n 1
  pct exec 100 -- ollama --version 2>&1 || true
  pct exec 100 -- systemctl is-active ollama.service || true
  pct exec 100 -- ss -lntp || true
  pct exec 100 -- systemctl show --no-pager -p DropInPaths -p Environment -p EnvironmentFiles ollama.service || true
  pct exec 100 -- sh -c 'head -n 50 /etc/systemd/system/ollama.service.d/*.conf 2>/dev/null || echo "no ollama drop-ins"'
else
  echo "CT 100 is stopped; skipping internal checks."
fi
pve-firewall status || true
echo "-- cluster.fw --"; [ -f /etc/pve/firewall/cluster.fw ] && head -n 25 /etc/pve/firewall/cluster.fw || echo "absent"
echo "-- host.fw --"; [ -f "/etc/pve/nodes/$(hostname)/host.fw" ] && head -n 15 "/etc/pve/nodes/$(hostname)/host.fw" || echo "absent"
echo "-- 100.fw --"; [ -f /etc/pve/firewall/100.fw ] && cat /etc/pve/firewall/100.fw || echo "absent"
tailscale debug prefs 2>/dev/null | grep -E -A 3 '"AdvertiseRoutes"' || true
tailscale debug prefs 2>/dev/null | grep -E '"(NoSNAT|CorpDNS|ExitNodeID|ExitNodeIP)"' || true
PRE100
```

---

## Step 2 — Mint Offline CA on Workstation & Stage `Caddy` Inside `CT 100`

### 2A. Mint Offline Root CA & 365-Day `ai-server` Cert (Workstation `zsh`)

Runs natively on macOS LibreSSL inside `certs/ai-node/` so `lab-root-ca.key` (`0600`) stays strictly on your Mac:

```zsh
cd ~/secure-ai-encryption-lab
bash v01_local_tls_lab/build_local_ca.sh ~/secure-ai-encryption-lab/certs/ai-node 192.0.2.20 "IP:192.0.2.20,DNS:private-ai-node.local" ai-server
cp ~/secure-ai-encryption-lab/certs/ai-node/lab-root-ca.crt ~/secure-ai-encryption-lab/certs/ai-node/ai-node-root-ca.crt
chmod 644 ~/secure-ai-encryption-lab/certs/ai-node/ai-node-root-ca.crt
```

### 2B. Copy **Only** `Caddyfile.ai-node` + Server Cert/Key to `hypervisor-host:/tmp/` (Standalone Workstation `zsh`)

Never copy `lab-root-ca.key` to `hypervisor-host` or `CT 100`:

```zsh
scp -i ~/.ssh/id_ed25519_lab ~/secure-ai-encryption-lab/v05_ai_node_https/Caddyfile.ai-node ~/secure-ai-encryption-lab/certs/ai-node/ai-server.crt ~/secure-ai-encryption-lab/certs/ai-node/ai-server.key root@192.0.2.10:/tmp/
```

### 2C. Inspect `open-webui.service`, Install GPG-Verified `caddy`, & Stage Certs (`hypervisor-host -> >_ Shell`)

Verifies `open-webui.service` uses `http://127.0.0.1:11434`, installs Debian 13's `caddy`, prints `ExecStart=`, pushes the config/certs into `CT 100` with locked permissions, and removes `/tmp/` copies:

```bash
bash <<'STAGE100'
set -euo pipefail
echo "=== 1. open-webui.service check ==="
pct exec 100 -- bash -c 'systemctl cat --no-pager open-webui.service | grep -E "ExecStart|OLLAMA|8080|EnvironmentFile|WorkingDirectory" || true; systemctl show --no-pager open-webui.service -p EnvironmentFiles; for f in $(systemctl show --no-pager open-webui.service -p EnvironmentFiles --value); do f="${f#-}"; [ -f "$f" ] && grep -i ollama "$f" || true; done'
echo "=== 2. Install GPG-verified Caddy ==="
pct exec 100 -- apt-get update -qq
pct exec 100 -- env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy
pct exec 100 -- systemctl stop caddy.service
echo "=== 3. Verify caddy.service ExecStart ==="
pct exec 100 -- grep -E "^ExecStart=" /usr/lib/systemd/system/caddy.service || pct exec 100 -- systemctl cat --no-pager caddy.service | grep -E "^ExecStart="
echo "=== 4. Stage Caddyfile & Certs ==="
pct exec 100 -- install -d -o root -g caddy -m 0750 /etc/caddy/certs
pct push 100 /tmp/Caddyfile.ai-node /etc/caddy/Caddyfile --perms 0644
pct push 100 /tmp/ai-server.crt /etc/caddy/certs/ai-server.crt --perms 0644
pct push 100 /tmp/ai-server.key /etc/caddy/certs/ai-server.key --perms 0640
pct exec 100 -- chown root:caddy /etc/caddy/certs/ai-server.crt /etc/caddy/certs/ai-server.key
rm -f /tmp/Caddyfile.ai-node /tmp/ai-server.crt /tmp/ai-server.key
echo "STAGE100 OK"
STAGE100
```

---

## Step 3 — Lock Ollama to Loopback, Harden `caddy.service`, & Add `:8443` Firewall Rules

### 3A. Lock Ollama (`zz-bind-localhost.conf`) & Start Hardened Caddy (`hypervisor-host -> >_ Shell`)

Writes `/etc/caddy/secrets.env` atomically under `umask 077`, strips `--environ` from `caddy.service`, locks Ollama to `127.0.0.1:11434` while preserving `keepalive.conf` + `override.conf`, and verifies `LEAK_HITS=0`:

```bash
bash <<'HARDEN100'
set -euo pipefail
TOKEN="$(openssl rand -hex 24)"
pct exec 100 -- env TOKEN="$TOKEN" bash -euo pipefail -c '
  rm -f /etc/caddy/secrets.env
  (umask 077 && printf "AI_API_TOKEN=%s\n" "$TOKEN" > /etc/caddy/secrets.env)
  chmod 600 /etc/caddy/secrets.env
  mkdir -p /etc/systemd/system/caddy.service.d /etc/systemd/system/ollama.service.d
  printf "[Service]\nEnvironmentFile=/etc/caddy/secrets.env\nExecStart=\nExecStart=/usr/bin/caddy run --config /etc/caddy/Caddyfile\n" > /etc/systemd/system/caddy.service.d/env.conf
  printf "[Service]\nEnvironment=\"OLLAMA_HOST=127.0.0.1:11434\"\n" > /etc/systemd/system/ollama.service.d/zz-bind-localhost.conf
  AI_API_TOKEN="$TOKEN" caddy validate --config /etc/caddy/Caddyfile
  systemctl daemon-reload
  systemctl restart ollama.service
  systemctl enable --now caddy.service
  systemctl restart caddy.service
  echo "LEAK_HITS=$(journalctl --no-pager -u caddy -n 50 | grep -cE "AI_API_TOKEN|$TOKEN" || true)"
  systemctl show --no-pager ollama.service -p Environment
  echo "WEBUI=$(systemctl is-active open-webui.service)"
  ss -lntp | grep -E "11434|8443|8080"
'
echo "HARDEN100 OK"
echo "TOKEN=${TOKEN}"
HARDEN100
```

Save the printed 48-character token safely (note: because `Caddyfile.ai-node` sets `admin off`, always reload Caddy changes with `systemctl restart caddy`, not `reload`).

### 3B. Add `:8443` Proxmox Firewall Pair (`hypervisor-host -> >_ Shell`)

Inserts `IN ACCEPT -source 192.0.2.0/24 -p tcp -dport 8443` **above** `IN DROP -p tcp -dport 8443` via `cp` (required on Proxmox `pmxcfs`), leaving legacy `:11434` rules untouched until Step 4A passes:

```bash
bash <<'FW8443'
set -euo pipefail
FW="/etc/pve/firewall/100.fw"
cp "$FW" /tmp/100.fw.bak
if ! grep -q -- "-dport 8443" "$FW"; then
  awk '
    BEGIN { added = 0 }
    { print }
    /^\[RULES\]/ && !added {
      print "IN ACCEPT -source 192.0.2.0/24 -p tcp -dport 8443"
      print "IN DROP -p tcp -dport 8443"
      added = 1
    }
    END {
      if (!added) {
        print "[RULES]"
        print "IN ACCEPT -source 192.0.2.0/24 -p tcp -dport 8443"
        print "IN DROP -p tcp -dport 8443"
      }
    }
  ' "$FW" > /tmp/100.fw.new
  cp /tmp/100.fw.new "$FW"
  rm -f /tmp/100.fw.new
fi
pve-firewall status
echo "=== 100.fw ==="
cat "$FW"
echo "FW8443 OK"
FW8443
```

---

## Step 4 — Verify End-to-End (Workstation, Firewall Cleanup, & Mobile Over Tailscale)

### 4A. Workstation Automated, TLS, & Authenticated Checks (`zsh` — 3 Clean Pastes)

**Paste 1 — Unit tests, blocked `:11434`, untrusted CA rejection, `TLSv1.3` chain, and unauthenticated `401`:**

```zsh
cd ~/secure-ai-encryption-lab
python3 -m unittest discover -s tests -v
curl -sS --max-time 3 http://192.0.2.20:11434/api/tags || echo "PASS: Plaintext 11434 blocked"
curl -sS --max-time 3 https://192.0.2.20:8443/api/tags || echo "PASS: Untrusted CA rejected"
bash v01_local_tls_lab/verify_tls.sh 192.0.2.20 8443 certs/ai-node/ai-node-root-ca.crt
curl -sS --cacert certs/ai-node/ai-node-root-ca.crt -i https://192.0.2.20:8443/api/tags | head -n 1
```

**Paste 2 — Standalone hidden token prompt (paste your 48-char token or `TOKEN=` line and press Enter):**

```zsh
read -rs "AI_NODE_TOKEN?Paste your 48-char token (or TOKEN= line) and press Enter: " && echo ""
```

**Paste 3 — Normalize token, print length (`48`), verify `HTTP 200` + live Ollama JSON, and unset variable:**

```zsh
AI_NODE_TOKEN="${AI_NODE_TOKEN//[[:space:]]/}"
AI_NODE_TOKEN="${AI_NODE_TOKEN#TOKEN=}"
echo "Token length: ${#AI_NODE_TOKEN} (expected 48)"
curl -sS --cacert ~/secure-ai-encryption-lab/certs/ai-node/ai-node-root-ca.crt -w "\nHTTP %{http_code}\n" -H "Authorization: Bearer ${AI_NODE_TOKEN}" https://192.0.2.20:8443/api/tags
unset AI_NODE_TOKEN
```

### 4B. Retire Legacy `:11434` Firewall Allow Rules (`hypervisor-host -> >_ Shell`)

Only run after Step 4A returns `HTTP 200`. Removes `IN ACCEPT ... -dport 11434` while retaining `IN DROP -p tcp -dport 11434`:

```bash
bash <<'FWCLEAN100'
set -euo pipefail
FW="/etc/pve/firewall/100.fw"
grep -Ev "^\|?IN ACCEPT .* -dport 11434([[:space:]]|$)" "$FW" > /tmp/100.fw.new
cp /tmp/100.fw.new "$FW"
rm -f /tmp/100.fw.new /tmp/100.fw.bak
pve-firewall status
echo "=== 100.fw ==="
cat "$FW"
echo "FWCLEAN100 OK"
FWCLEAN100
```

### 4C. Fix Proxmox `fwbr+` + Tailscale Double-MASQUERADE (`hypervisor-host -> >_ Shell`)

On Proxmox hosts running `pve-firewall` (`bridge-nf-call-iptables=1`) as a Tailscale subnet router (`NoSNAT=false`), Tailscale's `0x40000` mark persists into `fwbr100i0`, causing a second `MASQUERADE` (`192.0.2.10 -> 100.64.0.10`) that strands `CT 100` replies. Persist this oneshot service on `hypervisor-host` so remote Tailscale traffic reaches `CT 100` cleanly and passes through `veth100i0-IN` (leaving `vmbr1` untouched):

```bash
bash <<'TSPERSIST'
set -euo pipefail
cat > /etc/systemd/system/tailscale-proxmox-fwbr-fix.service <<'EOF'
[Unit]
Description=Clear Tailscale mark on Proxmox fwbr+ bridges
After=tailscaled.service network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -t mangle -C PREROUTING -i fwbr+ -m mark --mark 0x40000/0xff0000 -j MARK --set-xmark 0x0/0xff0000 2>/dev/null || iptables -t mangle -A PREROUTING -i fwbr+ -m mark --mark 0x40000/0xff0000 -j MARK --set-xmark 0x0/0xff0000'
ExecStop=/bin/sh -c 'iptables -t mangle -D PREROUTING -i fwbr+ -m mark --mark 0x40000/0xff0000 -j MARK --set-xmark 0x0/0xff0000 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now tailscale-proxmox-fwbr-fix.service
systemctl is-enabled --no-pager tailscale-proxmox-fwbr-fix.service
iptables -t mangle -S PREROUTING
echo "TSPERSIST OK"
TSPERSIST
```

### 4D. Verify From Mobile Client Over Cellular + Tailscale
1. Reveal only the public Root CA on your Mac (`open -R ~/secure-ai-encryption-lab/certs/ai-node/ai-node-root-ca.crt`) and AirDrop it to your `mobile-client` (never AirDrop `.key`; do not install `v0.1`'s `certs/lab-root-ca.crt` alongside it).
2. On iOS/mobile: install the profile under **Settings -> General -> VPN & Device Management**, then toggle Full Root Trust ON under **Settings -> General -> About -> Certificate Trust Settings**.
3. Turn **Wi-Fi OFF**, turn **Tailscale ON** (*Use Tailscale Subnets* enabled):
   - **Safari:** Visit `https://192.0.2.20:8443/api/tags` -> zero cert warning + `Unauthorized: missing or invalid Bearer token`.
   - **Apple Shortcuts:** Add **Get Contents of URL** (`GET` `https://192.0.2.20:8443/api/tags`, Header `Authorization`: `Bearer <48-char token>`) + **Show in Quick Look** -> returns live Ollama JSON.

---

## Instant Rollback (If Needed — `hypervisor-host -> >_ Shell`)

Disables Caddy and restores Ollama's pre-`v0.5` bind address (`override.conf` + `keepalive.conf` preserved). *(Note: if you already ran `FWCLEAN100`, re-add your `:11434` Proxmox firewall allow rules if external plaintext access is needed.)*

```bash
bash <<'ROLLBACK100'
set -euo pipefail
pct exec 100 -- bash -c "systemctl disable --now caddy.service || true
rm -f /etc/systemd/system/ollama.service.d/zz-bind-localhost.conf
systemctl daemon-reload
systemctl restart ollama.service"
echo "Rolled back CT 100 to pre-Caddy Ollama state (keepalive.conf + override.conf preserved)."
ROLLBACK100
```
