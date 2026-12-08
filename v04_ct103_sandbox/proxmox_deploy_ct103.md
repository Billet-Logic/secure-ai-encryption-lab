# v0.4 — Room 2 Dedicated Sandbox (`CT 103 encryption-lab`) Runbook

**Plain-English Goal:** Build a small throwaway rehearsal server (`CT 103` at `198.51.100.20`) inside **Room 2 (`vmbr1`)** right next to `CT 102 (omni-toolkit)`. You will watch a mock AI prompt travel unencrypted via `CT 102`'s packet sniffer, then lock it behind **Caddy HTTPS + your Local Private CA + a Bearer API Token** and verify the ciphertext — with **zero risk** to `CT 100 (private-ai-node)` or Room 1.

> Every Proxmox `>_ Shell` block below is strictly **under 2 KB** and uses spaces only.

---

## Step 1 — Pre-Flight: Wake Room 2 & Confirm `vmbr1` Isolation (`pve -> >_ Shell`)

```bash
bash <<'PRECHECK'
set -euo pipefail
echo "vmbr1 IPv6: [$(ip -6 addr show dev vmbr1 | tr '\n' ' ')]"
qm status 101 | grep -q running || { qm start 101; sleep 10; }
pct status 102 | grep -q running || pct start 102
for i in $(seq 1 15); do
  pct exec 102 -- ping -c1 -W2 198.51.100.1 >/dev/null 2>&1 && break
  sleep 1
done
echo "Room 2 ready (VM 101 + CT 102 reachable)."
PRECHECK
```
*Expected:* `vmbr1 IPv6: []` and `Room 2 ready`.

---

## Step 2 — Provision Unprivileged `CT 103 (encryption-lab)` (`pve -> >_ Shell`)

Creates a manual-start (`--onboot 0`), `512 MB RAM`, unprivileged Debian 13 LXC fenced inside `vmbr1` at `198.51.100.20/24`.

```bash
bash <<'MKCT103'
set -euo pipefail
TMPL="$(ls /var/lib/vz/template/cache/debian-13-standard_*.tar.zst 2>/dev/null | tail -n 1 || true)"
if [ -z "$TMPL" ]; then
  pveam update >/dev/null
  TNAME="$(pveam available --section system | awk '/debian-13-standard/{print $2}' | tail -n 1)"
  pveam download local "$TNAME"
  TMPL="/var/lib/vz/template/cache/$TNAME"
fi
pct status 103 >/dev/null 2>&1 || pct create 103 "$TMPL" \
  --hostname encryption-lab --ostype debian --unprivileged 1 --onboot 0 \
  --cores 1 --memory 512 --swap 256 --rootfs local-lvm:4 \
  --net0 name=eth0,bridge=vmbr1,ip=198.51.100.20/24,gw=198.51.100.1 \
  --nameserver 1.1.1.1 --features nesting=1
pct start 103 || true
sleep 3
pct exec 103 -- apt-get update -qq
pct exec 103 -- apt-get install -y -qq caddy openssl python3 curl
echo "CT 103 ready: $(pct exec 103 -- caddy version | head -n 1)"
MKCT103
```
*Plain-English Supply-Chain Note:* Installing `caddy` directly from Debian 13's official repository verifies package signatures automatically against Debian's built-in GPG release keys (no `curl | sh`).

---

## Step 3 — Push Mock AI + Mint Local Private CA & `198.51.100.20` Cert

From your **workstation**, copy `mock_ai_server.py`, `build_local_ca.sh`, and `Caddyfile.ct103` to `/tmp/` on `hypervisor-host`:

```bash
scp ~/secure-ai-encryption-lab/v04_ct103_sandbox/mock_ai_server.py \
    ~/secure-ai-encryption-lab/v04_ct103_sandbox/Caddyfile.ct103 \
    ~/secure-ai-encryption-lab/v01_local_tls_lab/build_local_ca.sh \
    root@192.0.2.10:/tmp/
```

Then in **Proxmox `hypervisor-host -> >_ Shell`**, stage them inside `CT 103` and share **only** the public Root CA cert (`lab-root-ca.crt` — never the `.key`!) with `CT 102`:

```bash
bash <<'STAGE103'
set -euo pipefail
pct push 103 /tmp/mock_ai_server.py /usr/local/bin/mock_ai_server.py --perms 0755
pct push 103 /tmp/build_local_ca.sh /usr/local/bin/build_local_ca.sh --perms 0755
pct push 103 /tmp/Caddyfile.ct103 /etc/caddy/Caddyfile --perms 0644
pct exec 103 -- /usr/local/bin/build_local_ca.sh /etc/caddy/certs 198.51.100.20 "IP:198.51.100.20,DNS:encryption-lab.local" ct103-server
pct exec 103 -- chown -R root:caddy /etc/caddy/certs
pct exec 103 -- chmod 750 /etc/caddy/certs
pct exec 103 -- chmod 640 /etc/caddy/certs/ct103-server.key
pct pull 103 /etc/caddy/certs/lab-root-ca.crt /tmp/lab-root-ca.crt
pct push 102 /tmp/lab-root-ca.crt /etc/ssl/certs/lab-root-ca.crt --perms 0644
rm -f /tmp/mock_ai_server.py /tmp/build_local_ca.sh /tmp/Caddyfile.ct103 /tmp/lab-root-ca.crt
echo "Certs staged in CT 103; public Root CA copied to CT 102."
STAGE103
```

---

## Step 4 — Lock Mock AI to Loopback & Enable Caddy HTTPS + Bearer Auth (`pve -> >_ Shell`)

```bash
bash <<'ENABLE103'
set -euo pipefail
TOKEN="$(openssl rand -hex 24)"
pct exec 103 -- env TOKEN="$TOKEN" bash -euo pipefail -c '
  printf "AI_API_TOKEN=%s\n" "$TOKEN" > /etc/caddy/secrets.env
  chmod 600 /etc/caddy/secrets.env
  mkdir -p /etc/systemd/system/caddy.service.d
  printf "[Service]\nEnvironmentFile=/etc/caddy/secrets.env\n" > /etc/systemd/system/caddy.service.d/env.conf
  printf "[Unit]\nDescription=CT 103 Mock AI\nAfter=network.target\n[Service]\nExecStart=/usr/bin/python3 /usr/local/bin/mock_ai_server.py --host 127.0.0.1 --port 11434\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n" > /etc/systemd/system/mock-ai.service
  systemctl daemon-reload
  systemctl enable --now mock-ai.service
  caddy validate --config /etc/caddy/Caddyfile
  systemctl enable --now caddy.service
  systemctl restart caddy.service
'
echo "Save this Room 2 lab token: ${TOKEN}"
ENABLE103
```

---

## Step 5 — Observe → Encrypt → Verify From `CT 102 (omni-toolkit)`

Enter `CT 102` (`pct enter 102`) and run these 4 compact verification checks (replace `<TOKEN>` with the printed token):

```bash
# 1. Plaintext port 11434 MUST be refused (Mock AI is locked to 127.0.0.1)
curl -sS --max-time 3 http://198.51.100.20:11434/api/tags || echo "PASS: Plaintext 11434 refused"

# 2. HTTPS WITHOUT trusting your Local CA MUST fail (certificate protection works!)
curl -sS --max-time 3 https://198.51.100.20:8443/api/tags || echo "PASS: Untrusted CA rejected"

# 3. HTTPS WITH CA but WITHOUT Bearer token MUST return 401 Unauthorized
curl -sS --cacert /etc/ssl/certs/lab-root-ca.crt -i https://198.51.100.20:8443/api/tags | head -n 1

# 4. HTTPS WITH CA + valid Bearer token MUST return 200 OK over TLS 1.3
curl -sS --cacert /etc/ssl/certs/lab-root-ca.crt \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"prompt":"Secret Room 2 test prompt"}' \
  https://198.51.100.20:8443/api/generate
```

You can also run `omni` → Option `[6]` (`Inspect TLS Certificate & Encryption Health`) inside `CT 102` targeting `198.51.100.20:8443` with CA path `/etc/ssl/certs/lab-root-ca.crt` to generate a full Markdown audit report!

### Clean Teardown When Finished
In Proxmox, click **Shutdown** on `CT 103`, `CT 102`, and `VM 101` (`0 MB` RAM used while idle).
