#!/usr/bin/env bash
# ==============================================================================
# v0.2 — Read-Only SSH Key & Cipher Posture Audit (Never modifies ~/.ssh)
# Checks ~/.ssh permissions, existing key algorithms/fingerprints, and negotiated
# SSH crypto settings via `ssh -G`, then prints copy-paste ed25519 hardening steps.
# ==============================================================================
set -euo pipefail

SSH_DIR="${HOME}/.ssh"

echo "===================================================================="
echo "  v0.2 LAB: SSH KEY & ENCRYPTION POSTURE AUDIT (Read-Only)"
echo "===================================================================="

echo ""
echo "[1] Checking ~/.ssh Directory & File Permissions"
if [ -d "$SSH_DIR" ]; then
  DIR_PERM="$(stat -f "%Lp" "$SSH_DIR" 2>/dev/null || stat -c "%a" "$SSH_DIR")"
  if [ "$DIR_PERM" = "700" ]; then
    echo "  PASS : $SSH_DIR permissions are 700 (owner-only)."
  else
    echo "  WARN : $SSH_DIR permissions are $DIR_PERM (recommended: chmod 700 ~/.ssh)."
  fi

  FOUND_KEYS=0
  for pub in "$SSH_DIR"/*.pub; do
    [ -e "$pub" ] || continue
    FOUND_KEYS=1
    PRIV="${pub%.pub}"
    FP="$(ssh-keygen -lf "$pub" 2>/dev/null || echo "unreadable")"
    echo "  Key  : $(basename "$pub") -> $FP"
    if [[ "$FP" == *"(ED25519)"* ]]; then
      echo "         Status: MODERN (ed25519 — fast, compact, strong elliptic curve)"
    elif [[ "$FP" == *"(RSA)"* ]]; then
      echo "         Status: LEGACY/COMPAT (prefer ed25519 for new keys; ensure >=3072 bits)"
    else
      echo "         Status: Review algorithm strength"
    fi
    if [ -f "$PRIV" ]; then
      KEY_PERM="$(stat -f "%Lp" "$PRIV" 2>/dev/null || stat -c "%a" "$PRIV")"
      if [ "$KEY_PERM" = "600" ]; then
        echo "         Private key permissions: 600 (PASS)"
      else
        echo "         Private key permissions: $KEY_PERM (WARN — run: chmod 600 $PRIV)"
      fi
    fi
  done
  if [ "$FOUND_KEYS" -eq 0 ]; then
    echo "  INFO : No *.pub SSH keys found in $SSH_DIR yet."
  fi
else
  echo "  INFO : $SSH_DIR does not exist yet (no SSH keys created on this Mac)."
fi

echo ""
echo "[2] Default SSH Client Cryptography Posture (ssh -G localhost)"
echo "  Plain English: These are the encryption algorithms your Mac offers first"
echo "  when connecting to a server like Proxmox or a Linux VM."
ssh -G localhost 2>/dev/null | grep -E "^(kexalgorithms|ciphers|macs|pubkeyacceptedalgorithms) " | head -n 4

echo ""
echo "[3] Recommended Next Steps (Copy-Paste When Ready — Nothing Changed Above)"
cat <<'GUIDE'
  # A. Generate a modern ed25519 key pair (set a strong passphrase when prompted!):
  ssh-keygen -t ed25519 -C "imac-encryption-lab" -f ~/.ssh/id_ed25519_lab

  # B. Copy ONLY the public key (.pub) to a lab server (never share the private key!):
  ssh-copy-id -i ~/.ssh/id_ed25519_lab.pub root@192.0.2.10

  # C. Add a clean host shortcut in ~/.ssh/config:
  Host hypervisor-host
      HostName 192.0.2.10
      User root
      IdentityFile ~/.ssh/id_ed25519_lab
      IdentitiesOnly yes
GUIDE
