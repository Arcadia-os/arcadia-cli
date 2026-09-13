#!/bin/sh
# Arcadia OS — Calamares install-time job
#
# Runs inside the target chroot, as root, near the end of installation
# (after user creation, before the "finished" page). Two jobs:
#
#   1. arcadia-cli init — mints the node's Ed25519 identity, config,
#      and TLS cert/key (see src/main.rs::handle_init). This is the
#      "silently on first boot" ask: Calamares runs this
#      non-interactively, no terminal, no prompt shown to the user.
#      Wallet linkage (Phantom/MetaMask) is NOT part of this step —
#      that stays a separate action the user takes later via panel's
#      existing wallet-connect UI.
#
#   2. Install the freshly generated tls.cert into the system trust
#      store, so the Tauri desktop shell (arcadia-yield-dashboard) can
#      load panel's https://127.0.0.1:8443 without a webview trust
#      warning — WebKitGTK reads the same system trust store this
#      updates. Each node's cert is unique (self-signed, generated per
#      node by init) — trusting it here does not create a shared
#      fleet-wide secret; compromise of one node's trust anchor has no
#      effect on any other node.
#
# IMPORTANT — HOME must be set explicitly.
# `arcadia-cli` resolves its config/identity path as $HOME/.arcadia
# (see src/main.rs). Calamares shellprocess jobs run as root but do not
# reliably set $HOME. If this script and the systemd unit that later
# runs `arcadia-cli start` (Partner 1 — not yet in this repo) resolve
# $HOME differently, init writes identity to one path while the
# supervisor looks for it at another, and the node fails to boot
# correctly. Setting HOME=/root here makes this script's behaviour
# deterministic; Partner 1's systemd unit for `arcadia-cli start` must
# also explicitly set Environment=HOME=/root — this needs to be
# communicated to him, this script alone cannot guarantee it.

set -e

export HOME=/root

echo "[arcadia-calamares] Running arcadia-cli init..."
/usr/bin/arcadia-cli init

CERT_SRC="${HOME}/.arcadia/tls.cert"
CERT_DST="/usr/local/share/ca-certificates/arcadia-node.crt"

if [ -f "$CERT_SRC" ]; then
    echo "[arcadia-calamares] Installing node TLS cert into system trust store..."
    # update-ca-certificates only picks up files with a .crt extension
    # in this directory, and expects PEM format, which tls.cert already is.
    cp "$CERT_SRC" "$CERT_DST"
    update-ca-certificates
else
    echo "[arcadia-calamares] ERROR: expected TLS cert at $CERT_SRC after init, not found." >&2
    exit 1
fi

echo "[arcadia-calamares] Node identity and TLS trust provisioning complete."
