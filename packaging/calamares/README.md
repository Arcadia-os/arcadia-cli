# Arcadia OS — Calamares install hook

Mints node identity silently during install (item 6 of the Month 5
consumer-OS pivot). Stock Calamares, no custom Python module.

## Files here (source location in this repo)
- `scripts/arcadia-init.sh` — the actual work: runs `arcadia-cli init`,
  installs the generated TLS cert into the system trust store.
- `modules/shellprocess-arcadia-init.conf` — Calamares module config
  that invokes the script above.

## Integration steps (not yet done — needs to happen in the live-build)
1. Copy `scripts/arcadia-init.sh` to `/etc/calamares/scripts/` in the
   target filesystem tree (so the path referenced inside
   `shellprocess-arcadia-init.conf` resolves).
2. Copy `modules/shellprocess-arcadia-init.conf` to
   `/etc/calamares/modules/` in the target filesystem tree.
3. Add this module to Calamares' `settings.conf` `sequence`, in the
   `exec` phase, placed:
   - **after** the `users` module (needs a real target system, and
     ideally after arcadia-dashboard/arcadia-panel system accounts
     exist),
   - **before** `finished`.

## Hard dependency, not yet confirmed
This entire hook is a no-op-or-worse until Partner 1 confirms the
`useradd --system` commands for `arcadia-dashboard` (uid 991) and
`arcadia-panel` (uid 992) plus the `arcadia-frame` group (gid 990) are
actually landing in the live-build image — `arcadia-cli init` chowns
`identity.key`/`tls.key`/`tls.cert` to uid 992 as its last step (see
src/main.rs), and that chown silently fails (logged as a warning, not
fatal) if uid 992 doesn't exist yet at install time.

## Separately flagged, needs Partner 1 coordination
`arcadia-cli` resolves its config path as `$HOME/.arcadia`. This script
sets `HOME=/root` explicitly so `init`'s output path is deterministic.
The systemd unit that runs `arcadia-cli start` at boot (Partner 1's
side, not in this repo) must also explicitly set
`Environment=HOME=/root` — otherwise a systemd service run without an
explicit `User=` typically has no `$HOME` set at all, `arcadia-cli`
panics on `std::env::var("HOME").expect(...)`, and the node fails to
boot. This can't be fixed from the Calamares side alone.
