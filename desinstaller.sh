#!/bin/bash
# Retire Propolis. Garde les réglages et les journaux, sauf avec --tout.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "À lancer en root."; exit 1; }
if [ -d /run/systemd/system ]; then
    systemctl disable --now propolis-test.timer propolis-veille propolis-web propolis-reseau propolis-ssh propolis-parefeu 2>/dev/null || true
fi
rm -f /etc/systemd/system/propolis-* /etc/tmpfiles.d/propolis.conf
[ ! -d /run/systemd/system ] || systemctl daemon-reload
nft delete table inet propolis 2>/dev/null || true
rm -rf /opt/propolis
if [ "${1:-}" = --tout ]; then
    rm -rf /var/lib/propolis /etc/propolis.toml
    userdel propolis 2>/dev/null || true
    userdel propolis-leurre 2>/dev/null || true
    echo "Tout est effacé."
else
    echo "Retiré. Restent /etc/propolis.toml et /var/lib/propolis (--tout pour les effacer)."
fi
