#!/bin/bash
# Retire Mètis. Garde les réglages et les journaux, sauf avec --tout.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "À lancer en root."; exit 1; }
if [ -d /run/systemd/system ]; then
    systemctl stop 'metis-*' 2>/dev/null || true
    for u in /etc/systemd/system/*.wants/metis-*; do [ ! -e "$u" ] || systemctl disable -q "$(basename "$u")"; done
fi
rm -f /etc/systemd/system/metis-* /etc/tmpfiles.d/metis.conf
[ ! -d /run/systemd/system ] || systemctl daemon-reload
nft delete table inet metis 2>/dev/null || true
nft delete table inet metis_masque 2>/dev/null || true
if [ -f /etc/sysctl.d/90-metis.conf ]; then rm /etc/sysctl.d/90-metis.conf; echo "Réglages TCP d'origine au prochain redémarrage."; fi
rm -rf /opt/metis /usr/local/bin/metis
if [ "${1:-}" = --tout ]; then
    rm -rf /var/lib/metis /var/lib/metis-export /etc/metis.toml /etc/metis-ssh
    userdel -r metis-lecture 2>/dev/null || true
    userdel metis 2>/dev/null || true
    userdel metis-leurre 2>/dev/null || true
    echo "Tout est effacé."
else
    echo "Retiré. Restent /etc/metis.toml et /var/lib/metis (--tout pour les effacer)."
fi
