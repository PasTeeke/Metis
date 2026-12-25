#!/bin/bash
# Retire Propolis. Garde les réglages et les journaux, sauf avec --tout.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "À lancer en root."; exit 1; }
if [ -d /run/systemd/system ]; then
    systemctl stop 'propolis-*' 2>/dev/null || true
    for u in /etc/systemd/system/*.wants/propolis-*; do [ ! -e "$u" ] || systemctl disable -q "$(basename "$u")"; done
fi
rm -f /etc/systemd/system/propolis-* /etc/tmpfiles.d/propolis.conf
[ ! -d /run/systemd/system ] || systemctl daemon-reload
nft delete table inet propolis 2>/dev/null || true
nft delete table inet propolis_masque 2>/dev/null || true
if [ -f /etc/sysctl.d/90-propolis.conf ]; then rm /etc/sysctl.d/90-propolis.conf; echo "Réglages TCP d'origine au prochain redémarrage."; fi
rm -rf /opt/propolis /usr/local/bin/propolis
if [ "${1:-}" = --tout ]; then
    rm -rf /var/lib/propolis /var/lib/propolis-export /etc/propolis.toml /etc/propolis-ssh
    userdel -r propolis-lecture 2>/dev/null || true
    userdel propolis 2>/dev/null || true
    userdel propolis-leurre 2>/dev/null || true
    echo "Tout est effacé."
else
    echo "Retiré. Restent /etc/propolis.toml et /var/lib/propolis (--tout pour les effacer)."
fi
