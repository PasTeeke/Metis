#!/bin/bash
# Relie deux Propolis pour tout voir sur une seule page. Le central va lire la sonde par SSH, jamais l'inverse.
#   1. sur le central : sudo ./relier.sh central                        affiche la clé publique
#   2. sur la sonde   : sudo ./relier.sh sonde "ssh-ed25519 AAAA..."    n'autorise que la lecture des visites
#   3. sur le central : sudo ./relier.sh central externe 10.0.90.10:2200
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "À lancer en root."; exit 1; }
[ -d /opt/propolis ] && [ -f /etc/propolis.toml ] || { echo "Installe d'abord Propolis (install.sh)."; exit 1; }
D=/etc/propolis-ssh
case "${1:-}" in
central)
    install -d -o root -g propolis -m 750 $D
    [ -f $D/cle ] || ssh-keygen -q -t ed25519 -N '' -C propolis -f $D/cle
    chown propolis:propolis $D/cle; chmod 600 $D/cle
    if [ $# = 1 ]; then echo "Sur chaque sonde, lance :"; echo; echo "sudo ./relier.sh sonde \"$(cat $D/cle.pub)\""; exit 0; fi
    [[ "${2:-}" =~ ^[A-Za-z0-9_-]{1,30}$ && "${3:-}" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*:[0-9]+$ ]] || { echo "Usage : sudo ./relier.sh central nom adresse:port"; exit 1; }
    H=${3%:*}; P=${3##*:}
    ssh-keyscan -T 10 -t ed25519 -p "$P" "$H" 2>/dev/null > $D/vu || true
    [ -s $D/vu ] || { rm -f $D/vu; echo "$3 ne répond pas en SSH : pare-feu, port, ou règle nftables « admin » de la sonde ?"; exit 1; }
    echo "Empreinte de $3 :"; ssh-keygen -lf $D/vu
    echo "Compare avec la sonde : sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    if [ "${4:-}" != --oui ]; then read -rp "Identique ? (oui/non) " R; [ "$R" = oui ] || { rm -f $D/vu; echo "Rien n'a changé."; exit 1; }; fi
    touch $D/known_hosts; ssh-keygen -q -R "[$H]:$P" -f $D/known_hosts 2>/dev/null || true; ssh-keygen -q -R "$H" -f $D/known_hosts 2>/dev/null || true
    cat $D/vu >> $D/known_hosts; rm -f $D/vu $D/known_hosts.old; chown root:propolis $D/known_hosts; chmod 640 $D/known_hosts
    grep -q '^\[sondes\]' /etc/propolis.toml || printf '\n[sondes]\n' >> /etc/propolis.toml
    sed -i "/^\[sondes\]/,/^\[/{/^$2 *=/d}" /etc/propolis.toml
    sed -i "/^\[sondes\]/a $2 = \"$3\"" /etc/propolis.toml
    install -d -o propolis -g propolis -m 750 /var/lib/propolis/veille/sondes
    setpriv --reuid=propolis --regid=propolis --init-groups python3 -I /opt/propolis/propolis.py collecte
    [ ! -d /run/systemd/system ] || { systemctl enable -q --now propolis-collecte.timer; systemctl restart propolis-veille; }
    echo "Relié : les visites de « $2 » arrivent sur la page de suivi, toutes les 5 minutes." ;;
sonde)
    [[ "${2:-}" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9@._-]+)?$ ]] || { echo "Usage : sudo ./relier.sh sonde \"ssh-ed25519 AAAA...\""; exit 1; }
    id propolis-lecture &>/dev/null || useradd --system --create-home --home-dir /var/lib/propolis-lecture --shell /bin/sh propolis-lecture
    install -d -o propolis -g propolis-lecture -m 2750 /var/lib/propolis-export
    # La clé ne sait faire qu'une chose : afficher ce fichier. Ni terminal, ni tunnel. Tout appartient à root.
    install -d -o root -g propolis-lecture -m 750 /var/lib/propolis-lecture /var/lib/propolis-lecture/.ssh
    echo "restrict,command=\"/bin/cat /var/lib/propolis-export/visites.json\" $2" > /var/lib/propolis-lecture/.ssh/authorized_keys
    chown root:propolis-lecture /var/lib/propolis-lecture/.ssh/authorized_keys; chmod 640 /var/lib/propolis-lecture/.ssh/authorized_keys
    [ ! -d /run/systemd/system ] || systemctl restart propolis-veille
    echo "Prêt. Reviens sur le central : sudo ./relier.sh central NOM ADRESSE:PORT_SSH" ;;
*) sed -n '2,5p' "$0" | cut -c3-; exit 1 ;;
esac
