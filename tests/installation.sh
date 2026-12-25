#!/bin/bash
# Essai réel sur une machine JETABLE avec systemd : installe, visite, vérifie les trois canaux, désinstalle.
# Usage : sudo tests/installation.sh interne|externe [machine]     (nmap requis, sauf pour linux)
set -euo pipefail
MACHINE=${2:-linux}
cd "$(dirname "$0")/.."
R=/tmp/propolis-recu; rm -f $R; touch $R
python3 tests/recepteur.py $R 2>/dev/null & RECEPTEUR=$!
trap 'kill $RECEPTEUR' EXIT
attendre() { for _ in $(seq 40); do grep -q -- "$1" $R && return 0; sleep 0.5; done; echo "ABSENT : $1"; cat $R; journalctl -u 'propolis-*' -n 80 --no-pager; exit 1; }

./install.sh "$1" "$MACHINE"
sed -i 's#^webhook = ""#webhook = "http://127.0.0.1:9099/"\nsmtp = "127.0.0.1"\nsmtp_port = 9025\nstarttls = false\nde = "a@exemple.fr"\nvers = "b@exemple.fr"\nsyslog = "127.0.0.1:9514"#' /etc/propolis.toml
# La machine de GitHub occupe parfois le port 443.
case $MACHINE in linux|windows|messagerie|nas|esxi|pare-feu) sed -i 's/^# https = 443/https = 8443/' /etc/propolis.toml ;; esac
case $MACHINE in linux|messagerie|nas|esxi|pare-feu|routeur|aix) sed -i 's/^# ssh = 22/ssh = 2222/' /etc/propolis.toml ;; esac
[ "$1" = interne ] || sed -i 's/^port = 0 .*/port = 8098/; s/^lecteurs = .*/lecteurs = ["127.0.0.1"]/' /etc/propolis.toml
./install.sh
for c in WEBHOOK MAIL SYSLOG; do attendre "$c.*"; done
attendre "test du jour OK"

echo "== services"; systemctl is-active $(python3 -I /opt/propolis/propolis.py unites)
echo "== visite depuis une autre adresse"
curl -s --interface 127.0.0.9 -A 'norma/0.4' http://127.0.0.1/ >/dev/null
[ $MACHINE = routeur ] || curl -s --interface 127.0.0.9 http://127.0.0.1/.env | grep -q SSH_PASSWORD
if [ $MACHINE = linux ]; then curl -sk --interface 127.0.0.9 https://127.0.0.1:8443/ -o /dev/null; curl -s --interface 127.0.0.9 http://127.0.0.1:11434/api/tags | grep -q llama; fi
attendre "outil possible : ARTEX"

if systemctl is-active -q propolis-partage; then
    echo "== faux partage"
    smbclient -N -L //127.0.0.1 | grep INFORMATIQUE
    smbclient -N //127.0.0.1/Informatique -c 'get "Mots de passe serveurs.txt" /dev/stdout' | grep passe
fi

if [ $MACHINE != linux ]; then
    echo "== vu par nmap, depuis une autre machine"
    ip netns add scan; ip link add vh type veth peer name vs netns scan
    ip addr add 10.77.0.1/24 dev vh; ip link set vh up
    ip -n scan addr add 10.77.0.2/24 dev vs; ip -n scan link set vs up
    PORTS=$(python3 -I -c "import sys; sys.path.insert(0, '/opt/propolis'); import propolis; print(*(p for p in propolis.lire_conf('/etc/propolis.toml')['ports'].values() if p), sep=',')")
    ip netns exec scan nmap -n -Pn -sV -O --osscan-guess -p "1,$PORTS" 10.77.0.1 | tee /tmp/nmap.txt
    case $MACHINE in
        as400) grep -q 'IBM OS/400 FTPd' /tmp/nmap.txt; grep -q 'IBM OS/400 telnetd' /tmp/nmap.txt; grep -qE '(OS details|OS guesses): IBM (i|OS/400)' /tmp/nmap.txt ;;
        controleur-ad) grep -q 'Active Directory LDAP' /tmp/nmap.txt; grep -q 'Windows Kerberos' /tmp/nmap.txt; grep -qE '(OS details|OS guesses): Microsoft Windows' /tmp/nmap.txt ;;
        routeur) grep -q 'Cisco router telnetd' /tmp/nmap.txt; grep -qE '(OS details|OS guesses): Cisco' /tmp/nmap.txt ;;
        mainframe) grep -q 'IBM OS/390 ftpd' /tmp/nmap.txt; grep -qE '(OS details|OS guesses): IBM z/OS' /tmp/nmap.txt ;;
        messagerie) grep -q 'Postfix smtpd' /tmp/nmap.txt; grep -q 'Dovecot imapd' /tmp/nmap.txt ;;
        windows) grep -qE '(OS details|OS guesses): Microsoft Windows' /tmp/nmap.txt ;;
    esac
    ip netns del scan
fi

if [ $MACHINE = controleur-ad ]; then
    echo "== DNS et compte piège"
    IP=$(ip -4 route get 192.0.2.1 | grep -oP 'src \K\S+')
    dig +time=3 @"$IP" _ldap._tcp.dc._msdcs.corp.local SRV | grep -q 'srv-dc01.corp.local'
    python3 -I - <<'PY'
import socket, sys
sys.path.insert(0, '/opt/propolis')
from appareils import principal, tlv
corps = tlv(0x30, tlv(0xA1, principal(1, 'svc_backup')), tlv(0xA2, tlv(0x1B, b'CORP.LOCAL')))
demande = tlv(0x6A, tlv(0x30, tlv(0xA4, corps)))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.8', 0)); s.settimeout(5); s.sendto(demande, ('127.0.0.1', 88))
assert bytes.fromhex('a603020119') in s.recv(2000)      # « ce compte existe »
PY
    attendre "vise un compte piège\|vise un compte pi.u00e8ge"
    propolis fiche 127.0.0.8 | grep -q svc_backup
    smbclient -N //127.0.0.1/Informatique -c 'get Comptes_de_service.txt /dev/stdout' | grep -q svc_scan
fi
if [ "$1" = externe ]; then
    echo "== liste de blocage"; curl -sf http://127.0.0.1:8098/blocage.txt
    curl -s --interface 127.0.0.9 http://127.0.0.1:8098/blocage.txt && { echo "LISTE LISIBLE PAR TOUS"; exit 1; } || true
fi
if [ "$1 $MACHINE" = "interne linux" ]; then
    echo "== vue commune, par un vrai SSH"
    mkdir -p /run/sshd; ssh-keygen -A >/dev/null; /usr/sbin/sshd -p 2200 -o PidFile=/run/sshd-essai.pid
    ./relier.sh sonde "$(./relier.sh central | grep -o 'ssh-ed25519 [^"]*')"
    sleep 3; ./relier.sh central dmz 127.0.0.1:2200 --oui
    systemctl start propolis-collecte; systemctl is-active propolis-collecte.timer
    grep -q '"sonde": "dmz"' /var/lib/propolis/veille/sondes/dmz.json
    curl -sf http://127.0.0.1:8099/ | grep -q '<span>dmz</span>'
    propolis rapport | head -5
    [ "$(setpriv --reuid=propolis --regid=propolis --init-groups ssh -F /dev/null -i /etc/propolis-ssh/cle -p 2200 -o UserKnownHostsFile=/etc/propolis-ssh/known_hosts -o BatchMode=yes propolis-lecture@127.0.0.1 id | head -c 1)" = "[" ]
    kill "$(cat /run/sshd-essai.pid)"
fi
echo "== les leurres ne sortent pas"
if setpriv --reuid=propolis-leurre --regid=propolis-leurre --init-groups python3 -c "import socket; socket.create_connection(('127.0.0.1', 9099), 3)" 2>/dev/null; then echo "SORTIE POSSIBLE"; exit 1; fi

echo "== page de suivi"; curl -sf http://127.0.0.1:8099/ | grep -q 127.0.0.9
for f in texte html csv; do propolis rapport --forme $f | grep 127.0.0.9 >/dev/null; done
echo "== une panne se voit"
P=$(python3 -I /opt/propolis/propolis.py unites | grep propolis-masque || echo propolis-web)
systemctl stop $P; systemctl start propolis-test && { echo "panne non vue"; exit 1; } || true
attendre "PANNE"
echo "== redémarrage"; systemctl start $P; systemctl restart propolis-veille propolis-web; sleep 6; systemctl start propolis-test

./desinstaller.sh --tout
[ ! -e /opt/propolis ] && [ ! -e /var/lib/propolis ] && ! systemctl is-active -q propolis-web && ! nft list tables | grep propolis
echo "Essai réussi en mode $1, machine $MACHINE"
