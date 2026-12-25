#!/bin/bash
# Essai réel sur une machine JETABLE avec systemd : installe, visite, vérifie les trois canaux, désinstalle.
# Usage : sudo tests/installation.sh interne|externe
set -euo pipefail
cd "$(dirname "$0")/.."
R=/tmp/propolis-recu; rm -f $R; touch $R
python3 tests/recepteur.py $R 2>/dev/null & RECEPTEUR=$!
trap 'kill $RECEPTEUR' EXIT
attendre() { for _ in $(seq 40); do grep -q -- "$1" $R && return 0; sleep 0.5; done; echo "ABSENT : $1"; cat $R; journalctl -u 'propolis-*' -n 80 --no-pager; exit 1; }

./install.sh "$1"
sed -i 's#^webhook = ""#webhook = "http://127.0.0.1:9099/"\nsmtp = "127.0.0.1"\nsmtp_port = 9025\nstarttls = false\nde = "a@exemple.fr"\nvers = "b@exemple.fr"\nsyslog = "127.0.0.1:9514"#; s/^# ssh = 22/ssh = 2222/' /etc/propolis.toml
./install.sh
for c in WEBHOOK MAIL SYSLOG; do attendre "$c.*"; done
attendre "test du jour OK"

echo "== services"; systemctl is-active propolis-parefeu propolis-ssh propolis-reseau propolis-web propolis-veille propolis-test.timer
echo "== visite depuis une autre adresse"
curl -s --interface 127.0.0.9 -A 'norma/0.4' http://127.0.0.1/ >/dev/null
curl -sk --interface 127.0.0.9 https://127.0.0.1/.env | grep -q SSH_PASSWORD
curl -s --interface 127.0.0.9 http://127.0.0.1:11434/api/tags | grep -q llama
attendre "outil possible : ARTEX"

echo "== miette"
python3 -I /opt/propolis/propolis.py miettes PC-ESSAI --adresse 127.0.0.1 --sortie /tmp/miettes
LIEN=$(grep -o '/partage/.*' /tmp/miettes/PC-ESSAI.txt | tr -d '\r')
curl -s --interface 127.0.0.8 "http://127.0.0.1$LIEN" >/dev/null
attendre "Miette vol"

echo "== les leurres ne sortent pas"
if setpriv --reuid=propolis-leurre --regid=propolis-leurre --init-groups python3 -c "import socket; socket.create_connection(('127.0.0.1', 9099), 3)" 2>/dev/null; then echo "SORTIE POSSIBLE"; exit 1; fi

echo "== page de suivi"; curl -sf http://127.0.0.1:8099/ | grep -q 127.0.0.9
echo "== une panne se voit"
systemctl stop propolis-reseau; systemctl start propolis-test && { echo "panne non vue"; exit 1; } || true
attendre "PANNE"
echo "== redémarrage"; systemctl start propolis-reseau; systemctl restart propolis-veille propolis-ssh; sleep 6; systemctl start propolis-test

./desinstaller.sh --tout
[ ! -e /opt/propolis ] && [ ! -e /var/lib/propolis ] && ! systemctl is-active -q propolis-ssh
echo "Essai réussi en mode $1"
