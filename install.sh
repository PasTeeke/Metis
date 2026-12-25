#!/bin/bash
# Installe Propolis sur une machine DÉDIÉE (Debian 12+, Ubuntu 24.04+). Relançable sans perdre les pièges.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "À lancer en root."; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 ou plus demandé."; exit 1; }
command -v openssl >/dev/null || { echo "openssl manque : apt install openssl"; exit 1; }
command -v nft >/dev/null || { echo "nftables manque : apt install nftables"; exit 1; }
python3 -c 'import ensurepip' 2>/dev/null || { echo "venv manque : apt install python3-venv"; exit 1; }

if [ ! -f /etc/propolis.toml ]; then
    case "${1:-}" in interne|externe) ;; *) echo "Usage : sudo ./install.sh interne|externe"; exit 1 ;; esac
    install -m 640 propolis.exemple.toml /etc/propolis.toml
    sed -i "s/^mode = .*/mode = \"$1\"/" /etc/propolis.toml
    echo "Réglages créés : /etc/propolis.toml. Règle l'alerte et les ports, puis relance install.sh."
    exit 0
fi

SYSTEMD=0; [ -d /run/systemd/system ] && SYSTEMD=1
[ $SYSTEMD = 0 ] || systemctl stop propolis-ssh propolis-reseau propolis-web propolis-veille 2>/dev/null || true

# Un port déjà pris (souvent le vrai SSH) : on s'arrête, on ne touche pas à ta configuration.
python3 -I - <<'PY'
import socket, subprocess, sys
sys.path.insert(0, '.'); sys.dont_write_bytecode = True
import propolis
c = propolis.lire_conf('/etc/propolis.toml'); pris = []
for n, p in c['ports'].items():
    if p:
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try: s.bind((c.get('ecoute', '0.0.0.0'), p))
        except OSError as e: pris.append(f'{n} : port {p} ({e.strerror})')
        s.close()
if pris:
    try: print(subprocess.run(['ss', '-Htanp', 'sport = ' + ' or sport = '.join(f':{p}' for p in c['ports'].values() if p)], capture_output=True, text=True).stdout)
    except OSError: pass
    sys.exit("Ports pas libres :\n  " + "\n  ".join(pris) + "\nDéplace ton vrai SSH (Port dans sshd_config, teste-le) ou change le port du leurre.")
PY

id propolis-leurre &>/dev/null || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin propolis-leurre
id propolis &>/dev/null || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin propolis
usermod -aG propolis-leurre propolis
chown root:propolis /etc/propolis.toml; chmod 640 /etc/propolis.toml

mkdir -p /opt/propolis
cp -r propolis.py cowrie_propolis.py systemd /opt/propolis/
for v in cowrie==3.1.13 opencanary==0.9.10; do
    d=/opt/propolis/${v%%=*}
    [ -x "$d/bin/pip" ] || python3 -m venv "$d"
    "$d/bin/pip" install -q --disable-pip-version-check "$v"
done

B=$(python3 -I -c "import tomllib; print(tomllib.load(open('/etc/propolis.toml','rb'))['dossier'])")
[ "$B" = /var/lib/propolis ] || { echo "Les services systemd attendent dossier = \"/var/lib/propolis\"."; exit 1; }
python3 -I propolis.py preparer "$(echo /opt/propolis/cowrie/lib/python3*/site-packages/cowrie/data/fs.pickle)"
chown root:propolis-leurre "$B" "$B/leurres"; chmod 750 "$B"
chown -R root:propolis-leurre "$B/leurres"; chmod -R u=rwX,g=rX,o= "$B/leurres"
chown -R propolis-leurre:propolis-leurre "$B/journaux"
chown -R propolis:propolis "$B/veille"; chmod 700 "$B/veille"

if [ $SYSTEMD = 1 ]; then
    cp systemd/*.service systemd/*.timer /etc/systemd/system/
    cp systemd/propolis.tmpfiles /etc/tmpfiles.d/propolis.conf
    systemctl daemon-reload
    systemctl enable --now propolis-parefeu propolis-ssh propolis-reseau propolis-web propolis-veille propolis-test.timer
    sleep 8
    systemctl start propolis-test || { journalctl -u propolis-test -n 20 --no-pager; exit 1; }
    echo "Propolis tourne. L'alerte de test doit être arrivée."
else
    echo "Fichiers installés. Pas de systemd ici : lance les services à la main."
fi
