#!/bin/bash
# Installe Mètis sur une machine DÉDIÉE (Debian 12+, Ubuntu 24.04+). Relançable sans perdre les pièges.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "À lancer en root."; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 ou plus demandé."; exit 1; }
command -v openssl >/dev/null || { echo "openssl manque : apt install openssl"; exit 1; }
command -v nft >/dev/null || { echo "nftables manque : apt install nftables"; exit 1; }
python3 -c 'import ensurepip' 2>/dev/null || { echo "venv manque : apt install python3-venv"; exit 1; }

if [ ! -f /etc/metis.toml ]; then
    MACHINES=$(python3 -B -c 'import machines; print(*machines.MACHINES)')
    case "${1:-}" in interne) MACHINE=${2:-controleur-ad} ;; externe) MACHINE=${2:-routeur} ;; *) echo "Usage : sudo ./install.sh interne|externe [machine]
Machines : $MACHINES"; exit 1 ;; esac
    case " $MACHINES " in *" $MACHINE "*) ;; *) echo "Machine inconnue : $MACHINE. Au choix : $MACHINES"; exit 1 ;; esac
    install -m 640 metis.exemple.toml /etc/metis.toml
    sed -i "s/^mode = .*/mode = \"$1\"/; s/^machine = .*/machine = \"$MACHINE\"/" /etc/metis.toml
    echo "Réglages créés : /etc/metis.toml ($1, $MACHINE). Règle l'alerte et les ports, puis relance install.sh."
    exit 0
fi

SYSTEMD=0; [ -d /run/systemd/system ] && SYSTEMD=1
[ $SYSTEMD = 0 ] || systemctl stop 'metis-*' 2>/dev/null || true

# Un port déjà pris (souvent le vrai SSH) : on s'arrête, on ne touche pas à ta configuration.
python3 -I - <<'PY'
import socket, subprocess, sys
sys.path.insert(0, '.'); sys.dont_write_bytecode = True
import metis
c = metis.lire_conf('/etc/metis.toml'); pris = []
for n, p in c['ports'].items():
    if p:
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try: s.bind((metis.ecoute(c, n), p))
        except OSError as e: pris.append(f'{n} : port {p} ({e.strerror})')
        s.close()
if pris:
    try: print(subprocess.run(['ss', '-Htanp', 'sport = ' + ' or sport = '.join(f':{p}' for p in c['ports'].values() if p)], capture_output=True, text=True).stdout)
    except OSError: pass
    sys.exit("Ports pas libres :\n  " + "\n  ".join(pris) + "\nDéplace ton vrai SSH (Port dans sshd_config, teste-le) ou change le port du leurre.")
PY

id metis-leurre &>/dev/null || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin metis-leurre
id metis &>/dev/null || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin metis
usermod -aG metis-leurre metis
chown root:metis /etc/metis.toml; chmod 640 /etc/metis.toml

mkdir -p /opt/metis
cp -r *.py systemd /opt/metis/
cat > /usr/local/bin/metis <<'SH'
#!/bin/sh
# sudo metis rapport | fiche | blocage ...
[ "$(id -u)" = 0 ] || { echo "À lancer avec sudo."; exit 1; }
exec setpriv --reuid=metis --regid=metis --init-groups /usr/bin/python3 -I /opt/metis/metis.py "$@"
SH
chmod 755 /usr/local/bin/metis
for v in cowrie==3.1.13 opencanary==0.9.10 impacket==0.13.1; do
    d=/opt/metis/${v%%=*}
    [ -x "$d/bin/pip" ] || python3 -m venv "$d"
    "$d/bin/pip" install -q --disable-pip-version-check "$v"
done

B=$(python3 -I -c "import tomllib; print(tomllib.load(open('/etc/metis.toml','rb'))['dossier'])")
[ "$B" = /var/lib/metis ] || { echo "Les services systemd attendent dossier = \"/var/lib/metis\"."; exit 1; }
python3 -I metis.py preparer "$(echo /opt/metis/cowrie/lib/python3*/site-packages/cowrie/data/fs.pickle)"
chown root:metis-leurre "$B" "$B/leurres"; chmod 750 "$B"
chown -R root:metis-leurre "$B/leurres"; chmod -R u=rwX,g=rX,o= "$B/leurres"
chown -R metis-leurre:metis-leurre "$B/journaux"
chown -R metis:metis "$B/veille"; chmod 700 "$B/veille"

if [ $SYSTEMD = 1 ]; then
    cp systemd/*.service systemd/*.timer /etc/systemd/system/
    cp systemd/metis.tmpfiles /etc/tmpfiles.d/metis.conf
    systemctl daemon-reload
    # Repartir propre si le mode ou la machine a changé.
    for u in /etc/systemd/system/*.wants/metis-*; do [ ! -e "$u" ] || systemctl disable -q "$(basename "$u")"; done
    nft delete table inet metis_masque 2>/dev/null || true
    mapfile -t UNITES < <(python3 -I /opt/metis/metis.py unites)
    MASQUE=$(printf '%s\n' "${UNITES[@]}" | sed -n 's/^metis-masque@//p')
    rm -f /etc/sysctl.d/90-metis.conf
    if [ -n "$MASQUE" ]; then
        python3 -I /opt/metis/masque.py "$MASQUE" sysctl > /etc/sysctl.d/90-metis.conf
        sysctl -q -p /etc/sysctl.d/90-metis.conf
    fi
    systemctl enable -q --now "${UNITES[@]}"
    sleep 8
    systemctl start metis-test || { journalctl -u metis-test -n 20 --no-pager; exit 1; }
    echo "Mètis tourne. L'alerte de test doit être arrivée."
else
    echo "Fichiers installés. Pas de systemd ici : lance les services à la main."
fi
