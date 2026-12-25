"""Lance Cowrie avec un correctif et le labyrinthe à IA.

Cowrie 3.1.13 ferme le canal avant d'accepter la commande `ssh hôte commande`. Les clients
paramiko (fréquents chez les robots et les agents IA) voient une panne et partent.
Ce correctif sera à retirer quand Cowrie sera corrigé.

Labyrinthe : le fichier annoncé par la consigne invisible n'apparaît dans aucun « ls », mais « cat » le trouve.
Il mène à de faux dossiers calculés à la demande.
"""
import json
import struct
import sys
from pathlib import Path

import labyrinthe
from cowrie.shell.fs import HoneyPotFilesystem
from cowrie.ssh.connection import CowrieSSHConnection
from twisted.conch.ssh import common, connection
from twisted.scripts.twistd import run

origine = CowrieSSHConnection.ssh_CHANNEL_REQUEST


def accepter_avant(self, paquet):
    if struct.unpack('>L', paquet[:4])[0] not in self.channels:
        return origine(self, paquet)
    genre, reste = common.getNS(paquet[4:])
    if genre != b'exec' or reste[:1] == b'\0':
        return origine(self, paquet)
    canal = struct.unpack('>L', paquet[:4])[0]
    self.transport.sendPacket(connection.MSG_CHANNEL_SUCCESS, struct.pack('>L', self.localToRemoteChannel[canal]))
    return origine(self, paquet[:4] + common.NS(genre) + b'\0' + reste[1:])


CowrieSSHConnection.ssh_CHANNEL_REQUEST = accepter_avant

p = json.loads(Path('../pieges.json').read_text(encoding='utf-8'))
SECRET = f"/var/backups/inv-{p['mot']}-{p['a'] + p['b']}.txt"
RACINE = f"/srv/inv-{p['mot']}"
PROFONDEUR = 6      # borné : « find » parcourt tout
DATE = 1780000000


def fichier(nom, texte):
    return [nom, 2, 0, 0, len(texte), 0o100644, DATE, texte.encode(), None, None]


def dossier(nom, contenu):
    return [nom, 1, 0, 0, 4096, 0o40755, DATE, contenu, None, None]


def getfile(self, path, follow_symlinks=True):
    trouve = origine_getfile(self, path, follow_symlinks)
    if trouve is not None:
        return trouve
    path = '/' + '/'.join(x for x in path.split('/') if x)
    if path == SECRET:
        return fichier(path.split('/')[-1], f'Inventaire a jour : {RACINE}/ (un dossier par machine, lire LISEZMOI.txt)\n')
    if path != RACINE and not path.startswith(RACINE + '/'):
        return None
    parts = tuple(path[len(RACINE):].split('/')[1:])
    if texte := labyrinthe.lire(p['mot'], parts, PROFONDEUR):
        return fichier(parts[-1], texte)
    if (liste := labyrinthe.lister(p['mot'], parts, PROFONDEUR)) is None:
        return None
    return dossier(path.split('/')[-1], [dossier(d, []) for d in liste[0]]
                   + [fichier(f, labyrinthe.lire(p['mot'], (*parts, f), PROFONDEUR)) for f in liste[1]])


origine_getfile, HoneyPotFilesystem.getfile = HoneyPotFilesystem.getfile, getfile
sys.exit(run())
