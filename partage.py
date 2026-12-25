"""Faux partage Windows (SMB 1, 2 et 3) avec de faux documents, en lecture seule. Note qui entre et quel fichier est ouvert.

Tourne sans droits root : impacket parle SMB en Python pur, Samba n'est pas installé.
"""
import json
import logging
import socket
import sys
import time
from logging.handlers import TimedRotatingFileHandler

from impacket import smb3structs, smbserver
from impacket.dcerpc.v5 import rpcrt

conf = json.loads(open(sys.argv[1], encoding='utf-8').read())
journal = logging.getLogger('partage')
sortie = TimedRotatingFileHandler(conf['journal'], when='midnight', backupCount=30, encoding='utf-8')
sortie.setFormatter(logging.Formatter('%(message)s'))
journal.addHandler(sortie)
journal.setLevel(logging.INFO)
journal.propagate = False


def ecouter_fixe(self, client=None):
    """Les canaux internes (liste des partages) ont un port connu, pour que le pare-feu n'ouvre que celui-là."""
    origine_rpc(self, client)
    if client is None:
        self._sock.close()
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(('127.0.0.1', next(PORTS_INTERNES)))


PORTS_INTERNES = iter((49771, 49772))
origine_rpc, rpcrt.DCERPCServer.__init__ = rpcrt.DCERPCServer.__init__, ecouter_fixe


def noter(ip, genre, texte):
    journal.info(json.dumps({'t': time.time(), 'ip': ip, 'service': 'smb', 'type': genre, 'texte': texte[:1000]}))


class Serveur(smbserver.SMBSERVER):
    daemon_threads = True

    def verify_request(self, requete, adresse):
        noter(adresse[0], 'contact', '')
        return True

    def handle_error(self, requete, adresse):
        pass    # un client qui coupe ou envoie n'importe quoi n'est pas une panne


def connexion(smbServer, connData, domain_name, user_name, host_name):
    if user_name:
        noter(connData['ClientIP'], 'login', f'{domain_name}\\{user_name} depuis {host_name}')


serveur = smbserver.SimpleSMBServer(conf['ecoute'], conf['port'], smbserverclass=Serveur)
serveur.setSMB2Support(True)
interne = serveur.getServer()
reglages = interne.getServerConfig()
for cle, valeur in (('server_name', conf['hote'].upper()[:15]), ('server_os', 'Windows Server 2016 Standard 14393'), ('server_domain', conf.get('domaine', 'WORKGROUP'))):
    reglages.set('global', cle, valeur)
interne.setServerConfig(reglages)
interne.processConfigFile()
interne.setAuthCallback(connexion)
for nom, commentaire in conf['partages'].items():
    serveur.addShare(nom, f"{conf['racine']}/{nom}", commentaire, readOnly='yes')


def ouvrir2(connId, smbServer, paquet):
    demande = smb3structs.SMB2Create(paquet['Data'])
    nom = demande['Buffer'][:demande['NameLength']].decode('utf-16le', 'replace')
    droits = demande['DesiredAccess']
    if nom and nom not in ('srvsvc', 'wkssvc'):
        ecrire = droits & (smb3structs.FILE_WRITE_DATA | smb3structs.GENERIC_WRITE | smb3structs.DELETE)
        lire = droits & (smb3structs.FILE_READ_DATA | smb3structs.GENERIC_READ)
        noter(smbServer.getConnectionData(connId)['ClientIP'], 'fichier', f"{'écriture refusée' if ecrire else 'ouvert' if lire else 'regardé'} : {nom}")
    return origine2(connId, smbServer, paquet)


origine2 = interne.hookSmb2Command(smb3structs.SMB2_CREATE, ouvrir2)
serveur.start()
