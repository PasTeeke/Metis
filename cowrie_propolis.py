"""Lance Cowrie avec un correctif.

Cowrie 3.1.13 ferme le canal avant d'accepter la commande `ssh hôte commande`. Les clients
paramiko (fréquents chez les robots et les agents IA) voient une panne et partent.
À retirer quand Cowrie sera corrigé.
"""
import struct
import sys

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
sys.exit(run())
