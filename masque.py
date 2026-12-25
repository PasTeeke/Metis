"""Donne à la machine l'empreinte réseau d'une autre (IBM i, Windows, ESXi, Cisco...) face aux scanners comme « nmap -O ».

nftables envoie ici, par la file NFQUEUE 77, seulement les réponses qu'un scanner étudie : SYN-ACK, RST, ICMP.
On réécrit l'ordre des options TCP, la fenêtre, le TTL, le bit DF et le compteur IP. Le reste du trafic passe tout droit.
Si ce programme s'arrête, « bypass » laisse passer les paquets : les leurres marchent, mais la machine ressemble à Linux.
Bibliothèque standard seulement. Droit demandé : CAP_NET_ADMIN.
"""
import collections
import secrets
import socket
import struct
import sys

FILE = 77
DEFAUT = {
    'ttl': 64, 'fenetre': 0xFFFF,
    'options': 'M',             # ordre : M (MSS), W (échelle de fenêtre), S (SACK, avant l'horloge), T (horloge)
    'echelle': None,            # valeur de W
    'mss_du_client': False,     # annonce le plus petit MSS des deux
    'df_syn': True, 'df_rst': False, 'ecn': False, 'ack_rst': False,
    'id': 'suite',              # compteur IP : suite ou hasard
    'icmp_max': 56, 'code_echo': None,
    'df_echo': False,           # la réponse à un ping garde le bit DF de la demande
    'fin_sack': b'\x01\x01\x04\x02',    # SACK sans horloge : NOP NOP SACK, ou SACK puis fin d'options
    'nul': None, 'synfin': None, 'fpu': None,   # réponse aux paquets absurdes : None (comme Linux), rst ou drop
}
PROFILS = {nom: DEFAUT | p for nom, p in {
    'as400': {'options': 'MWT', 'echelle': 0, 'mss_du_client': True, 'nul': 'rst', 'synfin': 'drop'},                               # IBM i 7.1
    'windows': {'ttl': 128, 'fenetre': 0x2000, 'options': 'MWST', 'echelle': 8, 'df_rst': True, 'ecn': True, 'ack_rst': True,       # Server 2016
                'icmp_max': None, 'code_echo': 0, 'nul': 'rst', 'synfin': 'rst'},
    'esxi': {'options': 'MWST', 'echelle': 9, 'mss_du_client': True, 'df_rst': True, 'df_echo': True, 'fin_sack': b'\x04\x02\0\0'},                                               # ESXi 6.0
    'cisco': {'ttl': 255, 'fenetre': 0x1020, 'mss_du_client': True, 'df_syn': False, 'id': 'hasard', 'fpu': 'drop', 'df_echo': True},                # IOS 12 à 15
    'mainframe': {'fenetre': 0x8000, 'options': 'MWT', 'echelle': 0, 'df_syn': False, 'fpu': 'drop'},                               # z/OS 1.9
    'aix': {'fpu': 'drop', 'df_echo': True},                                                                                                         # AIX 6.1
    'imprimante': {'fenetre': 0x5B4, 'options': 'MWT', 'echelle': 0, 'df_syn': False, 'df_echo': True},                             # HP LaserJet
    'automate': {'ttl': 128, 'fenetre': 0x800, 'mss_du_client': True, 'df_syn': False, 'code_echo': 0},                             # Simatic 300
}.items()}
TOUS = 'fin|syn|rst|psh|ack|urg'


def regles(profil):
    """Règles nftables : ce qu'on refuse, et les réponses étudiées par les scanners, envoyées à la file."""
    p = PROFILS[profil]
    absurdes = [f'tcp flags & ({masque}) == {valeur} ' + ('limit rate 200/second reject with tcp reset' if p[cle] == 'rst' else 'drop')
                for cle, masque, valeur in (('nul', TOUS, '0x0'), ('synfin', 'fin|syn', '(fin|syn)'), ('fpu', TOUS, '(fin|psh|urg)')) if p[cle]]
    file = f'queue flags bypass to {FILE}'
    entree = absurdes + ([f'tcp flags & (fin|syn|rst|ack) == syn {file}'] if p['mss_du_client'] else []) + (
        [f'icmp type echo-request {file}'] if p['df_echo'] else [])
    sortie = ([f"ip ttl set {p['ttl']}"] if p['ttl'] != 64 else []) + [
        f'ip protocol tcp tcp flags & (syn|ack) == (syn|ack) {file}', f'ip protocol tcp tcp flags & rst == rst {file}',
        f'icmp type {{ echo-reply, destination-unreachable }} {file}']
    chaine = lambda nom, crochet, lien, lignes: '\n\t\t'.join([f'\tchain {nom} {{', f'type filter hook {crochet}; policy accept;', f'{lien} "lo" accept', *lignes]) + '\n\t}\n'
    return ('table inet propolis_masque\ndelete table inet propolis_masque\ntable inet propolis_masque {\n'
            + chaine('entree', 'input priority -5', 'iifname', entree) + chaine('sortie', 'output priority 10', 'oifname', sortie) + '}\n')


def reglages(profil):
    """Réglages du noyau : il doit vraiment se comporter comme l'annonce, sinon les transferts cassent."""
    p = PROFILS[profil]
    haut = 65535 if not p['echelle'] else 1 << 15 + p['echelle']
    return (f"net.ipv4.tcp_sack = {int('S' in p['options'])}\nnet.ipv4.tcp_window_scaling = {int('W' in p['options'])}\n"
            f"net.ipv4.tcp_timestamps = {2 if 'T' in p['options'] else 0}\nnet.ipv4.tcp_rmem = 4096 65535 {haut}\n")


def somme(octets):
    if len(octets) % 2:
        octets += b'\0'
    s = sum(struct.unpack(f'!{len(octets) // 2}H', octets))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def lire_options(brut):
    res, i = {}, 0
    while i < len(brut) and brut[i] != 0:
        if brut[i] == 1:
            i += 1
            continue
        if i + 1 >= len(brut) or brut[i + 1] < 2 or i + brut[i + 1] > len(brut):
            break
        res[brut[i]] = brut[i + 2:i + brut[i + 1]]
        i += brut[i + 1]
    return res


class Masque:
    def __init__(self, profil):
        self.p, self.id = PROFILS[profil], 0x1000
        self.mss = collections.OrderedDict()     # (adresse, port) du client -> MSS qu'il annonce
        self.echo = collections.OrderedDict()    # (adresse, identifiant, numéro) du ping -> bit DF

    def options(self, o, mss):
        """Mêmes options que la réponse de Linux, dans l'ordre de l'autre système."""
        res, voulues = b'\x02\x04' + struct.pack('!H', mss), self.p['options']
        if 3 in o and 'W' in voulues:
            res += b'\x01\x03\x03' + bytes((self.p['echelle'],))
        sack, temps = 4 in o and 'S' in voulues, o.get(8) if 'T' in voulues else None
        if temps:
            res += (b'\x04\x02' if sack else b'\x01\x01') + b'\x08\x0a' + temps
        elif sack:
            res += self.p['fin_sack']
        return res

    @staticmethod
    def retenir(table, cle, valeur):
        table[cle] = valeur
        if len(table) > 20000:
            table.popitem(last=False)

    def reecrire(self, paquet):
        """Paquet IPv4 -> paquet réécrit. Rend None s'il faut le laisser tel quel."""
        lg = (paquet[0] & 15) * 4
        if paquet[0] >> 4 != 4 or len(paquet) < lg + 8:
            return None
        ip, corps = bytearray(paquet[:lg]), bytearray(paquet[lg:])
        if ip[9] == 6:
            if len(corps) < 20:
                return None
            drapeaux, options = corps[13], lire_options(corps[20:(corps[12] >> 4) * 4])
            if drapeaux & 0x12 == 0x02:        # SYN d'un client : on retient son MSS, on ne touche à rien
                self.retenir(self.mss, bytes(ip[12:16] + corps[0:2]), struct.unpack('!H', options[2])[0] if len(options.get(2, b'')) == 2 else 1460)
                return None
            if drapeaux & 0x12 == 0x12:
                mss = 1460
                if self.p['mss_du_client']:
                    mss = min(mss, self.mss.get(bytes(ip[16:20] + corps[2:4]), mss))
                nouvelles = self.options(options, mss)
                if not self.p['ecn']:
                    corps[13] &= ~0x40
                struct.pack_into('!H', corps, 14, self.p['fenetre'])
                corps = corps[:20] + nouvelles
                corps[12] = len(corps) // 4 << 4
                df = self.p['df_syn']
            elif drapeaux & 0x04:
                if self.p['ack_rst'] and not drapeaux & 0x10:
                    corps[8:12] = corps[4:8][:3] + bytes((corps[7] ^ 1,))       # Windows ne laisse pas l'accusé à zéro
                df = self.p['df_rst']
            else:
                return None
            corps[16:18] = b'\0\0'
            corps[16:18] = struct.pack('!H', somme(bytes(ip[12:20]) + struct.pack('!BBH', 0, 6, len(corps)) + bytes(corps)))
        elif ip[9] == 1:
            if corps[0] == 8:
                self.retenir(self.echo, bytes(ip[12:16] + corps[4:8]), bool(ip[6] & 0x40))
                return None
            df = corps[0] == 0 and self.echo.get(bytes(ip[16:20] + corps[4:8]), False)
            if corps[0] == 3 and self.p['icmp_max']:
                corps = corps[:self.p['icmp_max'] - lg]
            if corps[0] == 0 and self.p['code_echo'] is not None:
                corps[1] = self.p['code_echo']
            corps[2:4] = b'\0\0'
            corps[2:4] = struct.pack('!H', somme(bytes(corps)))
        else:
            return None
        self.id = (self.id + 1) & 0xFFFF if self.p['id'] == 'suite' else secrets.randbelow(65536)
        struct.pack_into('!HHH', ip, 2, lg + len(corps), self.id, 0x4000 if df else 0)
        ip[8] = self.p['ttl']
        ip[10:12] = b'\0\0'
        ip[10:12] = struct.pack('!H', somme(bytes(ip)))
        return bytes(ip + corps)


# --- NFQUEUE, par netlink ---------------------------------------------------

def attribut(genre, donnees):
    return struct.pack('HH', 4 + len(donnees), genre) + donnees + b'\0' * (-len(donnees) % 4)


def message(genre, contenu, drapeaux=1):
    corps = struct.pack('!BBH', socket.AF_UNSPEC, 0, FILE) + contenu
    return struct.pack('=IHHII', 16 + len(corps), 3 << 8 | genre, drapeaux, 0, 0) + corps


def attributs(brut):
    res, i = {}, 0
    while i + 4 <= len(brut):
        lg, genre = struct.unpack_from('HH', brut, i)
        if lg < 4:
            break
        res[genre & 0x7FFF] = brut[i + 4:i + lg]
        i += lg + 3 & ~3
    return res


def servir(profil):
    m = Masque(profil)
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)       # NETLINK_NETFILTER
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind((0, 0))
    for contenu in (attribut(1, struct.pack('!BBH', 1, 0, socket.AF_INET)),      # s'attacher à la file
                    attribut(2, struct.pack('!IB', 0xFFFF, 2))):                 # recevoir les paquets entiers
        s.send(message(2, contenu, 5))                                           # 5 = avec accusé de réception
        erreur = struct.unpack_from('=i', s.recv(65536), 16)[0]
        if erreur:
            sys.exit(f'file {FILE} refusée : erreur {-erreur}')
    print(f'masque {profil} en place', flush=True)
    while True:
        try:
            brut = s.recv(1 << 17)
        except OSError as err:      # rafale : le noyau a jeté des avis, on continue
            print(f'file débordée : {err}', file=sys.stderr)
            continue
        while len(brut) >= 16:
            lg, genre = struct.unpack_from('=IH', brut)
            if genre == 3 << 8:
                a = attributs(brut[20:lg])
                numero, nouveau = a[1][:4], None
                try:
                    nouveau = m.reecrire(a.get(10, b''))
                except (IndexError, struct.error) as err:
                    print(f'paquet laissé tel quel : {err!r}', file=sys.stderr)
                s.send(message(1, attribut(2, struct.pack('!I', 1) + numero) + (attribut(10, nouveau) if nouveau else b'')))
            brut = brut[lg + 3 & ~3:]


if __name__ == '__main__':
    if not 2 <= len(sys.argv) <= 3 or sys.argv[1] not in PROFILS or sys.argv[2:] not in ([], ['nft'], ['sysctl']):
        sys.exit(f"usage : masque.py {'|'.join(PROFILS)} [nft|sysctl]")
    if sys.argv[2:]:
        print((regles if sys.argv[2] == 'nft' else reglages)(sys.argv[1]), end='')
    else:
        servir(sys.argv[1])
