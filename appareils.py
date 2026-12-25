"""Petits faux services des machines qui ne sont ni Linux ni Windows. Ils refusent tout et notent tout.

Bibliothèque standard seulement. Une classe par service, sur la base de as400.py.
"""
import base64
import binascii
import hashlib
import os
import re
import socket
import socketserver
import struct
import time

import as400
from as400 import Base, DO, DONT, EOR, IAC, WILL


def exact(b, n):
    """Lit n octets, ou lève EOFError."""
    return bytes(b.octet() for _ in range(n))


def b64(texte):
    try:
        return base64.b64decode(texte + '=' * (-len(texte) % 4)).decode('utf-8', 'replace')
    except (binascii.Error, ValueError):
        return texte


# --- Telnet en texte --------------------------------------------------------

TELNET = {      # ouverture (reconnue par nmap), accueil, demande du compte, demande du mot de passe, refus
    'routeur': (b'\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18\xff\xfd\x1f', '\r\n\r\nUser Access Verification\r\n', '\r\nUsername: ', '\r\nPassword: ', '\r\n% Login invalid\r\n'),
    'aix': (b'\xff\xfe%\xff\xfd\x18', '\r\n\r\nAIX Version 6\r\nCopyright IBM Corporation, 1982, 2012.\r\n', 'login: ', "\r\n{}'s Password: ",
            '\r\n3004-007 You entered an invalid login name or password.\r\n'),
    'imprimante': (b'\xff\xfc\x01\r\nHP JetDirect\r\n\r\nPassword:', '', '', '', '\r\nInvalid password.\r\nPassword:'),
}


class TelnetTexte(as400.Telnet):
    def parler(self):
        ouverture, accueil, compte, mdp, refus = TELNET[self.server.machine]
        self.request.sendall(ouverture)
        if accueil:
            time.sleep(0.3)     # nmap juge l'ouverture seule
            self.request.sendall(accueil.encode())
        echo = b'\xff\xfb\x01' in ouverture
        for _ in range(3):
            nom = ''
            if compte:
                self.request.sendall(compte.encode())
                nom = self.ligne(echo)
            self.request.sendall(mdp.format(nom[:30]).encode())
            self.noter('login', f'{nom} / {self.ligne()}')
            time.sleep(1)
            self.request.sendall(refus.encode())


# --- Terminal 3270 du mainframe ---------------------------------------------

def adresse3270(ligne, colonne):
    position = (ligne - 1) * 80 + colonne - 1
    return bytes(CODE3270[v] for v in (position >> 6, position & 63))


# Les 64 adresses possibles, telles que les terminaux 3270 les attendent (table de l'architecture 3270).
CODE3270 = bytes.fromhex('40c1c2c3c4c5c6c7c8c94a4b4c4d4e4f50d1d2d3d4d5d6d7d8d95a5b5c5d5e5f6061e2e3e4e5e6e7e8e96a6b6c6d6e6ff0f1f2f3f4f5f6f7f8f97a7b7c7d7e7f')


def ecran3270(hote, message=''):
    def a(ligne, colonne, octets):
        return b'\x11' + adresse3270(ligne, colonne) + octets
    protege, saisie, cache = b'\x1d\x60', b'\x1d\x40', b'\x1d\x4c'
    corps = b'\xf5\xc3' + a(1, 1, protege + as400.e(f'{hote}  z/OS V1R10   TSO/E LOGON'))
    corps += a(5, 1, protege + as400.e('ENTER LOGON PARAMETERS BELOW:'))
    corps += a(7, 1, protege + as400.e('USERID    ===>')) + a(7, 17, saisie + b'\x13') + a(7, 26, protege)
    corps += a(9, 1, protege + as400.e('PASSWORD  ===>')) + a(9, 17, cache) + a(9, 26, protege)
    if message:
        corps += a(3, 1, protege + as400.e(message))
    return corps.replace(b'\xff', b'\xff\xff') + bytes((IAC, EOR))


class Telnet3270(as400.Telnet):
    def parler(self):
        self.request.sendall(bytes((IAC, DO, 40)))      # reconnu par nmap ; on refuse ensuite TN3270E, le 3270 simple suffit
        if self.octet() != IAC:
            return
        self.commande()
        self.request.sendall(bytes((IAC, DONT, 40, IAC, DO, 24)))
        while True:
            r = self.commande() if self.octet() == IAC else None
            if r and r[0] == 'refus':
                return
            if r and r[0] == 'terminal':
                self.noter('client', f'terminal {r[1]}')
                break
        self.request.sendall(bytes((IAC, DO, 25, IAC, WILL, 25, IAC, DO, 0, IAC, WILL, 0)) + ecran3270(self.server.hote))
        for _ in range(5):
            champs = [c.decode('cp037', 'replace').strip('\0 ') for c in re.split(rb'\x11..', self.trame()[3:], flags=re.S)[1:]] + ['', '']
            message = ''
            if champs[0]:
                self.noter('login', f'{champs[0]} / {champs[1]}')
                message = f'IKJ56420I Userid {champs[0][:8].upper()} not authorized to use TSO'
            self.request.sendall(ecran3270(self.server.hote, message))


# --- Messagerie -------------------------------------------------------------

class Smtp(Base):
    def commande(self):
        self.octet()

    def parler(self):
        dire = lambda t: self.request.sendall(t.encode() + b'\r\n')
        hote = f'{self.server.hote}.{self.server.domaine}'
        dire(f'220 {hote} ESMTP Postfix')
        for _ in range(100):
            ligne = self.ligne()
            verbe, _, reste = ligne.partition(' ')
            verbe, mots = verbe.upper(), reste.split()
            if verbe == 'EHLO':
                self.noter('client', f'EHLO {reste}')
                dire(f'250-{hote}\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n250-AUTH PLAIN LOGIN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 DSN')
            elif verbe == 'AUTH' and mots:
                if mots[0].upper() == 'PLAIN':
                    if len(mots) < 2:
                        dire('334 ')
                    compte = b64(mots[1] if len(mots) > 1 else self.ligne()).split('\0')
                    self.noter('login', ' / '.join(compte[-2:]))
                elif mots[0].upper() == 'LOGIN':
                    if len(mots) < 2:
                        dire('334 VXNlcm5hbWU6')
                    nom = b64(mots[1] if len(mots) > 1 else self.ligne())
                    dire('334 UGFzc3dvcmQ6')
                    self.noter('login', f'{nom} / {b64(self.ligne())}')
                time.sleep(1)
                dire('535 5.7.8 Error: authentication failed: authentication failure')
            elif verbe in ('MAIL', 'RCPT'):
                self.noter('client', ligne)
                dire('250 2.1.0 Ok' if verbe == 'MAIL' else '554 5.7.1 Relay access denied')
            elif verbe == 'QUIT':
                return dire('221 2.0.0 Bye')
            elif verbe:
                dire({'HELO': f'250 {hote}', 'NOOP': '250 2.0.0 Ok', 'RSET': '250 2.0.0 Ok', 'VRFY': '252 2.0.0 ' + reste[:80],
                      'DATA': '503 5.5.1 Error: need RCPT command'}.get(verbe, '502 5.5.2 Error: command not recognized'))


class Pop(Base):
    def commande(self):
        self.octet()

    def parler(self):
        dire = lambda t: self.request.sendall(t.encode() + b'\r\n')
        dire('+OK Dovecot ready.')
        nom = ''
        for _ in range(50):
            verbe, _, reste = self.ligne().partition(' ')
            verbe = verbe.upper()
            if verbe == 'USER':
                nom = reste
                dire('+OK')
            elif verbe == 'PASS':
                self.noter('login', f'{nom} / {reste}')
                time.sleep(1)
                dire('-ERR [AUTH] Authentication failed.')
            elif verbe == 'CAPA':
                dire('+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nUSER\r\nSASL PLAIN LOGIN\r\n.')
            elif verbe == 'QUIT':
                return dire('+OK Logging out')
            elif verbe:
                dire('-ERR Unknown command.')


class Imap(Base):
    CAPACITES = 'IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN AUTH=LOGIN'

    def commande(self):
        self.octet()

    def parler(self):
        dire = lambda t: self.request.sendall(t.encode() + b'\r\n')
        dire(f'* OK [CAPABILITY {self.CAPACITES}] Dovecot ready.')
        for _ in range(50):
            mots = self.ligne().split(' ', 3)
            if len(mots) < 2:
                dire('* BAD Error in IMAP command received by server.')
                continue
            marque, verbe = mots[0][:50], mots[1].upper()
            if verbe == 'LOGIN' and len(mots) > 3:
                self.noter('login', f'{mots[2]} / {mots[3]}'.replace('"', ''))
                time.sleep(1)
                dire(f'{marque} NO [AUTHENTICATIONFAILED] Authentication failed.')
            elif verbe == 'CAPABILITY':
                dire(f'* CAPABILITY {self.CAPACITES}\r\n{marque} OK Pre-login capabilities listed, post-login capabilities have more.')
            elif verbe == 'LOGOUT':
                return dire(f'* BYE Logging out\r\n{marque} OK Logout completed.')
            else:
                dire(f'{marque} BAD Error in IMAP command received by server.')


# --- Contrôleur de domaine --------------------------------------------------

def tlv(genre, *contenus, long=False):
    corps = b''.join(contenus)
    n = len(corps)
    if long:                    # Active Directory écrit toujours les longueurs LDAP sur quatre octets
        return bytes((genre, 0x84)) + struct.pack('>I', n) + corps
    taille = bytes((n,)) if n < 128 else bytes((0x81, n)) if n < 256 else b'\x82' + struct.pack('>H', n)
    return bytes((genre,)) + taille + corps


def decouper(brut):
    """Éléments BER d'un bloc : [(étiquette, contenu)]. S'arrête au premier morceau incomplet."""
    res, i = [], 0
    while i + 2 <= len(brut):
        genre, n, i = brut[i], brut[i + 1], i + 2
        if n & 128:
            k = n & 127
            n, i = int.from_bytes(brut[i:i + k], 'big'), i + k
        if i + n > len(brut):
            break
        res.append((genre, brut[i:i + n]))
        i += n
    return res


class Ldap(Base):
    def lire_message(self):
        entete = exact(self, 2)
        if entete[0] != 0x30:
            raise EOFError
        n = entete[1]
        if n & 128:
            k = n & 127
            if not 0 < k <= 4:
                raise EOFError
            n = int.from_bytes(exact(self, k), 'big')
        if n > 65536:
            raise EOFError
        return decouper(exact(self, n))

    def racine(self):
        s = self.server
        dn = ','.join(f'DC={x}' for x in s.domaine.split('.'))
        conf = f'CN=Configuration,{dn}'
        return {
            'currentTime': [time.strftime('%Y%m%d%H%M%S.0Z', time.gmtime())], 'subschemaSubentry': [f'CN=Aggregate,CN=Schema,{conf}'],
            'dsServiceName': [f'CN=NTDS Settings,CN={s.hote},CN=Servers,CN=Default-First-Site-Name,CN=Sites,{conf}'],
            'namingContexts': [dn, conf, f'CN=Schema,{conf}', f'DC=DomainDnsZones,{dn}', f'DC=ForestDnsZones,{dn}'],
            'defaultNamingContext': [dn], 'schemaNamingContext': [f'CN=Schema,{conf}'], 'configurationNamingContext': [conf],
            'rootDomainNamingContext': [dn], 'supportedLDAPVersion': ['3', '2'],
            'supportedSASLMechanisms': ['GSSAPI', 'GSS-SPNEGO', 'EXTERNAL', 'DIGEST-MD5'], 'dnsHostName': [f'{s.hote}.{s.domaine}'],
            'ldapServiceName': [f'{s.domaine}:{s.hote.lower()}$@{s.domaine.upper()}'], 'isSynchronized': ['TRUE'], 'isGlobalCatalogReady': ['TRUE'],
            'domainFunctionality': ['7'], 'forestFunctionality': ['7'], 'domainControllerFunctionality': ['7']}

    def parler(self):
        s = lambda t: tlv(4, t.encode())
        def envoyer(numero, genre, *contenus):
            self.request.sendall(tlv(0x30, tlv(2, numero), tlv(genre, *contenus, long=True), long=True))
        resultat = lambda code, texte='': (tlv(10, bytes((code,))), s(''), s(texte))
        for _ in range(200):
            message = self.lire_message()
            numero, (genre, corps) = message[0][1], message[1]
            morceaux = decouper(corps)
            if genre == 0x60:                               # connexion
                nom, (methode, secret) = morceaux[1][1].decode('utf-8', 'replace'), morceaux[2]
                if methode == 0x80 and not nom and not secret:
                    envoyer(numero, 0x61, *resultat(0))
                    continue
                self.noter('login', f"{nom} / {secret.decode('utf-8', 'replace') if methode == 0x80 else 'NTLM ou Kerberos'}")
                envoyer(numero, 0x61, *resultat(49, '80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v3839\0'))
            elif genre == 0x63:                             # recherche
                base = morceaux[0][1].decode('utf-8', 'replace')
                self.noter('client', f"recherche LDAP dans « {base or 'racine'} »")
                if base or morceaux[1][1] != b'\0':
                    envoyer(numero, 0x65, *resultat(1, '000004DC: LdapErr: DSID-0C090A5C, comment: In order to perform this operation a successful bind must be completed on the connection., data 0, v3839\0'))
                    continue
                voulus = {v.decode('ascii', 'replace').lower() for _, v in decouper(morceaux[7][1])} if len(morceaux) > 7 else set()
                attributs = [tlv(0x30, s(k), tlv(0x31, *map(s, v), long=True), long=True) for k, v in self.racine().items()
                             if not voulus - {'*', '+'} or k.lower() in voulus]
                envoyer(numero, 0x64, s(''), tlv(0x30, *attributs, long=True))
                envoyer(numero, 0x65, *resultat(0))
            else:
                return


def entier(v):
    return tlv(2, v.to_bytes(v.bit_length() // 8 + 1, 'big'))


def principal(genre, *noms):
    return tlv(0x30, tlv(0xA0, entier(genre)), tlv(0xA1, tlv(0x30, *(tlv(0x1B, n.encode()) for n in noms))))


def kerberos(brut, s):
    """Rend (genre d'événement, texte, réponse). s : hote, domaine, comptes.

    Un compte piège existe : le mot de passe est toujours faux. Le dernier de la liste n'exige pas de préauthentification,
    faute classique : il donne un hash AS-REP tiré au hasard, donc impossible à casser.
    """
    demande = dict(decouper(decouper(decouper(brut)[0][1])[0][1]))
    corps = dict(decouper(decouper(demande[0xA4])[0][1]))
    domaine, service = decouper(corps[0xA2])[0][1], corps.get(0xA3, principal(2, 'krbtgt', s.domaine.upper()))
    noms = decouper(dict(decouper(decouper(corps[0xA1])[0][1]))[0xA1])[0][1] if 0xA1 in corps else b''
    compte = '/'.join(v.decode('utf-8', 'replace') for _, v in decouper(noms))
    preuves = [decouper(dict(decouper(x))[0xA1])[0][1] for _, x in decouper(decouper(demande[0xA3])[0][1])] if 0xA3 in demande else []
    types = [int.from_bytes(v, 'big', signed=True) for _, v in decouper(decouper(corps[0xA8])[0][1])] if 0xA8 in corps else []
    pieges, nom, etype = [c.lower() for c in s.comptes], compte.lower(), 23 if 23 in types else 18
    genre, quoi, ajout = 'client', 'compte cherché', b''
    if domaine.decode('utf-8', 'replace').lower() != s.domaine.lower():
        code = 68                                           # mauvais domaine
    elif nom in ('krbtgt', 'invité'):
        code = 18                                           # comptes désactivés dans tout domaine
    elif nom not in pieges and nom != 'administrateur':
        code = 6                                            # compte inconnu
    elif b'\x02' in preuves:
        genre, quoi, code = 'login', 'mot de passe essayé', 24
    elif pieges and nom == pieges[-1]:
        chiffre = lambda n: tlv(0x30, tlv(0xA0, entier(etype)), tlv(0xA1, entier(2)), tlv(0xA2, tlv(4, os.urandom(n))))
        billet = tlv(0x61, tlv(0x30, tlv(0xA0, entier(5)), tlv(0xA1, tlv(0x1B, domaine)), tlv(0xA2, principal(2, 'krbtgt', s.domaine.upper())), tlv(0xA3, chiffre(1020))))
        return genre, f"{compte}@{domaine.decode()} / Kerberos, hash AS-REP demandé", tlv(0x6B, tlv(0x30, tlv(0xA0, entier(5)), tlv(0xA1, entier(11)),
            tlv(0xA3, tlv(0x1B, domaine)), tlv(0xA4, corps[0xA1]), tlv(0xA5, billet), tlv(0xA6, chiffre(246))))
    else:
        code = 25                                           # préauthentification exigée : le compte existe
        info = tlv(0x30, tlv(0x30, tlv(0xA0, entier(18)), tlv(0xA1, tlv(0x1B, f'{s.domaine.upper()}{compte}'.encode()))), tlv(0x30, tlv(0xA0, entier(23))))
        preuve = lambda n, v=b'': tlv(0x30, tlv(0xA1, entier(n)), tlv(0xA2, tlv(4, v)))
        ajout = tlv(0xAC, tlv(4, tlv(0x30, preuve(19, info), preuve(2), preuve(16), preuve(15))))
    t = time.time()
    erreur = tlv(0x7E, tlv(0x30, tlv(0xA0, entier(5)), tlv(0xA1, entier(30)), tlv(0xA4, tlv(0x18, time.strftime('%Y%m%d%H%M%SZ', time.gmtime(t)).encode())),
                           tlv(0xA5, entier(int(t % 1 * 1e6))), tlv(0xA6, entier(code)), tlv(0xA9, tlv(0x1B, domaine)), tlv(0xAA, service), ajout))
    return genre, f"{compte or 'demande sans compte'}@{domaine.decode('utf-8', 'replace')} / Kerberos, {quoi}", erreur


def nom_dns(texte):
    return b''.join(bytes((len(x),)) + x.encode() for x in texte.split('.')) + b'\0'


def dns(brut, s):
    """Zone du faux domaine, et rien d'autre : jamais de recherche vers l'extérieur. s : hote, domaine, adresse."""
    numero, drapeaux, questions = struct.unpack('>HHH', brut[:6])
    if drapeaux & 0x8000 or questions != 1:
        raise ValueError('pas une question')
    morceaux, i = [], 12
    while brut[i]:
        if brut[i] > 63:
            raise ValueError('nom compressé')
        morceaux.append(brut[i + 1:i + 1 + brut[i]].decode('ascii', 'replace'))
        i += 1 + brut[i]
    genre, classe = struct.unpack('>HH', brut[i + 1:i + 5])
    question, nom, zone = brut[12:i + 5], '.'.join(morceaux).lower(), s.domaine.lower()
    hote = f'{s.hote.lower()}.{zone}'
    a, ns = (1, socket.inet_aton(s.adresse)), (2, nom_dns(hote))
    soa = (6, nom_dns(hote) + nom_dns(f'hostmaster.{zone}') + struct.pack('>5I', 1043, 900, 600, 86400, 3600))
    srv = lambda port: [(33, struct.pack('>HHH', 0, 100, port) + nom_dns(hote))]
    contenu = {zone: [a, ns, soa], hote: [a], f'gc._msdcs.{zone}': [a], f'domaindnszones.{zone}': [a], f'forestdnszones.{zone}': [a]}
    for service, port in (('ldap', 389), ('kerberos', 88), ('gc', 3268), ('kpasswd', 464)):
        for suffixe in (zone, f'default-first-site-name._sites.{zone}', f'dc._msdcs.{zone}', f'default-first-site-name._sites.dc._msdcs.{zone}'):
            contenu[f'_{service}._tcp.{suffixe}'] = srv(port)
    contenu[f'_ldap._tcp.pdc._msdcs.{zone}'], contenu[f'_ldap._tcp.gc._msdcs.{zone}'], contenu[f'_kerberos._udp.{zone}'] = srv(389), srv(3268), srv(88)
    code, reponses, autorite, texte = 0, [], b'', f"question DNS {({1: 'A', 2: 'NS', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 255: 'ANY'}).get(genre, genre)} {nom or '.'}"
    if nom == 'version.bind':
        version = b'Microsoft DNS 10.0.14393 (38391407)'
        reponses = [(16, bytes((len(version),)) + version)]
    elif genre in (251, 252):
        code, texte = 5, f'transfert de zone DNS demandé : {nom}'       # refusé, réglage d'origine d'un Windows
    elif nom != zone and not nom.endswith('.' + zone):
        code = 2                                            # échec : ce serveur ne cherche pas pour les autres
    else:
        reponses = [x for x in contenu.get(nom, []) if genre in (x[0], 255)]
        if not reponses:
            code = 0 if any(n == nom or n.endswith('.' + nom) for n in contenu) else 3
            autorite = nom_dns(zone) + struct.pack('>HHIH', 6, 1, 3600, len(soa[1])) + soa[1]
    entete = struct.pack('>6H', numero, 0x8080 | drapeaux & 0x0100 | (0x0400 if code in (0, 3) else 0) | code, 1, len(reponses), bool(autorite), 0)
    return 'client', texte, entete + question + b''.join(b'\xc0\x0c' + struct.pack('>HHIH', t, 1, 600, len(v)) + v for t, v in reponses) + autorite


class Trames(Base):
    """Kerberos et DNS en TCP : même message qu'en UDP, précédé de sa longueur."""
    def parler(self):
        lire, taille = (kerberos, '>I') if self.server.service == 'kerberos' else (dns, '>H')
        for _ in range(500):
            n = struct.unpack(taille, exact(self, struct.calcsize(taille)))[0]
            if not 10 < n < 65536:
                return
            genre, texte, reponse = lire(exact(self, n), self.server)
            self.noter(genre, texte)
            self.request.sendall(struct.pack(taille, len(reponse)) + reponse)


class Udp(socketserver.UDPServer):
    """Kerberos et DNS en UDP. Seulement en interne : une adresse source UDP se falsifie, et ces réponses s'amplifient."""
    max_packet_size = 4096

    def __init__(self, adresse, service, hote, noter, domaine, comptes, ip):
        self.service, self.hote, self.noter, self.domaine, self.comptes, self.adresse = service, hote, noter, domaine, comptes, ip
        super().__init__(adresse, None)

    def finish_request(self, requete, client):
        try:
            genre, texte, reponse = (kerberos if self.service == 'kerberos' else dns)(requete[0], self)
        except (ValueError, IndexError, KeyError, struct.error, UnicodeError):
            return self.noter(client[0], self.service, 'client', f'message illisible {requete[0][:100].hex()}')
        self.noter(client[0], self.service, genre, texte)
        requete[1].sendto(reponse, client)

    def handle_error(self, requete, client):
        pass


class Rpc(Base):
    """Port 135 : refuse l'association, comme un Windows à qui on parle mal."""
    def parler(self):
        recu = self.request.recv(4096)
        self.noter('client', recu.hex()[:400])
        appel = recu[12:16] if recu[:1] == b'\x05' and len(recu) >= 16 else b'\0\0\0\0'
        self.request.sendall(b'\x05\0\x0d\x03\x10\0\0\0\x18\0\0\0' + appel + b'\x04\0\x01\x05\0\0\0\0')


class Rdp(Base):
    """Bureau à distance : accepte la négociation comme un vrai Windows, note le nom annoncé, coupe au chiffrement."""
    def parler(self):
        for _ in range(3):
            entete = exact(self, 4)
            taille = struct.unpack('>H', entete[2:])[0]
            if entete[0] != 3 or not 11 <= taille <= 4096:
                return self.noter('client', 'demande de session chiffrée' if entete[0] == 0x16 else entete.hex())
            corps = exact(self, taille - 4)
            if corps[1] != 0xE0:
                return self.noter('client', corps.hex()[:400])
            nom = re.search(rb'mstshash=([^\r\n]{1,100})', corps)
            self.noter('login' if nom else 'client', f"{nom[1].decode('utf-8', 'replace')} / RDP" if nom else 'demande de session')
            suite = b''
            if corps[-8:-4] == b'\1\0\x08\0':              # le client propose des chiffrements : TLS (1), NLA (2)
                choix = corps[-4] & 2 or corps[-4] & 1
                suite = b'\x02\x1f\x08\0' + bytes((choix, 0, 0, 0)) if choix else b'\x03\0\x08\0\x05\0\0\0'
            self.request.sendall(struct.pack('>BBHB', 3, 0, 11 + len(suite), 6 + len(suite)) + b'\xd0\0\0\x12\x34\0' + suite)


# --- Automates --------------------------------------------------------------

class S7(Base):
    """Siemens S7-300 (port 102) : se laisse identifier, refuse le reste, note les ordres d'arrêt et d'écriture."""
    ORDRES = {0x04: 'lecture de variables', 0x05: 'ÉCRITURE de variables', 0x1A: 'ENVOI de programme', 0x1D: 'copie du programme',
              0x28: 'DÉMARRAGE demandé', 0x29: 'ARRÊT demandé'}

    def identite(self, liste):
        serie = 'S C-' + hashlib.sha256(self.server.hote.encode()).hexdigest()[:12].upper()
        if liste == 0x11:
            piece = lambda i, nom, *v: struct.pack('>H20sHBBBB', i, nom.ljust(20).encode(), 0, *v)
            return 28, [piece(1, '6ES7 315-2EH14-0AB0', 0, 6, 0, 1), piece(6, '6ES7 315-2EH14-0AB0', 0, 6, 0, 1), piece(7, '', 0x56, 3, 2, 6)]
        if liste == 0x1C:
            noms = ('S7300/ET200M station_1', 'CPU 315-2 PN/DP', '', 'Original Siemens Equipment', serie, 'CPU 315-2 PN/DP')
            return 34, [struct.pack('>H32s', i, n.encode()) for i, n in enumerate(noms, 1)]
        return 0, []

    def parler(self):
        for _ in range(200):
            entete = exact(self, 4)
            taille = struct.unpack('>H', entete[2:])[0]
            if entete[0] != 3 or not 7 <= taille <= 4096:
                return
            corps = exact(self, taille - 4)
            repondre = lambda x: self.request.sendall(struct.pack('>BBH', 3, 0, len(x) + 4) + x)
            if corps[1] == 0xE0:                            # ouverture de session
                repondre(corps[:1] + b'\xd0' + corps[4:6] + b'\0\x04\0' + corps[7:])
                continue
            s7 = corps[3:]
            if len(s7) < 11 or s7[0] != 0x32:
                return
            genre, ref, np = s7[1], s7[4:6], struct.unpack('>H', s7[6:8])[0]
            param, donnees = s7[10:10 + np], s7[10 + np:]
            dt = lambda g, p, d, err=b'': repondre(b'\x02\xf0\x80\x32' + bytes((g,)) + b'\0\0' + ref + struct.pack('>HH', len(p), len(d)) + err + p + d)
            if genre == 1 and param[0] == 0xF0:
                dt(3, b'\xf0\0\0\x01\0\x01\0\xf0', b'', b'\0\0')
            elif genre == 7 and len(donnees) >= 8:
                liste, index = struct.unpack('>HH', donnees[4:8])
                self.noter('client', f'lecture d\'identité S7 (liste {liste:#x})')
                n, pieces = self.identite(liste)
                corps = donnees[4:8] + struct.pack('>HH', n, len(pieces)) + b''.join(pieces)
                code = b'\0\0' if pieces else b'\xd4\x01'
                dt(7, b'\0\x01\x12\x08\x12\x84\x01\x01\0\0' + code, b'\xff\x09' + struct.pack('>H', len(corps)) + corps if pieces else b'\x0a\0\0\0')
            else:
                self.noter('client', self.ORDRES.get(param[0], f'ordre S7 {param[0]:#x}') + f' : {s7.hex()[:300]}')
                dt(3, param[:1], b'', b'\x81\x04')


class Modbus(Base):
    """Modicon M340 (port 502) : lectures plausibles et stables, écritures acceptées sans effet."""
    def parler(self):
        while True:
            entete = self.request.recv(7)
            if not entete:
                return
            taille = struct.unpack('>H', entete[4:6])[0] if len(entete) == 7 and entete[2:4] == b'\0\0' else 0
            unite, pdu = (entete[6], exact(self, taille - 1)) if 2 <= taille <= 254 else (0, b'\0')
            f, reste = pdu[0], pdu[1:]
            rendre = bytes((f | 128, 1))
            if f in (1, 2, 3, 4) and len(reste) == 4:
                debut, n = struct.unpack('>HH', reste)
                self.noter('client', f'lecture Modbus {f}, adresse {debut}, nombre {n}')
                if not 0 < n <= (125 if f > 2 else 2000):
                    rendre = bytes((f | 128, 3))
                else:
                    valeurs = b''.join(struct.pack('>H', 200 + hashlib.sha256(f'{f}/{debut + i}'.encode()).digest()[0] * 3) for i in range(n)) if f > 2 else bytes((n + 7) // 8)
                    rendre = bytes((f, len(valeurs))) + valeurs
            elif f in (5, 6, 15, 16) and len(reste) >= 4:
                self.noter('client', f'ÉCRITURE Modbus {f} : {pdu.hex()[:300]}')
                rendre = pdu[:5]
            elif f == 0x2B and reste[:1] == b'\x0e':
                self.noter('client', "lecture d'identité Modbus")
                objets = [b'Schneider Electric', b'BMX P34 2020', b'v2.5']
                rendre = b'\x2b\x0e\x01\x01\0\0\x03' + b''.join(bytes((i, len(o))) + o for i, o in enumerate(objets))
            else:
                self.noter('client', f'Modbus {entete.hex()}{pdu.hex()[:300]}')
            self.request.sendall((entete[:4] + b'\0\0\0\0')[:4] + struct.pack('>HB', len(rendre) + 1, unite) + rendre)
            if not taille:
                return          # ce n'était pas du Modbus


# --- Divers -----------------------------------------------------------------

class Vmware(Base):
    def commande(self):
        self.octet()

    def parler(self):
        self.request.sendall(b'220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP, MKSDisplayProtocol:VNC , VMXARGS supported, NFCSSL supported/t\r\n')
        nom = ''
        for _ in range(10):
            verbe, _, reste = self.ligne().partition(' ')
            if verbe.upper() == 'USER':
                nom = reste
                self.request.sendall(b'331 Password required for ' + nom[:50].encode() + b'.\r\n')
            elif verbe.upper() == 'PASS':
                self.noter('login', f'{nom} / {reste}')
                self.request.sendall(b'530 Login incorrect.\r\n')
            elif verbe:
                self.request.sendall(b'530 Please login with USER and PASS.\r\n')


class JetDirect(Base):
    REPONSES = {'INFO ID': '"HP LaserJet P3015"\r\n', 'INFO STATUS': 'CODE=10001\r\nDISPLAY="Ready"\r\nONLINE=TRUE\r\n', 'FSDIRLIST': 'FILEERROR=3\r\n',
                'FSUPLOAD': 'FILEERROR=3\r\n', 'INFO VARIABLES': 'COPIES=1\r\nPAPER=A4\r\n'}

    def parler(self):
        for _ in range(100):
            recu = self.request.recv(4096)
            if not recu:
                return
            texte = recu.decode('latin-1')
            self.noter('client', texte)
            for ligne in re.findall(r'@PJL ([^\r\n]+)', texte):
                for debut, reponse in self.REPONSES.items():
                    if ligne.upper().startswith(debut):
                        self.request.sendall(f'@PJL {ligne}\r\n{reponse}\x0c'.encode('latin-1'))


class Lpd(Base):
    def parler(self):
        self.noter('client', self.request.recv(1024).decode('latin-1'))
        self.request.sendall(b'\0')


class Rtsp(Base):
    def commande(self):
        self.octet()

    def parler(self):
        for _ in range(50):
            demande, entetes = self.ligne(), {}
            while ligne := self.ligne(vide=True):
                cle, _, valeur = ligne.partition(':')
                entetes[cle.strip().lower()] = valeur.strip()
            compte = entetes.get('authorization', '')
            if compte:
                self.noter('login', b64(compte[6:]).replace(':', ' / ', 1) if compte.lower().startswith('basic ') else compte)
            else:
                self.noter('client', demande)
            suite = f"CSeq: {entetes['cseq'][:20]}\r\n" if 'cseq' in entetes else ''
            alea = hashlib.md5(f'{time.time()}{id(self)}'.encode()).hexdigest()
            self.request.sendall((f'RTSP/1.0 401 Unauthorized\r\n{suite}WWW-Authenticate: Digest realm="Hikvision", nonce="{alea}", stale="FALSE"\r\n'
                                  'WWW-Authenticate: Basic realm="/"\r\n\r\n').encode())


class Ipcam(Base):
    def parler(self):
        self.noter('client', self.request.recv(1024).hex()[:400])
        self.request.sendall(b'\0\0\0\x10\0\0\0\x1e\0\0\0\x1e\0\0\0\0')


SERVICES = {'smtp': Smtp, 'soumission': Smtp, 'pop': Pop, 'imap': Imap, 'ldap': Ldap, 'catalogue': Ldap, 'kerberos': Trames, 'dns': Trames, 'rpc': Rpc, 'rdp': Rdp,
            's7': S7, 'modbus': Modbus, 'vmware': Vmware, 'jetdirect': JetDirect, 'lpd': Lpd, 'rtsp': Rtsp, 'ipcam': Ipcam,
            'annuaire': as400.Annuaire, 'ddm': as400.Muet, 'central': as400.Muet, 'base': as400.Muet, 'commande': as400.Muet, 'connexion': as400.Muet}


def genre(machine, service):
    if service == 'telnet':
        return {'as400': as400.Telnet, 'mainframe': Telnet3270}.get(machine, TelnetTexte)
    return as400.Ftp if service == 'ftp' else SERVICES[service]
