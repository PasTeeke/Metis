"""Faux IBM i (AS400) : écran d'accueil 5250, FTP « QTCP » et serveurs hôtes. Refuse toujours, note tout."""
import re
import socketserver
import struct
import threading
import time

IAC, DONT, DO, WONT, WILL, SB, SE, EOR = 255, 254, 253, 252, 251, 250, 240, 239
SERVICES = {'as-central': 'central', 'as-database': 'base', 'as-rmtcmd': 'commande', 'as-signon': 'connexion'}
MAX = 4096


def e(texte):
    return texte.encode('cp037', 'replace')


def ecran(hote, message=''):
    """Écran « Sign On » en 5250 (RFC 1205) : effacer, écrire, deux champs, attendre la touche Entrée."""
    def a(ligne, colonne, octets):
        return bytes((0x11, ligne, colonne)) + octets
    vert, cache = b'\x20', b'\x27'
    corps = b'\x04\x40\x04\x11\x00\x18'
    corps += a(1, 35, vert + e('Sign On'))
    for i, (nom, valeur) in enumerate((('System', hote), ('Subsystem', 'QINTER'), ('Display', 'QPADEV0004'))):
        corps += a(2 + i, 47, vert + e(f'{nom} '.ljust(12, '.') + f' :   {valeur}'))
    champs = ('User', 'Password', 'Program/procedure', 'Menu', 'Current library')
    for i, nom in enumerate(champs):
        corps += a(6 + i, 16, vert + e((nom + ' ').ljust(34, '.')))
        # SF, format du champ (majuscules), attribut, longueur
        corps += a(6 + i, 52, b'\x1d\x40\x20' + (cache if i == 1 else b'\x24') + struct.pack('>H', 10) + b'\x00' * 10 + b'\x20')
    if message:
        corps += a(24, 1, b'\x22' + e(message))
    corps += a(24, 40, vert + e('(C) COPYRIGHT IBM CORP. 1980, 2009.'))
    corps += b'\x13\x06\x35' + b'\x04\x52\x00\x00'
    trame = struct.pack('>HHHBBBB', len(corps) + 10, 0x12A0, 0, 4, 0, 0, 3) + corps
    return trame.replace(b'\xff', b'\xff\xff') + bytes((IAC, EOR))


def champs_recus(trame):
    """Valeurs tapées : après l'en-tête, ligne, colonne, touche, puis SBA + texte pour chaque champ."""
    debut = 6 + (trame[6] if len(trame) > 6 else 4)
    return [m.decode('cp037', 'replace').replace('\0', ' ').strip() for m in re.split(rb'\x11..', trame[debut + 3:], flags=re.S)[1:]]


class Base(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(60)
        self.fin, self.apres_cr = time.time() + 600, False
        self.noter('contact', '')
        try:
            self.parler()
        except (OSError, EOFError, ValueError, IndexError, KeyError, struct.error):
            pass        # client parti, ou message cassé : on raccroche

    def noter(self, genre, texte):
        self.server.noter(self.client_address[0], self.server.service, genre, texte)

    def octet(self):
        o = self.request.recv(1)
        if not o or time.time() > self.fin:
            raise EOFError
        return o[0]

    def ligne(self, echo=False, vide=False):
        """Une ligne tapée. Les lignes vides sont sautées, sauf si « vide » ou « echo »."""
        texte = bytearray()
        while len(texte) < 2000:
            o = self.octet()
            suite, self.apres_cr = self.apres_cr and o in (0, 10), o == 13
            if suite:           # la fin de « CR LF » ou « CR NUL », déjà compté
                continue
            if o == IAC:
                self.commande()
            elif o in (10, 13):
                if texte or vide or echo:
                    break
            else:
                texte.append(o)
                if echo:
                    self.request.sendall(bytes((o,)))
        return texte.decode('utf-8', 'replace').strip('\0\r\n ')


class Telnet(Base):
    ecran5250 = False

    def commande(self):
        """Une commande telnet, l'octet IAC déjà lu. Rend le type de terminal s'il arrive."""
        c = self.octet()
        if c in (DO, DONT, WILL, WONT):
            option = self.octet()
            if c == WILL and option in (24, 39):
                self.request.sendall(bytes((IAC, SB, option, 1, IAC, SE)))
            return ('refus', '') if c == WONT and option == 24 else None
        if c == SB:
            brut = bytearray()
            while len(brut) < MAX:
                o = self.octet()
                if o == IAC and (o := self.octet()) == SE:
                    break
                brut.append(o)
            if brut[:2] == b'\x18\x00':
                return 'terminal', brut[2:].decode('ascii', 'replace')
        return ('fin', '') if c == EOR else None

    def parler(self):
        self.request.sendall(bytes((IAC, DO, 39, IAC, DO, 24)))
        while True:
            o = self.octet()
            if o != IAC:
                return self.texte(chr(o) if 32 < o < 127 else '')
            r = self.commande()
            if r and r[0] == 'terminal':
                self.noter('client', f'terminal {r[1]}')
                # 3179-2, 5555-C01... = terminal 5250 ; vt100, xterm... = texte
                return self.cinq250() if re.match(r'IBM-(3179|3180|3196|3477|5250|5251|5291|5292|5555)', r[1], re.I) else self.texte()
            if r and r[0] == 'refus':
                return self.texte()

    def trame(self):
        """Ce que le terminal envoie jusqu'à la marque de fin (EOR)."""
        trame = bytearray()
        while len(trame) < MAX:
            o = self.octet()
            if o != IAC:
                trame.append(o)
                continue
            c = self.request.recv(1, 2)     # MSG_PEEK : IAC doublé = octet 255
            if c == b'\xff':
                trame.append(self.octet())
            elif (r := self.commande()) and r[0] == 'fin':
                break
        return bytes(trame)

    def cinq250(self):
        self.request.sendall(bytes((IAC, DO, 25, IAC, WILL, 25, IAC, DO, 0, IAC, WILL, 0)) + ecran(self.server.hote))
        for _ in range(5):
            champs = champs_recus(self.trame()) + ['', '']
            message = ''
            if champs[0]:
                self.noter('login', f'{champs[0]} / {champs[1]}')
                message = f'CPF1120 - User {champs[0][:10]} does not exist.'
            self.request.sendall(ecran(self.server.hote, message))

    def texte(self, debut=''):
        """Client sans 5250 (robot, telnet simple) : le même écran, en texte."""
        self.request.sendall(f'\r\n{"":30}Sign On\r\n{"":45}System  . . . . :   {self.server.hote}\r\n'.encode())
        for _ in range(5):
            self.request.sendall(b'\r\n  User  . . . . . . . . . :   ')
            nom, debut = debut + self.ligne(), ''
            self.request.sendall(b'\r\n  Password  . . . . . . . :   ')
            self.noter('login', f'{nom} / {self.ligne()}')
            self.request.sendall(f'\r\n CPF1120 - User {nom[:10]} does not exist.\r\n'.encode())


FTP = {     # accueil, demande du mot de passe, refus, système
    'as400': ('220-QTCP at {hote}.\r\n220 Connection will close if idle more than 5 minutes.', '331 Enter password.',
              '530 Log on attempt by user {nom} rejected.', '215  OS/400 is the remote operating system. The TCP/IP version is "V7R1M0".'),
    'mainframe': ('220-FTPD1 IBM FTP CS V1R10 at {hote}, {heure}.\r\n220 Connection will close if idle for more than 5 minutes.', '331 Send password please.',
                  '530 PASS command failed', '215 MVS is the operating system of this server. FTP Server is running on z/OS.'),
}


class Ftp(Base):
    def commande(self):
        self.octet()

    def parler(self):
        dire = lambda t: self.request.sendall(t.encode('utf-8', 'replace') + b'\r\n')
        accueil, demande, refus, systeme = FTP[self.server.machine]
        dire(accueil.format(hote=self.server.hote, heure=time.strftime('%H:%M:%S on %Y-%m-%d')))
        nom = ''
        for _ in range(50):
            verbe, _, reste = self.ligne().partition(' ')
            verbe = verbe.upper()
            if verbe == 'USER':
                nom = reste[:100]
                dire(demande)
            elif verbe == 'PASS':
                self.noter('login', f'{nom} / {reste[:200]}')
                dire(refus.format(nom=nom[:10].upper()))
            elif verbe == 'SYST':
                dire(systeme)
            elif verbe == 'QUIT':
                return dire('221 QUIT subcommand received.')
            elif verbe:
                dire('530 Log on required.' if verbe in ('LIST', 'RETR', 'STOR', 'CWD', 'PWD', 'PASV', 'PORT', 'NLST', 'TYPE') else '500 Subcommand not valid.')


class Annuaire(Base):
    """Port 449 : donne le port d'un serveur hôte."""
    def parler(self):
        nom = self.request.recv(100).decode('ascii', 'replace').strip('\0\r\n ')
        self.noter('client', f'cherche {nom}')
        port = self.server.ports.get(SERVICES.get(nom.lower()), 0)
        self.request.sendall(b'+' + struct.pack('>I', port) if port else b'-\0\0\0\0')


class Muet(Base):
    """Serveurs hôtes : on note ce qui arrive et on raccroche."""
    def parler(self):
        self.noter('client', self.request.recv(1024).hex()[:400])


GENRES = {'ftp': Ftp, 'telnet': Telnet, 'annuaire': Annuaire}


class Serveur(socketserver.ThreadingTCPServer):
    daemon_threads = allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, adresse, service, hote, ports, noter, genre=None, machine='as400', domaine='', comptes=(), ip='127.0.0.1'):
        self.service, self.hote, self.ports, self.noter, self.machine, self.domaine = service, hote, ports, noter, machine, domaine
        self.comptes, self.adresse = comptes, ip
        self.places = threading.BoundedSemaphore(100)
        super().__init__(adresse, genre or GENRES.get(service, Muet))

    def process_request(self, requete, adresse):
        if not self.places.acquire(blocking=False):
            return self.shutdown_request(requete)
        super().process_request(requete, adresse)

    def process_request_thread(self, requete, adresse):
        try:
            super().process_request_thread(requete, adresse)
        finally:
            self.places.release()

    def handle_error(self, requete, adresse):
        pass
