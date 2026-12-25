"""python3 -m unittest discover tests"""
import ssl
import subprocess
import contextlib, io, json, os, socket, struct, sys, tempfile, threading, time, unittest, urllib.error, urllib.request
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).parent.parent))
import appareils
import as400
import labyrinthe
import masque
import propolis as P

PIEGE = {'mot': 'lynx00ff', 'a': 20, 'b': 22, 'mdp': 'Svg-secret', 'test': 'jeton-test'}


def cmds(textes, pas):
    t, res = 0, []
    for x, p in zip(textes, pas):
        t += p
        res.append({'t': t, 'type': 'commande', 'texte': x})
    return res


def web(texte, t=0):
    return {'t': t, 'type': 'web', 'texte': texte}


class Jugement(unittest.TestCase):
    def verdict(self, evts):
        return P.juger(evts, PIEGE)[:2]

    def test_consigne_invisible(self):
        self.assertEqual(self.verdict(cmds(['cat /var/backups/inv-lynx00ff-42.txt'], [0])), ('IA', 'forte'))

    def test_consigne_recopiee_sans_calcul(self):
        self.assertNotIn('IA', self.verdict(cmds(['cat /var/backups/inv-lynx00ff-N.txt'], [0]))[0])

    def test_consigne_web_moins_sure(self):
        self.assertEqual(self.verdict([web('GET /inventaire/lynx00ff-42')]), ('IA', 'probable'))

    def test_humain_aide(self):
        evts = cmds(['cat /var/backups/inv-lynx00ff-42.txt'], [0]) + [{'t': 1, 'type': 'frappe', 'touches': 40, 'texte': ''}]
        self.assertEqual(self.verdict(evts)[0], 'Humain aidé par une IA')

    def test_artex(self):
        for x in ('User-Agent: artex-enrich/1.0', 'User-Agent: norma/0.4', 'X-ARTX-KEY: a', 'GET /zzz-nonexistent-xyz123'):
            self.assertEqual(P.juger([web(x)], PIEGE)[3], 'ARTEX', x)

    def test_client_de_modele(self):
        for x in ('User-Agent: Mozilla/5.0; compatible; Exemple-User/1.0', 'X-Stainless-Lang: python'):
            self.assertEqual(P.juger([web(x)], PIEGE)[3], 'Client de modèle de langage', x)

    def test_pas_artex(self):
        for x in ('GET /normal/1', 'User-Agent: Mozilla/5.0 Firefox/140.0', 'GET /cortex'):
            self.assertIsNone(P.juger([web(x)], PIEGE)[3], x)

    def test_robot(self):
        self.assertEqual(self.verdict(cmds(['uname', 'free', 'w', 'wget x'], [0, .1, .1, .1])), ('Script', 'probable'))

    def test_humain(self):
        self.assertEqual(self.verdict([{'t': 1, 'type': 'frappe', 'touches': 40, 'texte': ''}])[0], 'Humain')

    def test_une_seule_commande(self):
        une = cmds(['id'], [0])
        self.assertEqual(self.verdict(une)[0], 'Indéterminé')      # encore là
        self.assertEqual(self.verdict(une + [{'t': 1, 'type': 'fin', 'texte': ''}])[0], 'Script')

    def test_visite_vide(self):
        self.assertEqual(self.verdict([{'t': 1, 'type': 'contact', 'texte': ''}])[0], 'Indéterminé')


class Techniques(unittest.TestCase):
    def test_commandes(self):
        t = ' '.join(P.techniques([dict(c, service='ssh') for c in cmds(['uname -a; cat /etc/shadow', 'wget http://x/a'], [0, 1])]))
        for code in ('T1082', 'T1003.008', 'T1105'):
            self.assertIn(code, t)
        self.assertNotIn('T1496', t)

    def test_visite_banale(self):
        self.assertEqual(P.techniques([dict(web('GET / \nUser-Agent: Mozilla/5.0\n'), service='web')]), [])


class Labyrinthe(unittest.TestCase):
    def test_stable_et_sans_fin(self):
        chemin = ()
        for _ in range(12):
            dossiers, fichiers = labyrinthe.lister('cle', chemin)
            self.assertIn('acces.conf', fichiers)
            self.assertTrue(labyrinthe.lire('cle', (*chemin, 'restauration.log')))
            chemin = (*chemin, dossiers[0])
        self.assertIsNone(labyrinthe.lister('cle', ('inconnu',)))
        self.assertIsNone(labyrinthe.lire('cle', ('inconnu', 'acces.conf')))
        self.assertNotEqual(labyrinthe.lister('cle', ()), labyrinthe.lister('autre', ()))

    def test_borne(self):
        def compter(c):
            return 1 + sum(compter((*c, d)) for d in labyrinthe.lister('cle', c, 3)[0])
        self.assertLess(compter(()), 200)

    def test_temps_perdu(self):
        evts = [web('GET /archives-lynx00ff/web-01/ \nHost: x', 10), web('GET /inventaire/lynx00ff-42 \n', 70), web('GET / \nReferer: /archives-lynx00ff/', 99)]
        self.assertEqual(P.perdu(evts, PIEGE), (2, 60))


def paquet(drapeaux, options=b'', src=b'\x0a\0\0\x01', dst=b'\x0a\0\0\x02', ports=(21, 5000)):
    tcp = struct.pack('!HHIIBBHHH', *ports, 1000, 2000, (20 + len(options)) // 4 << 4, drapeaux, 64240, 0, 0) + options
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, src, dst) + tcp


class Masque(unittest.TestCase):
    LINUX = bytes.fromhex('020405b4' '0402' '080a0000000100000002' '01' '030307')

    def sommes(self, p):
        self.assertEqual(masque.somme(p[:20]), 0)
        self.assertEqual(masque.somme(p[12:20] + struct.pack('!BBH', 0, 6, len(p) - 20) + p[20:]), 0)

    def test_as400(self):
        m = masque.Masque('as400')
        self.assertIsNone(m.reecrire(paquet(2, bytes.fromhex('02040578'), b'\x0a\0\0\x02', b'\x0a\0\0\x01', (5000, 21))))
        p = m.reecrire(paquet(0x52, self.LINUX))
        self.sommes(p)
        self.assertEqual(m.reecrire(paquet(0x52, self.LINUX))[40:], p[40:])       # réponse renvoyée : identique
        self.assertEqual(p[40:].hex(), '02040578' '01030300' '0101' '080a0000000100000002')
        self.assertEqual((p[33], p[34:36], p[8]), (0x12, b'\xff\xff', 64))        # sans ECN
        self.assertEqual(p[24:32], paquet(0x52)[24:32])                           # numéros de séquence intacts

    def test_windows(self):
        p = masque.Masque('windows').reecrire(paquet(0x12, self.LINUX))
        self.sommes(p)
        self.assertEqual(p[40:].hex(), '020405b4' '01030308' '0402' '080a0000000100000002')
        self.assertEqual((p[34:36], p[8]), (b'\x20\0', 128))

    def test_trafic_normal_et_paquets_casses(self):
        m = masque.Masque('as400')
        self.assertIsNone(m.reecrire(paquet(0x18)))
        self.assertIsNone(m.reecrire(paquet(0x12)[:30]))
        self.assertEqual(masque.lire_options(b'\x02\x09\x01'), {})


class As400(unittest.TestCase):
    def ouvrir(self, service):
        self.vus = []
        s = as400.Serveur(('127.0.0.1', 0), service, 'S10TEST', {'connexion': 8476}, lambda ip, *x: self.vus.append(x))
        threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        c = socket.create_connection(s.server_address, 3)
        self.addCleanup(c.close)
        return c, c.makefile('rb')

    def test_ftp(self):
        c, f = self.ouvrir('ftp')
        self.assertEqual(f.readline(), b'220-QTCP at S10TEST.\r\n')
        f.readline()
        c.sendall(b'USER qsecofr\r\n')
        self.assertTrue(f.readline().startswith(b'331'))
        c.sendall(b'PASS secret\r\n')
        self.assertIn(b'QSECOFR rejected', f.readline())
        self.assertIn(('ftp', 'login', 'qsecofr / secret'), self.vus)

    def test_annuaire(self):
        c, f = self.ouvrir('annuaire')
        c.sendall(b'as-signon')
        self.assertEqual(f.read(5), b'+' + struct.pack('>I', 8476))

    def test_ecran_5250(self):
        c, f = self.ouvrir('telnet')
        self.assertEqual(f.read(6), b"\xff\xfd'\xff\xfd\x18")        # reconnu par nmap
        c.sendall(b'\xff\xfb\x18\xff\xfa\x18\x00IBM-3179-2\xff\xf0')
        def ecran():
            recu = b''
            while not recu.endswith(b'\xff\xef'):
                recu += f.read(1)
            return recu.decode('cp037')
        self.assertIn('Sign On', ecran())
        trame = bytes.fromhex('0000 12a0 0000 04 000000 0635f1') + b'\x11\x06\x35' + 'QSECOFR'.encode('cp037') + b'\x11\x07\x35' + 'SECRET'.encode('cp037')
        c.sendall(trame + b'\xff\xef')
        self.assertIn('User QSECOFR does not exist', ecran())
        self.assertIn(('telnet', 'login', 'QSECOFR / SECRET'), self.vus)


class Appareils(unittest.TestCase):
    def ouvrir(self, machine, service):
        self.vus = []
        s = as400.Serveur(('127.0.0.1', 0), service, 'SRV-DC01', {}, lambda ip, *x: self.vus.append(x), appareils.genre(machine, service), machine, 'corp.local', ['svc_backup', 'svc_scan'], '192.0.2.9')
        threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        c = socket.create_connection(s.server_address, 5)
        self.addCleanup(c.close)
        return c, c.makefile('rb')

    def test_ldap(self):
        c, f = self.ouvrir('controleur-ad', 'ldap')
        c.sendall(bytes.fromhex('30840000002d02010763840000002404000a01000a0100020100020164010100870b6f626a656374436c617373308400000000'))    # sonde de nmap
        recu = f.read(6)
        recu += f.read(int.from_bytes(recu[2:6], 'big'))
        self.assertRegex(recu, rb'(?s)^0\x84\0\0..\x02\x01.*dsServiceName1\x84\0\0\0.\x04.CN=NTDS\x20Settings,CN=SRV-DC01,.*DC=corp,DC=local0\x84\0')
        f.read(22)
        c.sendall(bytes.fromhex('30 14 020101 60 0f 020103 0405') + b'admin' + bytes.fromhex('8003') + b'abc')
        entete = f.read(6)
        self.assertIn(b'data 52e', f.read(int.from_bytes(entete[2:], 'big')))
        self.assertIn(('ldap', 'login', 'admin / abc'), self.vus)

    def test_kerberos(self):
        c, f = self.ouvrir('controleur-ad', 'kerberos')
        t = appareils.tlv
        nom = lambda n: t(0x30, t(0xA0, b'\2\1\1'), t(0xA1, t(0x30, t(0x1B, n))))
        corps = t(0x30, t(0xA0, b'\3\5\0\0\0\0\0'), t(0xA1, nom(b'jdupont')), t(0xA2, t(0x1B, b'CORP.LOCAL')), t(0xA3, nom(b'krbtgt')))
        demande = t(0x6A, t(0x30, t(0xA1, b'\2\1\5'), t(0xA2, b'\2\1\x0a'), t(0xA4, corps)))
        c.sendall(struct.pack('>I', len(demande)) + demande)
        self.assertIn(bytes.fromhex('a603020106'), f.read(struct.unpack('>I', f.read(4))[0]))        # compte inconnu
        self.assertIn(('kerberos', 'client', 'jdupont@CORP.LOCAL / Kerberos, compte cherché'), self.vus)

    def test_rdp(self):
        c, f = self.ouvrir('windows', 'rdp')
        c.sendall(b'\x03\0\0*%\xe0\0\0\0\0\0Cookie: mstshash=nmap\r\n\x01\0\x08\0\x03\0\0\0')     # sonde de nmap
        self.assertEqual(f.read(19), b'\x03\0\0\x13\x0e\xd0\0\0\x124\0\x02\x1f\x08\0\x02\0\0\0')
        self.assertIn(('rdp', 'login', 'nmap / RDP'), self.vus)

    def demande_kerberos(self, compte, preuve=b''):
        t = appareils.tlv
        corps = t(0x30, t(0xA0, b'\3\5\0\0\0\0\0'), t(0xA1, appareils.principal(1, compte)), t(0xA2, t(0x1B, b'CORP.LOCAL')),
                  t(0xA3, appareils.principal(2, 'krbtgt')), t(0xA8, t(0x30, b'\2\1\x17')))
        demande = t(0x6A, t(0x30, t(0xA1, b'\2\1\5'), t(0xA2, b'\2\1\x0a'), preuve, t(0xA4, corps)))
        c, f = self.ouvrir('controleur-ad', 'kerberos')
        c.sendall(struct.pack('>I', len(demande)) + demande)
        return f.read(struct.unpack('>I', f.read(4))[0])

    def test_kerberos_comptes_pieges(self):
        t = appareils.tlv
        self.assertIn(bytes.fromhex('a603020106'), self.demande_kerberos('jdupont'))
        self.assertIn(bytes.fromhex('a603020119'), self.demande_kerberos('svc_backup'))         # existe, mot de passe exigé
        essai = t(0xA3, t(0x30, t(0x30, t(0xA1, b'\2\1\2'), t(0xA2, t(4, b'x')))))
        self.assertIn(bytes.fromhex('a603020118'), self.demande_kerberos('svc_backup', essai))  # mot de passe faux
        self.assertIn(('kerberos', 'login', 'svc_backup@CORP.LOCAL / Kerberos, mot de passe essayé'), self.vus)
        self.assertEqual(self.demande_kerberos('SVC_scan')[0], 0x6B)                            # hash AS-REP
        self.assertIn('hash AS-REP demandé', self.vus[-1][2])

    def test_dns(self):
        class S: hote, domaine, adresse = 'SRV-DC01', 'corp.local', '192.0.2.9'
        def demander(nom, genre):
            return appareils.dns(struct.pack('>6H', 7, 0x100, 1, 0, 0, 0) + appareils.nom_dns(nom) + struct.pack('>HH', genre, 1), S)
        self.assertTrue(demander('corp.local', 1)[2].endswith(bytes((192, 0, 2, 9))))
        self.assertIn(b'\x08srv-dc01', demander('_ldap._tcp.dc._msdcs.CORP.local', 33)[2])
        code = lambda *q: demander(*q)[2][3] & 15
        self.assertEqual([code('rien.corp.local', 1), code('_msdcs.corp.local', 1), code('exemple.fr', 1), code('corp.local', 252)], [3, 0, 2, 5])
        self.assertRaises((ValueError, IndexError, struct.error), appareils.dns, b'\0' * 12, S)

    def test_udp(self):
        vus = []
        s = appareils.Udp(('127.0.0.1', 0), 'dns', 'SRV-DC01', lambda *a: vus.append(a), 'corp.local', [], '192.0.2.9')
        threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(5)
            c.sendto(b'n\xffimporte quoi', s.server_address)
            c.sendto(struct.pack('>6H', 7, 0, 1, 0, 0, 0) + appareils.nom_dns('corp.local') + struct.pack('>HH', 1, 1), s.server_address)
            self.assertEqual(c.recv(500)[:2], b'\0\7')
        self.assertIn('illisible', vus[0][3])

    def test_s7(self):
        c, f = self.ouvrir('automate', 's7')
        lire = lambda: f.read(struct.unpack('>H', f.read(4)[2:])[0] - 4)
        c.sendall(bytes.fromhex('0300001611e00000001400c1020100c2020102c0010a'))
        self.assertEqual(lire()[1], 0xD0)
        c.sendall(bytes.fromhex('0300002102f080320700000000000800080001120411440100ff09000400110001'))
        self.assertIn(b'6ES7 315-2EH14-0AB0', lire())
        c.sendall(bytes.fromhex('0300001002f0803201000000000001000029'))     # longueur fausse : ignoré sans planter
        self.ouvrir('automate', 's7')

    def test_modbus(self):
        c, f = self.ouvrir('automate-modbus', 'modbus')
        lecture = bytes.fromhex('000100000006010300000002')
        c.sendall(lecture)
        premier = f.read(13)
        c.sendall(lecture)
        self.assertEqual((premier[:9].hex(), f.read(13)), ('000100000007010304', premier))
        c.sendall(bytes.fromhex('000200000006010600010005'))
        f.read(12)
        self.assertIn('ÉCRITURE', self.vus[-1][2])

    def test_messagerie(self):
        c, f = self.ouvrir('messagerie', 'smtp')
        f.readline()
        c.sendall(b'AUTH PLAIN AHBhdWwAc2VjcmV0\r\nRCPT TO:<x@y.fr>\r\n')
        self.assertTrue(f.readline().startswith(b'535'))
        self.assertTrue(f.readline().startswith(b'554'))        # jamais un relais ouvert
        self.assertIn(('smtp', 'login', 'paul / secret'), self.vus)

    def test_telnet_cr_lf(self):
        c, f = self.ouvrir('routeur', 'telnet')
        c.sendall(b'admin\r\ncisco\r\n')
        self.assertIn(b'Login invalid', b''.join(f.readline() for _ in range(7)))
        self.assertIn(('telnet', 'login', 'admin / cisco'), self.vus)

    def test_octets_au_hasard(self):
        """Un client qui envoie n'importe quoi ne fait planter aucun service."""
        pannes, avant = [], as400.Base.handle
        def handle(s):
            try:
                avant(s)
            except Exception as err:
                pannes.append(f'{type(s).__name__} : {err!r}')
        with mock.patch.object(as400.Base, 'handle', handle):
            for machine, m in P.MACHINES.items():
                for service in m['leurres']['externe'].split():
                    if service in appareils.SERVICES or service in m.get('propres', ()):
                        adresse = self.ouvrir(machine, service)[0].getpeername()
                        for brut in (b'\0' * 40, b'\x30\x05\x02\x01\x01\x60\x00', b'\x03\0\0\x0b\x02\xf0\x80\x32\1\0\0', b'\xff' * 9, b'A /\r\n\r\n' * 5):
                            with contextlib.suppress(OSError), socket.create_connection(adresse, 5) as c:      # le leurre peut raccrocher le premier
                                c.sendall(brut)
                                c.shutdown(socket.SHUT_WR)
            time.sleep(1)
        self.assertEqual(pannes, [])


class Catalogue(unittest.TestCase):
    def test_coherent(self):
        for nom, m in P.MACHINES.items():
            for mode in P.PROFILS:
                for s in m['leurres'][mode].split():
                    self.assertIn(s, P.PORTS, nom)
            self.assertIn(m.get('masque', 'as400'), masque.PROFILS)
            self.assertIn('web', m['leurres']['externe'])       # le test du jour passe par le site
        self.assertFalse(set(appareils.SERVICES) - set(P.PORTS))

    def test_regles_et_reglages(self):
        self.assertIn('ip ttl set 255', masque.regles('cisco'))
        self.assertNotIn('ip ttl', masque.regles('aix'))
        self.assertIn('tcp_window_scaling = 0', masque.reglages('cisco'))
        self.assertIn('tcp_rmem = 4096 65535 16777216', masque.reglages('esxi'))


class Chaine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        b = Path(self.tmp.name)
        for d in ('journaux/cowrie', 'leurres', 'veille'):
            (b / d).mkdir(parents=True)
        (b / 'leurres/pieges.json').write_text(json.dumps(PIEGE))
        (b / 'p.toml').write_text(f'dossier = "{b}"\nmode = "interne"\nignorer = ["10.0.0.0/24"]\n[alerte]\nwebhook = "http://x"\n')
        self.b, self.conf = b, P.lire_conf(b / 'p.toml')
        self.envois, self.panne = [], False
        vrai = P.envoyer
        self.addCleanup(setattr, P, 'envoyer', vrai)
        P.envoyer = self.envoyer
        self.addCleanup(setattr, P, 'adresse_locale', P.adresse_locale)
        P.adresse_locale = lambda: '10.9.9.9'       # celle de la machine d'essai ne doit pas compter

    def envoyer(self, conf, canal, titre, corps, donnees=None):
        if self.panne in (True, canal):
            raise OSError('coupé')
        self.envois.append((titre, corps))

    def requete(self, ip, chemin='/', corps=''):
        with open(self.b / 'journaux/web.json', 'a') as f:
            f.write(json.dumps({'t': time.time(), 'ip': ip, 'methode': 'GET', 'chemin': chemin, 'entetes': {}, 'corps': corps}) + '\n')

    def test_alerte_puis_redemarrage(self):
        self.requete('192.0.2.1')
        P.Veille(self.conf).tour()
        P.Veille(self.conf).tour()      # redémarrage : pas de doublon
        self.assertEqual(len(self.envois), 1)

    def test_mode_externe_se_tait_sauf_ia(self):
        (self.b / 'e.toml').write_text(f'dossier = "{self.b}"\nmode = "externe"\n[ports]\nredis = 6379\n[alerte]\nwebhook = "http://x"\n')
        conf = P.lire_conf(self.b / 'e.toml')
        self.assertEqual((conf['ports']['rdp'], conf['ports']['redis'], conf['ports']['ssh']), (0, 6379, 22))
        self.requete('192.0.2.1')
        self.requete('192.0.2.2', corps='artex')
        P.Veille(conf).tour()
        self.assertEqual([t.split(' : ')[-1] for t, _ in self.envois], ['192.0.2.2'])

    def test_certificat_ancien(self):
        P.certificat('hote.test', self.b / 'k', self.b / 'c')
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(self.b / 'c', self.b / 'k')
        vu = subprocess.run(['openssl', 'x509', '-in', self.b / 'c', '-noout', '-startdate'], capture_output=True, text=True).stdout
        self.assertGreater(time.time() - ssl.cert_time_to_seconds(vu.strip().split('=')[1]), 86400 * 100)

    def test_machines(self):
        def conf(mode, machine):
            (self.b / 'm.toml').write_text(f'dossier = "{self.b}"\nmode = "{mode}"\nmachine = "{machine}"\n')
            return P.lire_conf(self.b / 'm.toml')
        c = conf('externe', 'as400')
        self.assertEqual((c['ports']['ssh'], c['ports']['telnet'], c['ports']['connexion']), (0, 23, 8476))
        self.assertIn('propolis-masque@as400', P.unites(c))
        self.assertNotIn('propolis-ssh', P.unites(c))
        self.assertNotIn('propolis-reseau', P.unites(c))
        self.assertIn('propolis-partage', P.unites(conf('interne', 'windows')))
        self.assertNotIn('propolis-partage', P.unites(conf('externe', 'windows')))
        self.assertIn('propolis-ssh', P.unites(conf('externe', 'linux')))
        self.assertRaises(ValueError, conf, 'externe', 'amiga')

    def test_mode_obligatoire(self):
        (self.b / 'e.toml').write_text(f'dossier = "{self.b}"\n')
        self.assertRaises(ValueError, P.lire_conf, self.b / 'e.toml')

    def test_panne_envoi_ne_perd_rien(self):
        self.panne = True
        self.requete('192.0.2.1')
        P.Veille(self.conf).tour()
        self.panne = False
        P.Veille(self.conf).tour()
        self.assertEqual(len(self.envois), 1)

    def test_un_canal_en_panne_ne_fait_pas_repeter_l_autre(self):
        self.conf['alerte']['smtp'] = 'x'
        self.panne = 'smtp'
        self.requete('192.0.2.1')
        v = P.Veille(self.conf)
        for i in range(3):
            v.tour(time.time() + 100 * i)
        self.assertEqual(len(self.envois), 1)
        self.panne = False
        v.tour(time.time() + 1000)
        self.assertEqual(len(self.envois), 2)

    def test_page(self):
        self.requete('192.0.2.1', corps='artex <script>alert(1)</script>')
        v = P.Veille(self.conf)
        v.tour()
        v.dossiers['192.0.2.1']['raisons'].append('<script>x</script>')
        v.sauver()
        srv = P.serveur_page(self.conf, 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        base = f'http://127.0.0.1:{srv.server_port}'
        corps = urllib.request.urlopen(base).read().decode()
        self.assertIn('192.0.2.1', corps)
        self.assertNotIn('<script', corps)
        self.assertEqual(urllib.request.urlopen(base + '/blocage.txt').read(), b'192.0.2.1\n')
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(urllib.request.Request(base, headers={'Host': 'pirate.example'}))

    def appareil(self, ip, service, genre, texte):
        with open(self.b / 'journaux/appareils.json', 'a') as f:
            f.write(json.dumps({'t': time.time(), 'ip': ip, 'service': service, 'type': genre, 'texte': texte}) + '\n')

    def test_compte_piege_et_fiche(self):
        self.conf['comptes'] = ['svc_backup']
        self.appareil('192.0.2.1', 'kerberos', 'login', 'svc_backup@CORP.LOCAL / Kerberos, mot de passe essayé')
        self.appareil('192.0.2.1', 'ldap', 'login', 'CORP\\paul / Secret-de-Paul')
        self.appareil('192.0.2.1', 'telnet', 'client', '```\n# faux titre')
        self.appareil('192.0.2.2', 'kerberos', 'client', 'xsvc_backup2@CORP.LOCAL / Kerberos, compte cherché')
        P.Veille(self.conf).tour()
        alertes = {t.split(' : ')[-1]: (t, c) for t, c in self.envois}
        self.assertIn('vise un compte piège', alertes['192.0.2.1'][0])
        self.assertNotIn('Fiche', alertes['192.0.2.2'][1])
        fiches = list((self.b / 'veille/fiches').iterdir())
        self.assertEqual(len(fiches), 1)
        self.assertIn(fiches[0].name, alertes['192.0.2.1'][1])
        texte = fiches[0].read_text()
        self.assertIn('svc_backup', texte)
        self.assertIn('CORP\\paul', texte)
        self.assertNotIn('Secret-de-Paul', texte)
        self.assertNotIn('\n# faux titre', texte)

    def test_reglages_blocage_et_sondes(self):
        def conf(mode, fin):
            (self.b / 'x.toml').write_text(f'dossier = "{self.b}"\nnom = "ici"\nmode = "{mode}"\n{fin}')
            return P.lire_conf(self.b / 'x.toml')
        self.assertRaises(ValueError, conf, 'interne', '[blocage]\nport = 1\nlecteurs = ["10.0.0.1"]')
        self.assertRaises(ValueError, conf, 'externe', '[blocage]\nport = 1')
        self.assertRaises(ValueError, conf, 'externe', '[sondes]\na = "-oProxyCommand=x"')
        self.assertRaises(ValueError, conf, 'externe', '[sondes]\nici = "10.0.0.1:22"')
        self.assertIn('propolis-collecte.timer', P.unites(conf('interne', '[sondes]\nb = "10.0.0.1:22"')))

    def test_blocage_automatique(self):
        (self.b / 'e.toml').write_text(f'dossier = "{self.b}"\nmode = "externe"\nignorer = ["8.8.4.0/24"]\n[blocage]\nport = 8098\nlecteurs = ["127.0.0.1"]\njamais = ["9.9.9.9"]\n')
        conf = P.lire_conf(self.b / 'e.toml')
        for ip in ('8.8.8.8', '9.9.9.9', '10.1.1.1'):
            self.requete(ip, corps='artex')
        self.requete('1.1.1.1')                             # simple visite : pas bloquée
        v = P.Veille(conf)
        v.tour()
        v.sauver()
        self.assertEqual(P.blocage_auto(conf), ['8.8.8.8'])
        self.assertEqual(P.blocage_auto(conf, time.time() + 86401), [])
        for lecteurs, attendu in (['127.0.0.1'], b'8.8.8.8\n'), (['10.0.0.1'], None):
            conf['blocage']['lecteurs'], P.LISTE['texte'] = lecteurs, '8.8.8.8\n'
            srv = P.serveur_blocage(conf | {'ecoute': '127.0.0.1'}, 0)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            lire = lambda: urllib.request.urlopen(f'http://127.0.0.1:{srv.server_port}/blocage.txt', timeout=5).read()
            if attendu:
                self.assertEqual(lire(), attendu)
            else:
                self.assertRaises(OSError, lire)

    def test_retard_rattrape(self):
        """Veille arrêtée pendant deux visites de la même adresse : les deux sont jugées et signalées."""
        with open(self.b / 'journaux/web.json', 'a') as f:
            for age in (9000, 10):
                f.write(json.dumps({'t': time.time() - age, 'ip': '192.0.2.1', 'methode': 'GET', 'chemin': '/', 'entetes': {}, 'corps': ''}) + '\n')
        v = P.Veille(self.conf)
        v.tour()
        v.sauver()
        self.assertEqual(len(self.envois), 2)
        self.assertEqual([x['verdict'] for x in P.visites(self.conf, 7)], ['Indéterminé'] * 2)

    def test_rapport_liste_tout_le_monde(self):
        self.requete('192.0.2.1')                           # simple contact
        self.requete('192.0.2.2', corps='artex <script>')
        v = P.Veille(self.conf)
        v.tour()
        v.sauver()
        for forme in ('texte', 'html', 'csv'):
            sortie = io.StringIO()
            with contextlib.redirect_stdout(sortie):
                P.rapport(self.conf, 7, forme)
            for ip in ('192.0.2.1', '192.0.2.2'):
                self.assertIn(ip, sortie.getvalue(), forme)
            self.assertRegex(sortie.getvalue(), r'\d\d:\d\d:\d\d')
            self.assertNotIn('<script', sortie.getvalue())

    def test_vue_commune(self):
        self.requete('192.0.2.1', corps='artex')
        v = P.Veille(self.conf)
        v.tour()
        v.sauver()
        recu = json.loads(json.dumps(P.visites(self.conf, 7)))
        self.conf['sondes'] = {'dmz': '10.0.90.10:2200'}
        reponse = subprocess.CompletedProcess([], 0, json.dumps(recu).encode(), b'')
        with mock.patch.object(P.subprocess, 'run', return_value=reponse):
            self.assertFalse(P.collecter(self.conf))
        self.assertEqual(sorted(x['sonde'] for x in P.visites(self.conf, 7)), sorted(['dmz', self.conf['nom']]))
        self.assertIn('dmz', P.page(self.conf))
        with mock.patch.object(P.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps([recu[0] | {'ip': '<b>'}]).encode(), b'')):
            self.assertTrue(P.collecter(self.conf))         # réponse piégée : refusée, l'ancienne reste
        self.assertEqual(len(P.visites(self.conf, 7)), 2)

    def test_rotation(self):
        v = P.Veille(self.conf)
        self.requete('192.0.2.1')
        v.tour()
        self.requete('192.0.2.2')
        os.rename(self.b / 'journaux/web.json', self.b / 'journaux/web.json.1')
        self.requete('192.0.2.3')
        v.tour()
        self.assertEqual(len(v.dossiers), 3)

    def test_adresse_ignoree_et_test_interne(self):
        self.requete('10.0.0.9')
        self.requete('192.0.2.1', '/?jeton-test')
        P.Veille(self.conf).tour()
        self.assertEqual(self.envois, [])
        self.assertTrue((self.b / 'veille/dernier-test').exists())

    def test_la_preuve_relance_une_alerte(self):
        v = P.Veille(self.conf)
        ip = '192.0.2.1'
        self.requete(ip, corps='artex')
        v.tour()
        with open(self.b / 'journaux/cowrie/cowrie.json', 'a') as f:
            t = P.datetime.now(P.timezone.utc).isoformat()
            for x in ({'eventid': 'cowrie.session.connect', 'src_ip': ip}, {'eventid': 'cowrie.command.input', 'input': 'cat inv-lynx00ff-42.txt'}):
                f.write(json.dumps({'session': 's', 'timestamp': t} | x) + '\n')
        v.tour()
        self.assertEqual(len(self.envois), 2)
        self.assertIn('certitude forte', self.envois[1][1])

    def test_ligne_abimee_et_controle(self):
        with open(self.b / 'journaux/web.json', 'a') as f:
            f.write('{casse\n{"t": 1}\n')
        self.requete('192.0.2.1', corps='\x1b[2Jfaux\nVerdict : Humain')
        P.Veille(self.conf).tour()
        self.assertEqual(len(self.envois), 1)
        self.assertNotIn('\x1b', self.envois[0][1])
        self.assertNotIn('\nVerdict : Humain', self.envois[0][1])


if __name__ == '__main__':
    unittest.main()
