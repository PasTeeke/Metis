"""python3 -m unittest discover tests"""
import json, os, sys, tempfile, threading, time, unittest, urllib.error, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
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

    def test_miette_dit_d_ou_vient_la_fuite(self):
        (self.b / 'leurres/cowrie/etc').mkdir(parents=True)
        (self.b / 'leurres/pieges.json').write_text(json.dumps(PIEGE | {'compte': 'sauvegarde'}))
        self.conf['niveau'] = 'ia'
        P.semer(self.conf, ['PC-COMPTA', 'SRV-RH'], '10.1.1.1', self.b / 'sortie')
        m = P.miettes(self.conf)
        self.assertNotEqual(m['PC-COMPTA']['compte'], m['SRV-RH']['compte'])
        self.assertIn(m['SRV-RH']['mdp'], (self.b / 'sortie/SRV-RH.txt').read_text())
        self.assertIn(m['SRV-RH']['mdp'], (self.b / 'leurres/cowrie/etc/userdb.txt').read_text())
        self.requete('192.0.2.1', corps='user=' + m['SRV-RH']['compte'])
        P.Veille(self.conf).tour()
        self.assertEqual(len(self.envois), 1)
        self.assertIn('SRV-RH', self.envois[0][1])
        self.assertNotIn('PC-COMPTA', self.envois[0][1])
        P.semer(self.conf, ['SRV-RH'], '10.1.1.1', self.b / 'sortie')     # relancer garde les mêmes
        self.assertEqual(P.miettes(self.conf), m)
        self.assertRaises(ValueError, P.semer, self.conf, ['../x'], 'h', self.b / 'sortie')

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
