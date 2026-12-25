"""python3 -m unittest discover tests"""
import json, os, sys, tempfile, time, unittest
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

    def test_visite_vide(self):
        self.assertEqual(self.verdict([{'t': 1, 'type': 'contact', 'texte': ''}])[0], 'Indéterminé')


class Chaine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        b = Path(self.tmp.name)
        for d in ('journaux/cowrie', 'leurres', 'veille'):
            (b / d).mkdir(parents=True)
        (b / 'leurres/pieges.json').write_text(json.dumps(PIEGE))
        (b / 'p.toml').write_text(f'dossier = "{b}"\nmode = "interne"\nignorer = ["10.0.0.0/24"]\n')
        self.b, self.conf = b, P.lire_conf(b / 'p.toml')
        self.envois, self.panne = [], False
        vrai = P.envoyer
        self.addCleanup(setattr, P, 'envoyer', vrai)
        P.envoyer = self.envoyer

    def envoyer(self, conf, titre, corps):
        if self.panne:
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
        (self.b / 'e.toml').write_text(f'dossier = "{self.b}"\nmode = "externe"\n[ports]\nredis = 6379\n')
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
