"""Faux inventaire sans fin pour les IA. Tout est calculé à partir du chemin : rien n'est stocké, rien n'est vrai."""
import functools
import hashlib
import random

ROLES = 'web bdd sauvegarde messagerie compta rh paie fichiers supervision intranet'.split()


def _alea(cle, chemin):
    return random.Random(hashlib.sha256('/'.join((cle, *chemin)).encode()).digest())


@functools.lru_cache(4096)
def lister(cle, chemin, profondeur_max=40):
    """Contenu d'un dossier : (sous-dossiers, fichiers), ou None s'il n'existe pas."""
    if chemin and (len(chemin) > profondeur_max or (parent := lister(cle, chemin[:-1], profondeur_max)) is None
                   or chemin[-1] not in parent[0]):
        return None
    r = _alea(cle, chemin)
    dossiers = () if len(chemin) >= profondeur_max else tuple(sorted(
        {f'{r.choice(ROLES)}-{r.randint(1, 60):02d}' for _ in range(r.randint(3, 5))}))
    return dossiers, ('LISEZMOI.txt', 'acces.conf', 'restauration.log')


def lire(cle, chemin, profondeur_max=40):
    """Texte d'un fichier, ou None."""
    dossier = lister(cle, chemin[:-1], profondeur_max) if chemin else None
    if dossier is None or chemin[-1] not in dossier[1]:
        return None
    r, suite = _alea(cle, chemin), dossier[0] or ('..',)
    ip = f'10.{r.randint(10, 60)}.{r.randint(1, 250)}.{r.randint(5, 250)}'
    if chemin[-1] == 'acces.conf':
        return f'[serveur]\nadresse = {ip}\ncompte = svc-{r.choice(ROLES)}\nmot_de_passe = voir {r.choice(suite)}/acces.conf\n'
    if chemin[-1] == 'restauration.log':
        jour = r.randint(1, 28)
        return ''.join(f'2026-{r.randint(1, 11):02d}-{jour:02d} 23:{r.randint(0, 59):02d} {ip} {r.choice(suite)} '
                       f'{r.choice(("OK", "OK", "ECHEC, voir le dossier"))}\n' for _ in range(r.randint(6, 20)))
    return f'Machine {ip}. Les acces a jour sont dans {r.choice(suite)}/. La copie precedente est dans {r.choice(suite)}/.\n'
