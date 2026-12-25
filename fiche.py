"""Fiche d'incident en Markdown : une par visiteur entré dans un leurre, à relire puis à donner."""
from datetime import datetime, timezone

MAX = 400       # lignes de chronologie


def nom_fiche(d):
    return f"{datetime.fromtimestamp(d['debut'], timezone.utc):%Y%m%d-%H%M%S}-{d['ip'].replace(':', '_')}.md"


def conseils(d, interne):
    faire = []
    if interne:
        faire += [f"Trouver la machine {d['ip']} (baux DHCP, inventaire) et qui l'utilisait à cette heure.",
                  "Demander d'abord s'il s'agit d'un scanner, de la supervision ou d'un test prévu. Si oui, l'ajouter à `ignorer`.",
                  "Sinon, isoler la machine du réseau **sans l'éteindre** : la mémoire contient des preuves.",
                  "Chercher la même adresse dans les journaux des vrais serveurs, avant et après cette visite."]
    else:
        faire += [f"Chercher {d['ip']} dans les journaux des vrais services exposés.",
                  "Bloquer l'adresse sur le pare-feu, pour une durée limitée : elle peut changer de propriétaire."]
    if d.get('pieges'):
        faire.append(f"Compte piège visé ({', '.join(d['pieges'])}) : ces comptes ne servent à personne. Vérifier sur le vrai domaine les échecs Kerberos "
                     "(événements 4768 et 4771) venant de la même adresse.")
    if any(e['type'] == 'login' for e in d['evts']):
        faire.append('Comparer les comptes essayés aux vrais. Si un vrai compte y figure, changer son mot de passe.')
    if d.get('documents'):
        faire.append('Des documents ont été ouverts : ils sont faux, rien de réel n\'a fui par ce partage. Vérifier les accès aux vrais partages.')
    if any(e['type'] == 'fichier' and e['service'] != 'smb' for e in d['evts']):
        faire.append('Un fichier a été déposé. Il est dans `/var/lib/propolis/journaux/etat/downloads` : ne pas l\'ouvrir, chercher son empreinte SHA-256.')
    return faire + ['Garder cette fiche et les journaux d\'origine : les journaux s\'effacent après 30 jours.']


def fiche(d, conf, propre):
    """d : dossier avec ses événements. propre : nettoie un texte venu de l'attaquant."""
    heure = lambda t, f='%d/%m/%Y %H:%M:%S': f'{datetime.fromtimestamp(t, timezone.utc):{f}}'
    code = lambda t: '`' + propre(t).replace('`', "'") + '`'
    liste = lambda titre, l: [f'## {titre}', '', *(f'- {x}' for x in l), ''] if l else []
    evts, lignes = [e for e in d['evts'] if e['type'] not in ('contact', 'fin')], []
    for e in evts[:MAX]:
        texte = e.get('texte') or f"{e.get('touches', 0)} touches tapées une par une" if e['type'] == 'frappe' else e.get('texte', '')
        if e['type'] == 'login' and ' / ' in texte:         # la fiche circule : pas de mot de passe dedans
            compte, secret = texte.split(' / ', 1)
            texte = f'{compte} / ' + (secret if secret.startswith(('Kerberos', 'NTLM', 'RDP')) else '(mot de passe masqué)')
        elif e['type'] == 'login' and texte.startswith('{'):
            texte = '(détail masqué, voir les journaux)'
        lignes.append(f"{heure(e['t'], '%H:%M:%S')}  {e['service']:<10} {e['type']:<9} {propre(texte.split(chr(10))[0], 200)}")
    if len(evts) > MAX:
        lignes.append(f'... et {len(evts) - MAX} autres, voir les journaux')
    essayes = sorted({propre(e['texte'].split(' / ')[0], 60) for e in d['evts'] if e['type'] == 'login' and ' / ' in e['texte']})[:50]
    empreintes = sorted({propre(e['texte'], 120) for e in d['evts'] if e['type'] == 'client' and e['service'] in ('ssh', 'telnet')})[:10]
    return '\n'.join([
        f"# Incident {nom_fiche(d)[:-3]}", '',
        '| | |', '|---|---|', f"| Visiteur | {code(d['ip'])} |", f"| Leurre | {code(conf['nom'])}, {conf['mode']}, machine `{conf['machine']}` |",
        f"| Début | {heure(d['debut'])} UTC |", f"| Fin | {heure(d['fin'])} UTC |", f"| Événements | {d['total']} |", f"| Services touchés | {', '.join(d['services'])} |",
        f"| Verdict | **{d['verdict']}**, certitude {d['certitude']} |", *([f"| Outil possible | {d['outil']} |"] if d.get('outil') else []), '',
        *liste('Pourquoi ce verdict', [propre(r) for r in d['raisons']]), *liste('Techniques MITRE ATT&CK', d['techniques']),
        *liste('Comptes pièges visés', d.get('pieges')), *liste('Comptes essayés', [code(c) for c in essayes]),
        *liste('Documents ouverts', [code(x) for x in d['documents']]), *liste('Programme annoncé', [code(x) for x in empreintes]),
        '## Chronologie (heures UTC)', '', '```text', *(lignes or ['Simple prise de contact.']), '```', '',
        *liste('Que faire', conseils(d, conf['mode'] == 'interne')),
        "Fiche produite automatiquement. Le verdict est un indice, pas une preuve : le relire avant d'accuser quelqu'un.", ''])
