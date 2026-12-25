"""Page de suivi et rapport HTML. Un seul fichier, sans script ni ressource en ligne : il s'ouvre et s'imprime partout."""
import html
import math
from datetime import datetime, timedelta, timezone

e = html.escape
NIVEAUX = {1: 'Simple contact', 2: 'Entré, ou compte piège visé', 3: 'IA repérée'}
STYLE = '''
:root{color-scheme:light dark;--fond:light-dark(#eef2ef,#131a17);--feuille:light-dark(#fff,#1b2420);--encre:light-dark(#17211c,#e6ede8);
--doux:light-dark(#4f5e56,#a3b2a9);--trait:light-dark(#cdd7d0,#34423b);--vide:light-dark(#dfe6e1,#25302b);
--miel:light-dark(#e9a60c,#e2a21a);--sur-miel:#17211c;--cire:light-dark(#fff,#1b2420);--ambre:light-dark(#8a5a00,#f0b740);
--rouge:light-dark(#b3231b,#e5534a);--sur-rouge:light-dark(#fff,#17100f);--alerte:light-dark(#b3231b,#ff8b80)}
*{box-sizing:border-box}
body{margin:0;background:var(--fond);color:var(--encre);font:1rem/1.5 Seravek,"Gill Sans Nova",Ubuntu,Calibri,"Source Sans 3","DejaVu Sans",sans-serif}
main{max-width:68rem;margin:auto;padding:2.5rem 1.25rem 4rem}
h1{font-size:clamp(1.75rem,1.2rem + 2.4vw,2.75rem);line-height:1.12;font-weight:600;letter-spacing:-.015em;margin:0 0 .75rem;max-width:24ch;text-wrap:balance}
h2{font-size:1.375rem;font-weight:600;line-height:1.25;margin:3rem 0 .25rem}h3{font-size:1rem;margin:1.25rem 0 .25rem}
p{margin:0;max-width:70ch}.doux{color:var(--doux)}a{color:inherit;text-underline-offset:.2em}
a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:3px solid var(--ambre);outline-offset:2px}
nav{display:flex;flex-wrap:wrap;gap:.25rem 1.5rem;margin-top:1rem}nav a{padding:.35rem 0}
.large{overflow-x:auto;margin-top:1rem}.grille{display:block;min-width:46rem;width:100%;height:auto}
.grille text{font-size:11px;fill:var(--doux);font-variant-numeric:tabular-nums}.grille .n{font-weight:700;text-anchor:middle}
.a0{fill:var(--vide)}.a1{fill:var(--cire);stroke:var(--ambre);stroke-width:1.75}.a2{fill:var(--miel)}.a3{fill:var(--rouge);stroke:var(--alerte);stroke-width:1.75}
.grille .t1{fill:var(--encre)}.grille .t2{fill:var(--sur-miel)}.grille .t3{fill:var(--sur-rouge)}
.legende{display:flex;flex-wrap:wrap;gap:.25rem 1.5rem;margin-top:.75rem;font-size:.9375rem}.signe{width:1.05em;height:1.05em;vertical-align:-.15em;margin-right:.45em;overflow:visible}
details{background:var(--feuille);border-top:1px solid var(--trait)}details:last-of-type{border-bottom:1px solid var(--trait)}.liste{margin-top:1rem}
summary{display:flex;flex-wrap:wrap;gap:.15rem 1.25rem;align-items:baseline;padding:.85rem 1rem;cursor:pointer;list-style:none}summary::-webkit-details-marker{display:none}
summary::after{content:"Ouvrir";margin-left:auto;color:var(--doux);text-decoration:underline;text-underline-offset:.2em}details[open]>summary::after{content:"Fermer"}
summary b{font-size:1.125rem;font-variant-numeric:tabular-nums}
.corps{padding:0 1rem 1.25rem 2.6rem;overflow-wrap:anywhere;max-width:80ch}ul{margin:0;padding-left:1.1rem}
pre{white-space:pre-wrap;background:var(--fond);padding:.75rem;margin:.25rem 0 0;font-size:.875rem}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums;font-size:.9375rem;background:var(--feuille)}
th,td{text-align:left;padding:.55rem .9rem;border-bottom:1px solid var(--trait);white-space:nowrap}td:nth-last-child(-n+2){white-space:normal}
thead th{color:var(--doux);font-weight:600;border-bottom:2px solid var(--trait)}tbody th{font-weight:600}
footer{margin-top:3rem;color:var(--doux);font-size:.9375rem}
@media (max-width:40rem){main{padding-top:1.5rem}.corps{padding-left:1rem}summary::after{margin-left:0}}
@media print{:root{color-scheme:light}body{background:#fff;font-size:10pt}main{max-width:none;padding:0}nav,summary::after{display:none}.large{overflow:visible}.grille{min-width:0}
table{font-size:8.5pt}th,td{padding:.3rem .5rem}thead{display:table-header-group}tr,summary,.grille{break-inside:avoid}h2{break-after:avoid}*{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
@page{margin:14mm}'''


def alveole(x, y, r, classe, titre=''):
    points = ' '.join(f'{x + r * math.sin(math.pi / 3 * i):.1f},{y - r * math.cos(math.pi / 3 * i):.1f}' for i in range(6))
    return f'<polygon class="{classe}" points="{points}">' + (f'<title>{e(titre)}</title>' if titre else '') + '</polygon>'


def signe(niveau):
    """La gravité se lit aussi sans couleur : vide, pleine, ou pleine avec un point."""
    point = '<circle cx="10" cy="10" r="3" style="fill:var(--sur-rouge)"/>' if niveau == 3 else ''
    return f'<svg class="signe" viewBox="0 0 20 20" aria-hidden="true">{alveole(10, 10, 9, f"a{niveau}")}{point}</svg>'


def pluriel(n, un, plusieurs):
    return f'{n} {un if n < 2 else plusieurs}'


def grille(tous, jours, maintenant):
    """Une ligne par jour, une alvéole par heure : le nombre de visites commencées, la gravité la plus haute."""
    jours = min(math.ceil(jours), 31)
    cases = {}
    for x in tous:
        t = datetime.fromtimestamp(x['debut'], timezone.utc)
        n, haut = cases.get((t.date(), t.hour), (0, 0))
        cases[t.date(), t.hour] = n + 1, max(haut, x['niveau'])
    dates = [maintenant.date() - timedelta(days=i) for i in range(jours)]
    noms = ('lun.', 'mar.', 'mer.', 'jeu.', 'ven.', 'sam.', 'dim.')
    dessin = [f'<text x="{92 + h * 31}" y="14" text-anchor="middle">{h} h</text>' for h in range(0, 24, 3)]
    for i, d in enumerate(dates):
        y = 38 + i * 31
        dessin.append(f'<text x="0" y="{y + 4}">{noms[d.weekday()]} {d:%d/%m}</text>')
        for h in range(24):
            n, haut = cases.get((d, h), (0, 0))
            dessin.append(alveole(92 + h * 31, y, 14.5, f'a{haut}', f"{d:%d/%m} {h} h : {pluriel(n, 'visite', 'visites')}, {NIVEAUX[haut].lower()}" if n else ''))
            if n:
                dessin.append(f'<text class="n t{haut}" x="{92 + h * 31}" y="{y + 4}">{n if n < 1000 else "999+"}</text>')
    actives = sum(d in dates for d, _ in cases)
    return (f'<div class="large" tabindex="0" role="region" aria-label="Visites par jour et par heure"><svg class="grille" viewBox="0 0 824 {54 + 31 * (len(dates) - 1)}" role="img" '
            f'aria-label="Visites sur {len(dates)} jours, {pluriel(actives, "heure active", "heures actives")}. Le tableau plus bas donne le détail.">{"".join(dessin)}</svg></div>')


def titre(tous):
    adresses = lambda mini: len({x['ip'] for x in tous if x['niveau'] >= mini})
    vues, graves, ia = adresses(1), adresses(2), adresses(3)
    if not tous:
        return "Personne n'a touché le honeypot", 'Le test quotidien confirme que les leurres répondent. Sans message de sa part, il y a une panne.'
    if not graves:
        return (f"{pluriel(vues, 'adresse a touché', 'adresses ont touché')} un leurre, sans aller plus loin",
                "Aucun leurre ouvert, aucun compte piège visé, aucune IA repérée.")
    return (f"{pluriel(graves, 'adresse', 'adresses')} à examiner sur {vues}",
            (f"Dont {ia} où une IA est repérée. " if ia else '') + 'Une adresse est à examiner si elle est entrée dans un leurre, a visé un compte piège ou se comporte comme une IA.')


def page(conf, tous, jours, export, propre, phrase_perdu, lien_fiche):
    """lien_fiche(x) : adresse de la fiche d'une visite, ou None."""
    maintenant = datetime.now(timezone.utc)
    jour = lambda t: datetime.fromtimestamp(t, timezone.utc)
    grand, sous = titre(tous)
    sondes = len({x['sonde'] for x in tous}) > 1 or bool(conf['sondes'])

    def detail(x):
        liste = lambda nom, l: f"<h3>{nom}</h3><ul>{''.join(f'<li>{e(propre(i))}</li>' for i in l)}</ul>" if l else ''
        fiche = lien_fiche(x)
        return (f"<details{' open' if export else ''}><summary><b>{signe(x['niveau'])}{e(x['ip'])}</b><span>{e(x['verdict'])}, certitude {e(x['certitude'])}</span>"
                f"<span class=\"doux\">{jour(x['debut']):%d/%m à %H:%M:%S}</span>" + (f"<span class=\"doux\">{e(x['sonde'])}</span>" if sondes else '') + '</summary><div class="corps">'
                + (f'<p><a href="{fiche}">Ouvrir la fiche d\'incident</a></p>' if fiche else '')
                + liste('Pourquoi ce verdict', x['raisons']) + liste('Comptes pièges visés', x['pieges']) + liste('Documents ouverts', x['documents'])
                + liste('Techniques MITRE ATT&amp;CK', x['techniques']) + (f"<h3>Labyrinthe</h3><p>{phrase_perdu(x).capitalize()}</p>" if x['perdu'][0] else '')
                + (f"<h3>Commandes tapées</h3><pre>{e(chr(10).join(x['commandes']))}</pre>" if x['commandes'] else '') + '</div></details>')

    recents = sorted(tous, key=lambda x: -x['fin'])
    graves = sorted((x for x in recents if x['niveau'] >= 2), key=lambda x: -x['niveau'])
    colonnes = ['Adresse IP', 'Jour', 'Début', 'Fin', *(['Honeypot'] if sondes else []), 'Verdict', 'Certitude', 'Services touchés', 'Comptes pièges']
    def ligne(x):
        cases = [f"{jour(x['debut']):%d/%m/%Y}", f"{jour(x['debut']):%H:%M:%S}", f"{jour(x['fin']):%H:%M:%S}"]
        suite = [*([x['sonde']] if sondes else []), x['verdict'], x['certitude'], ', '.join(x['services']), ', '.join(x['pieges'])]
        return (f"<tr><th scope=\"row\">{signe(x['niveau'])}{e(x['ip'])}</th>{''.join(f'<td>{c}</td>' for c in cases)}{''.join(f'<td>{e(c)}</td>' for c in suite)}</tr>")
    corps = ''
    if tous:
        corps += ('<h2>Quand</h2><p class="doux">Nombre de visites commencées à chaque heure, en UTC.</p>' + grille(tous, jours, maintenant)
                  + '<div class="legende">' + ''.join(f'<span>{signe(n)}{t}</span>' for n, t in NIVEAUX.items()) + '</div>')
    if graves:
        corps += '<h2>À examiner</h2><p class="doux">Les plus graves d\'abord. Le verdict est un indice, pas une preuve.</p><div class="liste">' + ''.join(map(detail, graves[:200])) + '</div>'
        corps += f'<p class="doux">Les 200 premières sur {len(graves)}.</p>' if len(graves) > 200 else ''
    if tous:
        corps += ('<h2>Toutes les visites</h2><p class="doux">' + (f'Les 2 000 plus récentes sur {len(tous)}. Le format csv les donne toutes. ' if len(tous) > 2000 else '')
                  + 'Une adresse qui revient après 30 minutes de calme compte une nouvelle visite.</p><div class="large" tabindex="0" role="region" aria-label="Toutes les visites"><table><thead><tr>'
                  + ''.join(f'<th scope="col">{c}</th>' for c in colonnes) + '</tr></thead><tbody>' + ''.join(map(ligne, recents[:2000])) + '</tbody></table></div>')
    liens = '' if export else ('<nav aria-label="Autres formats"><a href="/rapport.html">Télécharger ce rapport</a><a href="/rapport.csv">Tableau pour Excel</a>'
                               '<a href="/blocage.txt">Adresses à bloquer</a><a href="/visites.json">Données brutes</a></nav>')
    return (f'<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(conf["nom"])}, rapport du {maintenant:%d/%m/%Y}</title>'
            f'<style>{STYLE}</style></head><body><main><header><h1>{grand}</h1><p>{sous}</p>'
            f"<p class=\"doux\" style=\"margin-top:.75rem\">{e(conf['nom'])}, honeypot {e(conf['mode'])}. Du {maintenant - timedelta(days=jours):%d/%m/%Y} au {maintenant:%d/%m/%Y à %H:%M} UTC.</p>{liens}</header>{corps}"
            '<footer><p>Rapport produit par Propolis. Il contient des adresses IP et peut contenir des mots de passe tapés : à ne donner qu\'aux personnes concernées.</p></footer></main></body></html>')
