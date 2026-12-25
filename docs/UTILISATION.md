# Utiliser Propolis au quotidien

## La routine

| Quand | Quoi faire | Temps |
|---|---|---|
| Chaque matin | Vérifier que « test du jour OK » est arrivé | Quelques secondes |
| À chaque alerte interne | Lire, puis suivre la fiche d'incident | Selon le cas |
| Chaque semaine | Ouvrir la page de suivi ou lancer `rapport` | Quelques minutes |
| Chaque mois | Mettre le système à jour, relancer `install.sh` | Quelques minutes |

**Pas de message le matin = panne.** C'est le but du test : un honeypot muet fait croire qu'on est protégé.

## Les commandes

Toutes se lancent sur la VM.

| Commande | Effet |
|---|---|
| `sudo propolis rapport` | Toutes les visites des 7 derniers jours : adresses, heures, verdicts, puis le détail de ceux qui sont entrés |
| `sudo propolis rapport --jours 30` | Même chose sur 30 jours |
| `sudo propolis fiche` | Dernière fiche d'incident |
| `sudo propolis fiche 10.0.30.42` | Dernière fiche de cette adresse |
| `sudo propolis blocage` | Adresses entrées dans un leurre, à relire avant de bloquer |
| `sudo propolis unites` | Services utiles avec ces réglages |
| `sudo systemctl start propolis-test` | Refait le test de toute la chaîne |
| `systemctl --failed` | Services en panne |
| `journalctl -u propolis-veille -n 50` | Derniers messages de la veille |

## Le rapport

Trois formes, à choisir avec `--forme` :

| Forme | Pour |
|---|---|
| `texte` (par défaut) | Lire dans le terminal |
| `html` | Ouvrir dans un navigateur, imprimer en PDF, envoyer |
| `csv` | Ouvrir dans Excel, trier, filtrer |

```bash
sudo propolis rapport --jours 30 --forme html > rapport.html
```

```bash
sudo propolis rapport --jours 30 --forme csv > rapport.csv
```

Chaque ligne donne la première et la dernière trace en heure UTC, l'adresse IP, le honeypot, le verdict, la certitude, les
services touchés et les comptes pièges visés. Une adresse qui revient après 30 minutes de calme fait une nouvelle ligne.

Pour récupérer le fichier depuis votre poste :

```bash
scp -P 2200 admin@10.0.20.15:rapport.html .
```

Pour garder une fiche dans un fichier :

```bash
sudo propolis fiche 10.0.30.42 > incident.md
```

## La page de suivi

Elle n'écoute que sur la VM. Depuis votre poste, ouvrir un tunnel (adapter le port et l'adresse) :

```bash
ssh -p 2200 -L 8099:127.0.0.1:8099 admin@10.0.20.15
```

Puis aller sur `http://127.0.0.1:8099`. La page montre, dans cet ordre :

1. le nombre d'adresses à examiner ;
2. les visites par jour et par heure, une alvéole par heure : vide pour un simple contact, pleine pour un visiteur entré, rouge pour une IA ;
3. les visites à examiner : raisons, comptes pièges, documents, techniques, commandes, lien vers la fiche ;
4. le tableau de toutes les visites.

En haut, « Télécharger ce rapport » donne la même page en un seul fichier, et « Tableau pour Excel » le format csv.

## Lire une alerte

```text
[Propolis interne propolis-1] Quelqu'un vise un compte piège : 10.0.30.42
Verdict : Script (certitude probable)
Première trace : 25/12/2026 13:37:46 UTC
Services : kerberos, ldap
Comptes pièges visés : svc_backup
- T1087.002 recherche de comptes du domaine
- Script +50 : 14 comptes du domaine cherchés un par un
Dernière action : svc_backup@ENTREPRISE.LOCAL / Kerberos, mot de passe essayé
Fiche : 20261225-133746-10.0.30.42.md
```

| Titre | Gravité | Sens |
|---|---|---|
| Quelqu'un touche le honeypot | 1 | Une simple connexion. En interne, c'est déjà anormal |
| Quelqu'un est entré dans le honeypot | 2 | Commande, fichier ouvert ou connexion réussie |
| Quelqu'un vise un compte piège | 2 | Le compte n'existe pas : il a fouillé |
| IA détectée dans le honeypot | 3 | Verdict IA, probable ou fort |
| test du jour OK | | Tout marche |
| PANNE | | Un leurre, la veille ou un canal ne répond plus. Le message dit lequel |

Une même visite alerte de nouveau seulement si elle devient plus grave. Les heures sont en UTC.
**Les alertes peuvent contenir des mots de passe tapés** : choisir un canal privé.

## Que faire quand ça sonne

### En interne

1. **Est-ce nous ?** Scanner, supervision, inventaire, test d'intrusion prévu. Si oui, ajouter l'adresse à `ignorer`.
2. **Quelle machine ?** Chercher l'adresse dans les baux DHCP et l'inventaire.
3. **Est-ce son utilisateur ?** Lui demander, sans l'accuser : son poste est peut-être infecté à son insu.
4. **Sinon, isoler le poste** du réseau, sans l'éteindre.
5. **Chercher ailleurs** : la même adresse dans les journaux du vrai AD et des vrais serveurs.
6. **Suivre la fiche**, la garder, et prévenir qui de droit.

### En externe

Une visite isolée est normale. Regarder de près :

- une alerte IA ;
- un compte qui ressemble à un **vrai** compte de l'entreprise dans la liste des essais ;
- la même adresse dans les journaux d'un vrai service exposé.

## La fiche d'incident

Créée dès que quelqu'un entre dans un leurre ou vise un compte piège, puis tenue à jour. Elle contient le verdict et ses
raisons, les techniques, les comptes essayés, les documents ouverts, la chronologie et une liste de choses à faire.

Les mots de passe tapés dans un formulaire de connexion y sont masqués. **Relire quand même avant de la transmettre** :
une commande tapée peut en contenir un.

Les fiches sont dans `/var/lib/propolis/veille/fiches`, gardées 90 jours.

## Changer un réglage

```bash
sudo nano /etc/propolis.toml
```

```bash
sudo ./install.sh
```

La deuxième commande se lance dans le dossier de Propolis. Elle garde les pièges et l'historique, puis envoie une alerte
de test. Tous les réglages sont dans [CONFIGURATION.md](CONFIGURATION.md).

## Mettre à jour

Copier la nouvelle archive sur la VM, comme dans le [tutoriel 1](TUTORIELS.md#1-premier-honeypot-interne), puis :

```bash
unzip -o Propolis-main.zip && cd Propolis-main && sudo ./install.sh
```

Les réglages, les pièges et l'historique sont gardés.

## Où sont les données

| Quoi | Où | Durée |
|---|---|---|
| Journaux bruts | `/var/lib/propolis/journaux` | 30 jours |
| Fichiers déposés par les visiteurs (**ne pas ouvrir**) | `/var/lib/propolis/journaux/etat/downloads` | 30 jours |
| Visites jugées, alertes | `/var/lib/propolis/veille` | 30 jours |
| Fiches | `/var/lib/propolis/veille/fiches` | 90 jours |
| Réglages, avec les secrets d'alerte | `/etc/propolis.toml` | Jusqu'à suppression |

Ces fichiers contiennent des adresses IP et parfois des mots de passe : ce sont des données personnelles. En entreprise,
prévenir le responsable de la protection des données et inscrire Propolis au registre des traitements. Ceci n'est pas
un avis juridique.

## Désinstaller

```bash
sudo ./desinstaller.sh
```

Ajouter `--tout` pour effacer aussi les réglages, les journaux et les fiches.
