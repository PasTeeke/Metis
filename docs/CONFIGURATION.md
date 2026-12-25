# Tous les réglages

Les réglages sont dans `/etc/propolis.toml`, créé à la première installation. Après chaque changement, relancer
`sudo ./install.sh` dans le dossier de Propolis.

Le format est TOML : un texte entre guillemets, une liste entre crochets. Une ligne qui commence par `#` est ignorée :
retirer le `#` pour l'activer. Les lignes générales doivent rester **au-dessus** de `[ports]`.

## Général

| Réglage | Défaut | Rôle |
|---|---|---|
| `dossier` | `/var/lib/propolis` | Données. Ne pas changer : les services systemd attendent ce chemin |
| `nom` | `propolis-1` | Nom affiché dans les alertes et la vue commune. Un nom différent par VM |
| `ecoute` | `0.0.0.0` | Adresse IPv4 où écouter. Utile si la VM a deux cartes réseau |
| `mode` | choisi à l'installation | `interne` ou `externe` |
| `machine` | `controleur-ad` en interne, `routeur` en externe | Machine imitée, voir plus bas |
| `ignorer` | aucune | Adresses à ne pas juger : supervision, scanner. Exemple : `["10.0.0.5", "10.0.8.0/24"]` |
| `hote` | selon la machine | Nom de la fausse machine |
| `domaine` | `corp.local` | Domaine annoncé par le faux AD et la fausse messagerie |
| `comptes` | `["svc_backup", "adm_sql", "svc_scan"]` avec `controleur-ad`, sinon aucun | Comptes pièges. Le dernier livre un faux hash |
| `niveau` | `contact` en interne, `ia` en externe | À partir de quand alerter |
| `page` | `8099` | Port local de la page de suivi. `0` = coupée |
| `titre`, `accueil` | selon la machine | Texte de la page d'accueil du faux site |

**`niveau`** prend trois valeurs :

- `contact` : toute connexion ;
- `interaction` : quelqu'un est entré, ou vise un compte piège ;
- `ia` : une IA est repérée.

**`comptes`** : prendre des noms qui ressemblent aux vôtres, mais qui **n'existent pas** dans le vrai domaine. Des noms
simples, 20 caractères au plus. Garder en dernier celui qui doit livrer un faux hash.

**`hote` et `domaine`** : suivre le style de l'entreprise. `corp.local` fait faux.

## `[ports]`

Chaque machine ouvre ses propres leurres. Une ligne ici change le port d'un leurre, en ouvre un de plus, ou le coupe
avec `0` :

```toml
[ports]
ssh = 2222        # déplacé
redis = 6379      # ajouté, même si la machine ne l'a pas
rdp = 0           # coupé
```

Ne pas couper `web` : le test du jour passe par lui.

| Nom | Port | Nom | Port | Nom | Port |
|---|---|---|---|---|---|
| `ssh` | 22 | `telnet` | 23 | `web` | 80 |
| `https` | 443 | `ftp` | 21 | `smb` | 445 |
| `mysql` | 3306 | `mssql` | 1433 | `redis` | 6379 |
| `mongodb` | 27017 | `rdp` | 3389 | `vnc` | 5900 |
| `winrm` | 5985 | `git` | 9418 | `proxy` | 8080 |
| `ia` | 11434 | `dns` | 53 | `kerberos` | 88 |
| `rpc` | 135 | `ldap` | 389 | `catalogue` | 3268 |
| `smtp` | 25 | `soumission` | 587 | `pop` | 110 |
| `imap` | 143 | `vmware` | 902 | `jetdirect` | 9100 |
| `lpd` | 515 | `rtsp` | 554 | `ipcam` | 8000 |
| `s7` | 102 | `modbus` | 502 | `annuaire` | 449 |
| `ddm` | 446 | `central` | 8470 | `base` | 8471 |
| `commande` | 8475 | `connexion` | 8476 | | |

`dns` et `kerberos` écoutent aussi en UDP, en mode interne seulement.

## `[alerte]`

On peut remplir un, deux ou trois canaux. Chacun est indépendant : si l'un tombe, les autres continuent, et l'envoi raté
est réessayé chaque minute.

| Réglage | Défaut | Rôle |
|---|---|---|
| `webhook` | vide | Adresse qui reçoit `{"text": "..."}` : Slack, Mattermost et compatibles |
| `syslog` | vide | `adresse:port` d'un SIEM. Une ligne JSON par alerte, en UDP, sans chiffrement |
| `smtp` | vide | Serveur de mail |
| `smtp_port` | `587` | |
| `starttls` | `true` | Chiffrer la connexion au serveur de mail |
| `smtp_utilisateur`, `smtp_mdp` | vide | Compte d'envoi, si le serveur en demande un |
| `de`, `vers` | | Expéditeur et destinataire, obligatoires avec `smtp` |
| `max_par_heure` | `30` | Au-delà, les alertes moins graves sont gardées sans être envoyées. Les alertes IA passent toujours |

```toml
[alerte]
max_par_heure = 30
smtp = "smtp.exemple.fr"
smtp_utilisateur = "propolis"
smtp_mdp = "..."
de = "propolis@exemple.fr"
vers = "securite@exemple.fr"
```

## `[sondes]`

Les autres Propolis à lire depuis celui-ci. `relier.sh` remplit cette section :
[tutoriel](TUTORIELS.md#4-tout-voir-sur-une-seule-page).

```toml
[sondes]
externe = "10.0.90.10:2200"
```

Le nom de la sonde doit être différent du `nom` de cette machine.

## `[blocage]`

Liste d'adresses que le pare-feu vient lire. Mode externe seulement :
[tutoriel](TUTORIELS.md#5-bloquer-automatiquement-les-attaquants).

| Réglage | Défaut | Rôle |
|---|---|---|
| `port` | `0` (coupé) | Port de la liste, par exemple `8098` |
| `lecteurs` | aucun | Adresses autorisées à lire. Obligatoire si le port est ouvert |
| `heures` | `24` | Durée du blocage après la dernière activité |
| `jamais` | aucune | Adresses ou réseaux à ne jamais bloquer |

Une configuration créée avant ces sections n'a pas de `[sondes]` ni de `[blocage]` : les ajouter à la fin du fichier.

## Choisir la machine

La machine se choisit à l'installation (`sudo ./install.sh externe as400`) ou plus tard dans le fichier.
Le tableau des 15 machines est dans le [README](../README.md#choisir-la-machine).

| Objectif | Machine |
|---|---|
| Voir qui cherche l'Active Directory | `controleur-ad` |
| Repérer une IA avec la meilleure preuve | `linux` |
| Ouvrir le plus de leurres | `linux` |
| Voir qui fouille les fichiers | `windows`, `nas` ou `controleur-ad`, en interne |
| Surveiller un atelier ou une usine | `automate`, `automate-modbus` |
| Attirer sur Internet | `routeur`, `pare-feu`, `as400`, `camera` |

**Un leurre crédible ressemble à ses voisins** : un AS400 dans une entreprise qui n'en a jamais eu intrigue plus qu'il ne
trompe.

Ajouter une machine : une entrée dans `machines.py`, expliquée en tête du fichier.
