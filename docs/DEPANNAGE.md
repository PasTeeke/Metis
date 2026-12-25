# Dépannage

## Par où commencer

```bash
systemctl --failed
```

```bash
sudo systemctl start propolis-test; journalctl -u propolis-test -n 20 --no-pager
```

Le test nomme ce qui ne répond pas. Pour lire les messages d'un service :

```bash
journalctl -u propolis-veille -n 50 --no-pager
```

## Installation

| Message | Solution |
|---|---|
| « Python 3.11 ou plus demandé » | Prendre Debian 12+ ou Ubuntu 24.04+ |
| « venv manque », « nftables manque », « openssl manque » | Lancer la commande `apt install` affichée |
| « Ports pas libres » | Le message montre le programme en cause. Pour le port 22, [déplacer le vrai SSH](RESEAU.md#4-déplacer-le-vrai-ssh). Sinon, arrêter ce programme ou changer le port du leurre |
| `pip` échoue | La VM doit joindre `pypi.org` et `files.pythonhosted.org` pendant l'installation |
| « configuration : ... » | Le message dit quel réglage corriger |
| `tomllib.TOMLDecodeError` | Guillemet ou crochet oublié, ou section écrite deux fois. Le numéro de ligne est indiqué |
| « port inconnu » alors que ce n'est pas un port | Une ligne générale est sous `[ports]`. La remonter au-dessus |

## Alertes

| Problème | Cause probable |
|---|---|
| Aucune alerte, même de test | Canal mal réglé, ou sortie bloquée par le pare-feu. Voir `journalctl -u propolis-veille` |
| « envoi raté, nouvel essai dans 60 s » | Le canal refuse. L'alerte n'est pas perdue |
| Le webhook répond une erreur 400 | L'outil n'accepte pas `{"text": "..."}`. Passer par le mail ou le syslog |
| Je touche le leurre, rien n'arrive | Votre poste est dans `ignorer`, ou le mode est `externe` |
| L'alerte n'arrive qu'une fois | Normal : elle repart seulement si la visite s'aggrave, ou après 30 minutes de calme |
| Pas de « test du jour » le matin | `systemctl list-timers propolis-test.timer`, puis lancer le test à la main |

## Leurres

| Problème | Cause probable |
|---|---|
| `nmap` devine Linux au lieu de la machine choisie | Vérifier `propolis-masque@...`. Un pare-feu ou un NAT peut aussi réécrire les paquets |
| Le DNS ne répond pas sur `127.0.0.1` | Normal : il écoute sur l'adresse de la VM, car Ubuntu occupe déjà `127.0.0.53` |
| Le DNS ne répond plus après un changement d'adresse | Relancer `sudo ./install.sh`. Prendre une IP fixe |
| Le DNS répond « SERVFAIL » pour les autres domaines | Voulu : il ne connaît que son faux domaine |
| `kinit` dit « Password incorrect » avec un compte piège | Voulu |
| Le navigateur se plaint du certificat HTTPS | Certificat auto-signé, comme sur beaucoup de vrais équipements |

## Vue commune

| Message | Solution |
|---|---|
| « ne répond pas en SSH » | Pare-feu, port, ou règle nftables `admin` de la sonde qui ne connaît pas le central |
| « Host key verification failed » | La clé de la sonde a changé : réinstallée ? Si oui, relancer `relier.sh central nom adresse:port`. Sinon, chercher pourquoi |
| « Permission denied » | Refaire l'étape 3 du [tutoriel](TUTORIELS.md#4-tout-voir-sur-une-seule-page), ou ajouter `propolis-lecture` à `AllowUsers` |
| « rien reçu depuis plus d'une heure » | `sudo systemctl start propolis-collecte`, puis `journalctl -u propolis-collecte -n 20` |

## Liste de blocage

| Problème | Cause probable |
|---|---|
| Connexion coupée sans réponse | L'adresse qui lit n'est pas dans `lecteurs` |
| Liste vide | Normal au début. Elle est refaite toutes les 5 minutes, avec les critères du [tutoriel](TUTORIELS.md#5-bloquer-automatiquement-les-attaquants) |
| Une adresse légitime est bloquée | L'ajouter à `jamais`, relancer `install.sh`, puis forcer la relecture sur le pare-feu |

## Protections effacées

Recharger `nftables` ou installer un autre pare-feu sur la VM peut effacer les règles de Propolis. Pour les remettre :

```bash
sudo ./install.sh
```

Pour vérifier :

```bash
sudo nft list tables | grep propolis
```
