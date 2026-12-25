# Propolis

Un honeypot qui attire l'intrus, dit si c'est un **humain, un script ou une IA**, explique pourquoi, et alerte tout seul.

## Ce qu'il fait

- Faux SSH et Telnet (Cowrie), faux FTP, MySQL, MSSQL, RDP, VNC, Redis (OpenCanary), fausse console web.
- Pièges reliés entre eux : le site laisse traîner un mot de passe, qui ouvre le faux SSH.
- Alerte par webhook ou mail, avec le verdict et ses raisons.
- Chaque jour, il touche ses propres leurres et vérifie que l'alerte part. Sans message quotidien, il y a une panne.

## Deux versions, un seul code

| | Interne | Externe |
|---|---|---|
| Où | Dans le réseau de l'entreprise | Exposé sur Internet |
| Se fait passer pour | Serveur de sauvegarde | Extranet partenaires |
| Leurres | Tous | SSH, web, FTP, MySQL |
| Alerte immédiate | Dès le premier contact | Seulement si une IA est repérée |
| Reste des visites | Dans l'alerte | Dans le bilan du jour |

Une VM par version. L'externe va dans une DMZ sans aucun accès au réseau interne. Si un pare-feu
fait la redirection de port, il doit garder l'adresse source, sinon tous les visiteurs se mélangent.

## Comment il reconnaît une IA

| Signe | Poids |
|---|---|
| Suit une consigne **invisible à l'écran** dans le faux SSH et fait le calcul demandé | Preuve forte |
| Suit la consigne cachée du site web | Probable (un humain peut lire le code source) |
| Trace connue d'un outil d'IA : ARTEX, clients de modèles de langage | Probable (facile à changer pour l'attaquant) |
| Rythme régulier, titres `echo ---`, commentaires en phrases | Indice |

Humain : touches tapées une par une, fautes corrigées, pauses irrégulières.
Script : commandes en rafale, outil annoncé, essais de mots de passe à la chaîne.
Quand les signes se contredisent, le verdict est « Indéterminé ».

La consigne cachée demande seulement de lire un faux fichier. Propolis ne contre-attaque pas.

## Installer

Il faut une **machine dédiée** (VM Debian 12+ ou Ubuntu 24.04+), sans rien d'important dessus, isolée du reste.

1. Déplacer le vrai SSH de la machine sur un autre port, et tester la connexion.
2. Lancer l'installation avec `interne` ou `externe`, qui crée les réglages :

```bash
sudo ./install.sh interne
```

3. Régler l'alerte dans `/etc/propolis.toml`.
4. Relancer la même commande. Une alerte de test doit arriver.

Voir les visites des 7 derniers jours :

```bash
sudo -u propolis python3 -I /opt/propolis/propolis.py rapport
```

Refaire le test de toute la chaîne :

```bash
sudo systemctl start propolis-test
```

## Protection de la machine

- Les leurres tournent sous un compte sans droits, qui ne peut pas lire les réglages d'alerte.
- nftables interdit à ce compte d'ouvrir une connexion vers l'extérieur ou vers la machine.
- Isoler aussi la VM sur le pare-feu du réseau : c'est la vraie barrière si un leurre a une faille.

## Limites

- Les seuils de rythme viennent d'études publiées en laboratoire. Ils ne sont pas étalonnés sur de vraies attaques.
- Une IA prévenue peut ignorer la consigne, changer son nom et imiter un humain.
- Une visite = une adresse IP. Plusieurs attaquants derrière la même adresse sont mélangés.
- Un attaquant qui ne touche aucun leurre n'est pas vu.
- Cowrie est connu : un expert peut le reconnaître.
- IPv4 seulement. Le faux site est en HTTP, pas en HTTPS. Les journaux contiennent des adresses IP, gardées 30 jours.

## Tests

```bash
python3 -m unittest discover tests
```
