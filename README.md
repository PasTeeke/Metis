# Propolis

Un honeypot qui attire l'intrus, dit si c'est un **humain, un script ou une IA**, explique pourquoi, et alerte tout seul.

## Ce qu'il fait

- **15 leurres** : SSH, Telnet (Cowrie), FTP, MySQL, MSSQL, RDP, VNC, Redis, MongoDB, Git, proxy, SMB, WinRM (OpenCanary),
  fausse console web en HTTP et HTTPS, faux serveur d'IA (Ollama).
- **Pièges reliés entre eux** : le site laisse traîner un mot de passe, qui ouvre le faux SSH.
- **Miettes** : faux mots de passe à déposer sur tes vraies machines. Si l'un sert, tu sais laquelle a été fouillée.
- **Alertes** par webhook, mail et syslog (SIEM), avec le verdict, ses raisons et les techniques MITRE ATT&CK.
- **Page de suivi** et liste d'adresses à bloquer.
- **Test quotidien** : il touche ses propres leurres et vérifie que l'alerte part. Sans message quotidien, il y a une panne.

## Deux versions, un seul code

| | Interne | Externe |
|---|---|---|
| Où | Dans le réseau de l'entreprise | Exposé sur Internet |
| Se fait passer pour | Serveur de sauvegarde | Extranet partenaires |
| Leurres | Tous | SSH, web, HTTPS, FTP, MySQL, faux serveur d'IA |
| Alerte immédiate | Dès le premier contact | IA repérée ou miette utilisée |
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

Après une mise à jour du code, relancer `sudo ./install.sh` : les pièges et les journaux sont gardés.
Pour tout retirer : `sudo ./desinstaller.sh` (ajouter `--tout` pour effacer aussi les journaux).

## S'en servir

**Semer des miettes** (un nom par endroit) :

```bash
sudo python3 -I /opt/propolis/propolis.py miettes PC-COMPTA SRV-RH --adresse srv-sauvegarde01 --sortie /root/miettes
```

Déposer chaque fichier au lieu qui porte son nom, à un endroit où seul un fouineur ira. Prévenir les personnes
qui gèrent ces machines. Ces comptes n'existent que dans le honeypot : ne pas les créer dans l'Active Directory.

**Page de suivi** : elle n'écoute que sur la machine. Depuis ton poste, remplacer `2200` et `admin@honeypot` par les tiens,
puis ouvrir `http://127.0.0.1:8099` :

```bash
ssh -p 2200 -L 8099:127.0.0.1:8099 admin@honeypot
```

**En ligne de commande** :

```bash
sudo -u propolis python3 -I /opt/propolis/propolis.py rapport
```

```bash
sudo -u propolis python3 -I /opt/propolis/propolis.py blocage
```

La liste de blocage est à relire avant usage : en interne, elle peut contenir un poste victime. Rien n'est bloqué tout seul.

**Refaire le test de toute la chaîne** :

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
- SMB et WinRM voient la connexion, sans faux partage derrière.
- Le HTTPS utilise un certificat auto-signé. Pour un vrai, remplacer `https.pem` et `https.key` dans `/var/lib/propolis/leurres`.
- Le syslog part en UDP, sans chiffrement ni accusé de réception.
- IPv4 seulement. Les journaux contiennent des adresses IP, gardées 30 jours.

## Tests

```bash
python3 -m unittest discover tests
```

Essai complet sur une machine **jetable** avec systemd (il installe puis efface tout) :

```bash
sudo tests/installation.sh interne
```
