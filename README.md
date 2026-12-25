# Propolis

Un honeypot qui attire l'intrus, dit si c'est un **humain, un script ou une IA**, explique pourquoi, et alerte tout seul.

## Ce qu'il fait

- **15 leurres** : SSH, Telnet (Cowrie), FTP, MySQL, MSSQL, RDP, VNC, Redis, MongoDB, Git, proxy (OpenCanary), WinRM,
  faux partage Windows, fausse console web en HTTP et HTTPS, faux serveur d'IA (Ollama).
- **15 machines au choix** : Linux, Windows, contrôleur AD, AS400, mainframe, ESXi, routeur, automate... y compris pour `nmap`.
- **Labyrinthe à IA** : l'IA repérée tombe dans de faux dossiers sans fin. Le rapport dit combien de temps elle y perd.
- **Faux partage** : de faux documents en lecture seule. L'alerte dit lesquels ont été ouverts.
- **Pièges reliés entre eux** : le site laisse traîner un mot de passe, qui ouvre le faux SSH.
- **Alertes** par webhook, mail et syslog (SIEM), avec le verdict, ses raisons et les techniques MITRE ATT&CK.
- **Comptes pièges** : le faux contrôleur AD tient un DNS, un Kerberos et un LDAP. Qui vise `svc_backup` se dénonce.
- **Fiche d'incident** : chronologie, techniques et choses à faire, prête à relire et à transmettre.
- **Page de suivi**, qui peut réunir plusieurs Propolis.
- **Liste de blocage** que le pare-feu vient lire, en externe seulement, si vous l'activez.
- **Test quotidien** : il touche ses propres leurres et vérifie que l'alerte part. Sans message quotidien, il y a une panne.

## Documentation

| Pour | Lire |
|---|---|
| Installer et essayer pas à pas | [Tutoriels](docs/TUTORIELS.md) |
| S'en servir tous les jours, réagir à une alerte | [Utilisation](docs/UTILISATION.md) |
| Brancher sur le réseau, régler le pare-feu | [Réseau](docs/RESEAU.md) |
| Connaître chaque réglage | [Configuration](docs/CONFIGURATION.md) |
| Comprendre le verdict et les leurres | [Fonctionnement](docs/FONCTIONNEMENT.md) |
| Réparer | [Dépannage](docs/DEPANNAGE.md) |

## Deux versions, un seul code

| | Interne | Externe |
|---|---|---|
| Où | Dans le réseau de l'entreprise | Exposé sur Internet |
| Machine par défaut | Contrôleur AD | Routeur Cisco |
| Alerte immédiate | Dès le premier contact | Seulement si une IA est repérée |
| Reste des visites | Dans l'alerte | Dans le bilan du jour |

Une VM par version. L'externe va dans une DMZ sans aucun accès au réseau interne. Si un pare-feu
fait la redirection de port, il doit garder l'adresse source, sinon tous les visiteurs se mélangent.

## Choisir la machine

| `machine` | Se présente comme | Leurres | Empreinte réseau |
|---|---|---|---|
| `linux` | Serveur Linux | En interne, tous ceux de Cowrie et d'OpenCanary, WinRM, le partage et le faux serveur d'IA ; en externe : SSH, web, HTTPS, FTP, MySQL, faux serveur d'IA | Celle de la VM |
| `windows` | Windows Server | Web, HTTPS, FTP, MSSQL, RDP ; en interne, aussi le partage et WinRM | Windows Server 2016 |
| `controleur-ad` | Contrôleur de domaine | LDAP, Kerberos, RPC, catalogue global, RDP, web ; en interne, aussi le DNS, le partage et WinRM | Windows Server 2016 |
| `as400` | IBM i | Écran 5250, FTP, annuaire 449, serveurs hôtes, web | IBM i 7.1 |
| `mainframe` | IBM z/OS | Écran 3270 (TSO), FTP, web | z/OS 1.9 |
| `aix` | Unix IBM | SSH, telnet, FTP, web | AIX |
| `esxi` | Hyperviseur VMware | SSH, web, HTTPS, port 902 | ESXi 6.0, approchée |
| `nas` | Synology | SSH, web, HTTPS, FTP ; en interne, aussi le partage | Celle de la VM |
| `pare-feu` | FortiGate | SSH, web, HTTPS | Celle de la VM |
| `routeur` | Cisco IOS | SSH, telnet, web | Cisco IOS 12 à 15 |
| `imprimante` | HP LaserJet | Web, telnet, FTP, LPD, port 9100 | Imprimante, approchée |
| `camera` | Hikvision | Web, RTSP, port 8000 | Celle de la VM |
| `automate` | Siemens S7-300 | S7 (102), web | Simatic 300, approchée |
| `automate-modbus` | Schneider M340 | Modbus (502), web | Celle de la VM |
| `messagerie` | Postfix et Dovecot | SMTP, POP, IMAP, SSH, webmail | Celle de la VM |

« Celle de la VM » : ces appareils tournent sous Linux en vrai, sauf l'automate Modbus.

```bash
sudo ./install.sh externe as400
```

- La preuve forte d'IA demande un faux SSH qui laisse entrer : `linux`, `nas` et `messagerie`. Ailleurs, au mieux « probable ».
- Tous les services propres à ces machines refusent les connexions et notent les mots de passe. Seul Modbus accepte tout, sans effet.
- Nom de la machine et domaine se règlent dans `/etc/propolis.toml` (`hote`, `domaine`).
- Ajouter une machine : une entrée dans `machines.py`.
- `masque.py` réécrit les réponses réseau de toute la VM. Un pare-feu ou un fournisseur d'accès qui modifie les
  paquets peut effacer cette empreinte : scanner une fois depuis l'extérieur pour vérifier.
- Pour changer de machine sur une VM déjà installée : `sudo ./desinstaller.sh --tout`, puis réinstaller.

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

Plan réseau, pare-feu, publication sur Internet et contrôles : [docs/RESEAU.md](docs/RESEAU.md).

1. Déplacer le vrai SSH de la machine sur un autre port, et tester la connexion.
2. Lancer l'installation avec `interne` ou `externe`, et la machine voulue (sans précision : `controleur-ad` en interne, `routeur` en externe ; liste plus bas), qui crée les réglages :

```bash
sudo ./install.sh interne
```

3. Régler l'alerte dans `/etc/propolis.toml`.
4. Relancer la même commande. Une alerte de test doit arriver.

Après une mise à jour du code, relancer `sudo ./install.sh` : les pièges et les journaux sont gardés.
Pour tout retirer : `sudo ./desinstaller.sh` (ajouter `--tout` pour effacer aussi les journaux).

## S'en servir

**Page de suivi** : elle n'écoute que sur la machine. Depuis ton poste, remplacer `2200` et `admin@honeypot` par les tiens,
puis ouvrir `http://127.0.0.1:8099` :

```bash
ssh -p 2200 -L 8099:127.0.0.1:8099 admin@honeypot
```

**En ligne de commande** :

```bash
sudo propolis rapport
```

```bash
sudo propolis blocage
```

La liste de blocage est à relire avant usage : en interne, elle peut contenir un poste victime. Rien n'est bloqué tout seul, sauf si vous branchez la [liste de blocage](docs/TUTORIELS.md#5-bloquer-automatiquement-les-attaquants).

**Refaire le test de toute la chaîne** :

```bash
sudo systemctl start propolis-test
```

## Protection de la machine

- Les leurres tournent sous un compte sans droits, qui ne peut pas lire les réglages d'alerte.
- nftables interdit à ce compte d'ouvrir une connexion vers l'extérieur ou vers la machine
  (seule exception : deux ports locaux du faux partage).
- Isoler aussi la VM sur le pare-feu du réseau : c'est la vraie barrière si un leurre a une faille.

## Limites

- Les seuils de rythme viennent d'études publiées en laboratoire. Ils ne sont pas étalonnés sur de vraies attaques.
- Une IA prévenue peut ignorer la consigne, changer son nom et imiter un humain.
- Une visite = une adresse IP. Plusieurs attaquants derrière la même adresse sont mélangés.
- Un attaquant qui ne touche aucun leurre n'est pas vu.
- Cowrie est connu : un expert peut le reconnaître.
- WinRM et RDP voient la connexion et le nom annoncé, rien de plus.
- L'AS400 refuse toute connexion. Ses serveurs hôtes (446, 8470 à 8476) notent la demande et raccrochent : un vrai
  client IBM verra la différence. 
- Aucune machine n'a été comparée à une vraie, délais de réponse compris. Les bannières viennent des signatures de `nmap`.
- Le contrôleur AD n'ouvre pas les ports 464, 593, 636, 3269 et 9389 d'un vrai, et refuse toute connexion LDAP.
- Le DNS ne connaît que le faux domaine. DNS et Kerberos n'écoutent en UDP qu'en interne.
- Labyrinthe : 6 dossiers de profondeur en SSH, 40 par le web.
- Le HTTPS utilise un certificat auto-signé. Pour un vrai, remplacer `https.pem` et `https.key` dans `/var/lib/propolis/leurres`.
- Le syslog part en UDP, sans chiffrement ni accusé de réception.
- IPv4 seulement. Les journaux contiennent des adresses IP, gardées 30 jours.

## Tests

```bash
python3 -m unittest discover tests
```

Essai complet sur une machine **jetable** avec systemd (il installe puis efface tout) :

```bash
sudo tests/installation.sh externe as400
```
