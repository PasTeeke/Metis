# Propolis

Un honeypot qui attire l'intrus, dit si c'est un **humain, un script ou une IA**, explique pourquoi, et alerte tout seul.

## Ce qu'il fait

- **15 leurres** : SSH, Telnet (Cowrie), FTP, MySQL, MSSQL, RDP, VNC, Redis, MongoDB, Git, proxy, WinRM (OpenCanary),
  faux partage Windows, fausse console web en HTTP et HTTPS, faux serveur d'IA (Ollama).
- **Trois machines au choix** : Linux, Windows Server ou AS400 (IBM i), y compris pour `nmap -sV` et `nmap -O`.
- **Labyrinthe à IA** : l'IA repérée tombe dans de faux dossiers sans fin. Le rapport dit combien de temps elle y perd.
- **Faux partage** : de faux documents en lecture seule. L'alerte dit lesquels ont été ouverts.
- **Pièges reliés entre eux** : le site laisse traîner un mot de passe, qui ouvre le faux SSH.
- **Alertes** par webhook, mail et syslog (SIEM), avec le verdict, ses raisons et les techniques MITRE ATT&CK.
- **Page de suivi** et liste d'adresses à bloquer.
- **Test quotidien** : il touche ses propres leurres et vérifie que l'alerte part. Sans message quotidien, il y a une panne.

## Deux versions, un seul code

| | Interne | Externe |
|---|---|---|
| Où | Dans le réseau de l'entreprise | Exposé sur Internet |
| Se fait passer pour | Serveur de sauvegarde | Extranet partenaires |
| Leurres | Tous | SSH, web, HTTPS, FTP, MySQL, faux serveur d'IA |
| Alerte immédiate | Dès le premier contact | Seulement si une IA est repérée |
| Reste des visites | Dans l'alerte | Dans le bilan du jour |

Une VM par version. L'externe va dans une DMZ sans aucun accès au réseau interne. Si un pare-feu
fait la redirection de port, il doit garder l'adresse source, sinon tous les visiteurs se mélangent.

## Choisir la machine

| `machine` | Leurres | Empreinte réseau |
|---|---|---|
| `linux` | Ceux du tableau ci-dessus | Celle de la VM |
| `windows` | Web « IIS », HTTPS, FTP, MSSQL, RDP ; en interne, aussi le partage et WinRM | Windows Server 2016 |
| `as400` | Écran 5250 (telnet), FTP « QTCP », annuaire 449 et serveurs hôtes, web « Apache » | IBM i 7.1 |

```bash
sudo ./install.sh externe as400
```

- `windows` et `as400` n'ont pas de faux SSH, donc pas la preuve forte d'IA : au mieux « probable », par le site web.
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

1. Déplacer le vrai SSH de la machine sur un autre port, et tester la connexion.
2. Lancer l'installation avec `interne` ou `externe`, et la machine voulue (`linux` par défaut), qui crée les réglages :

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
- nftables interdit à ce compte d'ouvrir une connexion vers l'extérieur ou vers la machine
  (seule exception : deux ports locaux du faux partage).
- Isoler aussi la VM sur le pare-feu du réseau : c'est la vraie barrière si un leurre a une faille.

## Limites

- Les seuils de rythme viennent d'études publiées en laboratoire. Ils ne sont pas étalonnés sur de vraies attaques.
- Une IA prévenue peut ignorer la consigne, changer son nom et imiter un humain.
- Une visite = une adresse IP. Plusieurs attaquants derrière la même adresse sont mélangés.
- Un attaquant qui ne touche aucun leurre n'est pas vu.
- Cowrie est connu : un expert peut le reconnaître.
- WinRM voit la connexion, rien de plus.
- L'AS400 refuse toute connexion. Ses serveurs hôtes (446, 8470 à 8476) notent la demande et raccrochent : un vrai
  client IBM verra la différence. Il n'a pas été comparé à un vrai IBM i, délais de réponse compris.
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
