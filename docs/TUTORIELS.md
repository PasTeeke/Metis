# Tutoriels

1. [Premier honeypot interne, de zéro à la première alerte](#1-premier-honeypot-interne)
2. [Recevoir les alertes](#2-recevoir-les-alertes)
3. [S'attaquer soi-même pour vérifier](#3-sattaquer-soi-même-pour-vérifier)
4. [Tout voir sur une seule page](#4-tout-voir-sur-une-seule-page)
5. [Bloquer automatiquement les attaquants](#5-bloquer-automatiquement-les-attaquants)
6. [Créer ses propres comptes pièges](#6-créer-ses-propres-comptes-pièges)
7. [Régler après une semaine](#7-régler-après-une-semaine)

Les adresses sont des exemples : `10.0.20.15` pour l'interne, `10.0.90.10` pour l'externe.

## 1. Premier honeypot interne

**Étape A. Créer la VM** dans votre hyperviseur (VMware, Hyper-V, Proxmox...) :

- système Ubuntu Server 24.04 ou Debian 12, sans interface graphique, avec le serveur SSH coché à l'installation ;
- 2 processeurs, 4 Go de mémoire, 20 Go de disque : un point de départ prudent, pas un minimum mesuré ;
- carte réseau en mode **pont** (bridge), pas en NAT, sinon tous les visiteurs auront la même adresse ;
- une IP fixe, et rien d'autre d'installé dessus.

**Étape B. Copier Propolis.** Sur la page GitHub du dépôt : bouton **Code**, puis **Download ZIP**. Depuis votre poste
(PowerShell ou terminal), dans le dossier du téléchargement :

```bash
scp Propolis-main.zip admin@10.0.20.15:
```

Puis se connecter à la VM et ouvrir l'archive :

```bash
ssh admin@10.0.20.15
```

```bash
sudo apt install -y unzip && unzip Propolis-main.zip && cd Propolis-main
```

Toutes les commandes `./install.sh` se lancent depuis ce dossier.

**Étape 1. Installer les paquets.**

```bash
sudo apt install -y python3-venv nftables openssl
```

**Étape 2. Créer les réglages.** Sans précision, la machine imitée est un contrôleur AD.

```bash
sudo ./install.sh interne
```

**Étape 3. Régler.**

```bash
sudo nano /etc/propolis.toml
```

Au minimum : un canal dans `[alerte]` ([tutoriel 2](#2-recevoir-les-alertes)), puis `hote` et `domaine` dans le style de
l'entreprise, et l'adresse de vos scanners dans `ignorer`.

**Étape 4. Installer.** La même commande, une deuxième fois :

```bash
sudo ./install.sh interne
```

À la fin, « Propolis tourne » s'affiche et l'alerte « test du jour OK » arrive.

**Étape 5. Toucher le leurre** depuis un autre poste, absent de `ignorer`. Dans un navigateur : `http://10.0.20.15`.
Une alerte « Quelqu'un touche le honeypot » arrive en quelques secondes.

**Étape 6. L'isoler.** Suivre [RESEAU.md](RESEAU.md) avant de le laisser tourner pour de bon.

## 2. Recevoir les alertes

**Slack, Mattermost** : créer un webhook entrant dans l'outil, puis coller son adresse.

```toml
[alerte]
webhook = "https://..."
```

**Mail** : voir l'exemple dans [CONFIGURATION.md](CONFIGURATION.md#alerte).

**SIEM** :

```toml
[alerte]
syslog = "10.0.0.8:514"
```

Chaque alerte y arrive en JSON : `ip`, `verdict`, `certitude`, `outil`, `services`, `techniques`, `raisons`, `pieges`,
`fiche` et `niveau` (de 1 à 3).

Vérifier, après avoir relancé `install.sh` :

```bash
sudo systemctl start propolis-test
```

Utiliser deux canaux si possible : si le mail tombe, l'autre prévient de la panne.

## 3. S'attaquer soi-même pour vérifier

À faire **seulement contre votre propre honeypot**, depuis un poste absent de `ignorer`. Prévenir l'équipe avant.

**Le scan.** On doit voir un Windows Server 2016 et un domaine :

```bash
sudo nmap -sV -O -p 1,53,80,88,135,389,445,3268,3389,5985 10.0.20.15
```

**Le DNS :**

```bash
dig @10.0.20.15 _ldap._tcp.dc._msdcs.entreprise.local SRV
```

**Le partage.** Lister, puis ouvrir la liste des comptes de service :

```bash
smbclient -N -L //10.0.20.15
```

```bash
smbclient -N //10.0.20.15/Informatique -c 'get Comptes_de_service.txt /dev/stdout'
```

**Un compte piège.** Le nom du domaine est celui de vos réglages :

```bash
echo svc_backup > comptes.txt
```

```bash
nmap -p 88 --script krb5-enum-users --script-args "krb5-enum-users.realm=ENTREPRISE.LOCAL,userdb=comptes.txt" 10.0.20.15
```

**Le résultat.** Une alerte « Quelqu'un vise un compte piège » doit arriver. Sur la VM :

```bash
sudo propolis fiche
```

Pour voir la détection d'IA, il faut une machine avec un faux SSH ouvert, comme `linux`. Un essai avec un humain qui tape
des commandes lentement doit donner « Humain ».

## 4. Tout voir sur une seule page

Une machine **centrale** va lire les autres, les **sondes**, par SSH toutes les 5 minutes. Le sens compte : la VM exposée
sur Internet ne se connecte jamais vers l'intérieur. La clé créée ne sait faire qu'une chose : afficher les visites.

Ici, le central est la VM interne et la sonde la VM externe. Donner un `nom` différent à chacune dans
`/etc/propolis.toml`.

**Étape 1. Ouvrir le chemin.** Sur le pare-feu : `10.0.20.15` vers `10.0.90.10`, port 2200 (le vrai SSH de la sonde).
Si la règle nftables de [RESEAU.md](RESEAU.md#5-cacher-ce-ssh-aux-autres) est en place sur la sonde, y ajouter le
central :

```text
tcp dport 2200 ip saddr { 10.0.50.0/24, 10.0.20.15 } accept
```

Puis recharger. Relancer `install.sh` ensuite, car recharger nftables efface les protections de Propolis :

```bash
sudo systemctl restart nftables && sudo ./install.sh
```

**Étape 2. Sur le central**, créer la clé. La commande affiche celle à lancer sur la sonde :

```bash
sudo ./relier.sh central
```

**Étape 3. Sur la sonde**, coller la commande affichée. Elle ressemble à ceci :

```bash
sudo ./relier.sh sonde "ssh-ed25519 AAAA... propolis"
```

**Étape 4. Sur le central**, relier :

```bash
sudo ./relier.sh central externe 10.0.90.10:2200
```

Le script montre l'empreinte de la sonde. La comparer avec celle affichée sur la sonde par cette commande, puis répondre
`oui` :

```bash
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

La page de suivi et `sudo propolis rapport` du central montrent maintenant les deux. Si la sonde ne répond plus pendant
une heure, le test du jour le dit.

- Les fiches détaillées restent sur chaque sonde.
- Chaque machine envoie toujours ses propres alertes.
- Si le SSH de la sonde limite les comptes (`AllowUsers`), y ajouter `propolis-lecture`.
- Pour arrêter : effacer la ligne dans `[sondes]` et relancer `install.sh`. Sur la sonde :
  `sudo userdel -r propolis-lecture`.

## 5. Bloquer automatiquement les attaquants

Propolis publie une liste d'adresses, et **c'est le pare-feu qui vient la lire**. Propolis n'a donc aucun droit sur le
pare-feu. Mode externe seulement : en interne, bloquer tout seul couperait un vrai poste.

**Attendre au moins une semaine**, le temps de relire `sudo propolis blocage` et de voir qui serait bloqué.

Une adresse entre dans la liste si elle est entrée dans un leurre, ou si le verdict est « Script » ou « IA » avec une
certitude probable ou forte. Elle en sort après 24 heures sans activité. Une simple visite ne suffit pas. Les adresses
privées, celles de `ignorer` et celles de `jamais` n'y entrent pas.

**Étape 1. Sur la VM externe**, dans `/etc/propolis.toml` :

```toml
[blocage]
port = 8098
lecteurs = ["10.0.90.1"]            # le pare-feu, vu depuis la DMZ
heures = 24
jamais = ["203.0.113.0/24"]         # partenaires, agences, supervision externe
```

**Étape 2.** Relancer `sudo ./install.sh`. Autoriser sur le pare-feu l'accès de `10.0.90.1` à `10.0.90.10:8098`.
**Ne jamais publier ce port sur Internet.**

**Étape 3. Brancher le pare-feu** sur `http://10.0.90.10:8098/blocage.txt`, une adresse par ligne :

| Pare-feu | Fonction à utiliser |
|---|---|
| FortiGate | Threat feed (External Connector), type adresse IP |
| Palo Alto | External Dynamic List, type IP List |
| OPNsense | Alias, type URL Table (IPs) |
| pfSense | Alias, type URL Table (IPs) |

Aucun de ces branchements n'a été essayé sur le vrai matériel. Le format est le plus simple possible.

**Étape 4. Créer la règle** : bloquer cette liste vers vos **vrais** services. Laisser le honeypot ouvert : il continue
d'observer.

**Risques à connaître** : une adresse peut servir à plusieurs personnes (opérateur mobile, grande entreprise) ou changer
de propriétaire. Remplir `jamais`, et garder une durée courte. Si la VM externe est compromise, l'attaquant peut choisir
ce que la liste contient : limiter la règle aux connexions entrantes.

## 6. Créer ses propres comptes pièges

Les noms livrés sont publics pour qui connaît Propolis. Mieux vaut les vôtres.

1. Regarder le style des vrais comptes de service, par exemple `svc-sauvegarde`.
2. Inventer deux ou trois noms proches, et vérifier qu'ils **n'existent pas** dans le vrai domaine.
3. Les écrire dans `/etc/propolis.toml`, au-dessus de `[ports]`. Le dernier livrera un faux hash :

```toml
comptes = ["svc-sauvegarde2", "adm-sql", "svc-impression"]
```

4. Relancer `sudo ./install.sh`. La liste du faux partage change aussi.

Ne pas créer ces comptes dans le vrai domaine : ils deviendraient de vraies portes.

## 7. Régler après une semaine

```bash
sudo propolis rapport --jours 7
```

| Ce que vous voyez | Quoi faire |
|---|---|
| La même machine légitime revient sans cesse | L'ajouter à `ignorer` |
| Trop d'alertes en interne | Chercher pourquoi d'abord. En dernier recours, `niveau = "interaction"` |
| Rien du tout en interne | Normal, si le test du jour arrive. Refaire le [tutoriel 3](#3-sattaquer-soi-même-pour-vérifier) |
| Rien du tout en externe | Anormal : la redirection de port ne marche sans doute pas |
| Toutes les visites ont la même adresse | Le pare-feu cache la source, voir [RESEAU.md](RESEAU.md#dépannage) |
| Un verdict vous semble faux | Lire les raisons, et noter le cas : les seuils sont dans `juger()`, dans `propolis.py` |
