# Mise en réseau de Propolis

Ce guide installe deux VM : un faux contrôleur AD en interne et un faux routeur en externe (les choix par défaut).
Les adresses sont des exemples, à remplacer par les vôtres. Pour une autre machine, adapter la liste des ports
(tableau du [README](../README.md) et section `[ports]` de `/etc/propolis.toml`).

## Le pare-feu en deux minutes

Un honeypot attire des pirates. Si l'un d'eux en prend le contrôle, il ne doit pas pouvoir aller plus loin. D'où la règle
de base : **on peut entrer dans le piège, mais pas en sortir.**

```text
Internet ----> [pare-feu] ----> VM externe (le piège)
                                    |
                                    X  interdit
                                    |
                              le vrai réseau
```

Il suffit de quatre règles, dans cet ordre :

1. les visiteurs peuvent toucher les faux services ;
2. vous seul pouvez administrer la VM (port 2200) ;
3. la VM peut envoyer ses alertes, lire l'heure et résoudre les noms ;
4. **tout le reste de ce qui sort de la VM est bloqué.**

Pour l'externe, il faut en plus une **redirection de port** : ce qui arrive sur l'adresse Internet part vers la VM.

Commencer par la VM interne : elle ne demande ni Internet, ni redirection. Avec une simple box, en rester là : elle ne
permet en général pas d'isoler une VM exposée. La liste de blocage est une option à part, à ignorer au début
([tutoriel 5](TUTORIELS.md#5-bloquer-automatiquement-les-attaquants)).

Le détail suit.

## 1. Le plan

| Zone | Exemple | Contenu |
|---|---|---|
| Admin | `10.0.50.0/24` | Postes d'administration |
| Serveurs | `10.0.20.0/24` | VM interne, `10.0.20.15` |
| DMZ dédiée | `10.0.90.0/24` | VM externe seule, `10.0.90.10` |

- Une IP fixe par VM : une réservation DHCP suffit.
- Une DMZ réservée à la VM externe : le pare-feu ne filtre pas entre deux machines du même réseau.
- Pas d'IPv6 sur ces VM : Propolis écoute en IPv4 seulement.

## 2. Règles de pare-feu

**VM interne (contrôleur AD)**

| De | Vers | Ports TCP | Action |
|---|---|---|---|
| Postes, serveurs, VPN | `10.0.20.15` | 53, 80, 88, 135, 389, 445, 3268, 3389, 5985, et 53 et 88 en UDP | Autoriser |
| Admin | `10.0.20.15` | 2200 (vrai SSH) | Autoriser |
| `10.0.20.15` | Tout le reste | Tous | Bloquer |

**VM externe (routeur)**

| De | Vers | Ports TCP | Action |
|---|---|---|---|
| Internet | `10.0.90.10` | 22, 23, 80 | Autoriser |
| Admin | `10.0.90.10` | 2200 (vrai SSH) | Autoriser |
| `10.0.90.10` | Réseau interne | Tous | **Bloquer, avec journal** |
| `10.0.90.10` | Internet | Tous | Bloquer |

**Sorties à autoriser avant ces blocages, sur les deux VM**

| Besoin | Port |
|---|---|
| DNS | 53 UDP et TCP |
| Heure | 123 UDP |
| Alerte | Webhook 443 TCP, mail 587 TCP ou syslog 514 UDP |
| Installation et mises à jour | 80 et 443 TCP : dépôts Debian ou Ubuntu, `pypi.org`, `files.pythonhosted.org` |

**Seulement si vous utilisez ces fonctions** ([TUTORIELS.md](TUTORIELS.md))

| De | Vers | Port TCP | Fonction |
|---|---|---|---|
| `10.0.20.15` (central) | `10.0.90.10` | 2200 | Vue commune |
| `10.0.90.1` (pare-feu) | `10.0.90.10` | 8098 | Liste de blocage |

Refermer la ligne « Installation » après l'installation. Si le SIEM est en interne, ouvrir seulement son adresse et son port.

## 3. Publier la VM externe sur Internet

Rediriger les ports publics 22, 23 et 80 vers `10.0.90.10`.

- **IP publique dédiée**, de préférence. Sinon, ces ports doivent être libres sur l'IP actuelle.
- **Garder l'adresse source** : ni SNAT ni masquerade sur cette redirection, sinon tous les visiteurs se mélangent.
- **Pas de reverse proxy, de WAF ni de proxy SYN devant** : ils cachent la fausse empreinte réseau.
- **IPS en détection seule** sur cette règle, sinon il bloque ce qu'on veut observer.
- **Ne jamais publier** les ports 2200, 8098 et 8099.
- Prévenir l'hébergeur ou le fournisseur d'accès si le contrat l'exige.

## 4. Déplacer le vrai SSH

Utile sur les deux VM, obligatoire sur l'externe : le leurre prend le port 22.
Garder la session ouverte, et un accès console à la VM.

```bash
echo "Port 2200" | sudo tee /etc/ssh/sshd_config.d/10-port.conf
```

Sur Ubuntu 24.04 :

```bash
sudo systemctl daemon-reload && sudo systemctl restart ssh.socket
```

Sur Debian 12 :

```bash
sudo systemctl restart ssh
```

Tester depuis un autre terminal avant de continuer :

```bash
ssh -p 2200 admin@10.0.90.10
```

## 5. Cacher ce SSH aux autres

Un OpenSSH sur le port 2200 trahit le leurre. Cette règle montre le port « fermé » à tous, sauf au réseau admin.
À faire **avant** d'installer Propolis, et sans `ufw`.

```bash
sudo apt install -y python3-venv nftables openssl
```

Remplacer `10.0.50.0/24` par le vrai réseau admin, sous peine de perdre l'accès :

```bash
sudo tee -a /etc/nftables.conf <<'E'
table inet admin {
    chain entree {
        type filter hook input priority -10; policy accept;
        tcp dport 2200 ip saddr 10.0.50.0/24 accept
        tcp dport 2200 reject with tcp reset
    }
}
E
```

```bash
sudo systemctl enable nftables && sudo systemctl restart nftables
```

Tester à nouveau l'accès SSH.

**Attention** : relancer `nftables` plus tard efface aussi les protections de Propolis. Dans ce cas, relancer
`sudo ./install.sh`.

## 6. Installer et régler

Dans le dossier de Propolis, avec `interne` ou `externe` selon la VM :

```bash
sudo ./install.sh interne
```

Dans `/etc/propolis.toml`, modifier ces lignes **là où elles sont déjà** (retirer le `#` devant `hote` et `domaine`) :

```toml
nom = "propolis-interne"
ignorer = ["10.0.20.5"]        # supervision, scanner
hote = "SRV-DC03"              # dans le style des vrais noms
domaine = "entreprise.local"   # interne seulement

[alerte]
webhook = "https://..."
```

Pour l'externe, mettre un nom de routeur dans `hote` et laisser `domaine`.
Relancer ensuite la même commande : l'alerte de test doit arriver.

**DNS interne** : un simple enregistrement A pour `SRV-DC03` est possible. Jamais d'enregistrement SRV, et ne pas
joindre la VM au domaine : de vrais postes iraient s'y connecter. Ne pas non plus donner la VM comme serveur DNS aux
postes : elle ne connaît que son faux domaine.

## 7. Vérifier

**Interne**, depuis un poste ordinaire (hors réseau admin, absent de `ignorer`) :

```bash
sudo nmap -sV -O -p 1,53,80,88,135,389,445,3268,3389,5985,2200 10.0.20.15
```

**Externe**, depuis une autre connexion, comme un partage 4G :

```bash
sudo nmap -Pn -sV -O -p 1,22,23,80,2200 IP_PUBLIQUE
```

- Services : Windows en interne, Cisco en externe.
- Port 2200 : « closed » en interne. Depuis Internet, « filtered » est normal si le pare-feu jette le trafic.
- Alerte : l'interne alerte tout de suite. L'externe se tait, sauf IA repérée.

**Adresse source** : ouvrir la page de suivi, puis `http://127.0.0.1:8099`. Le visiteur doit y avoir sa vraie adresse,
pas celle du pare-feu.

```bash
ssh -p 2200 -L 8099:127.0.0.1:8099 admin@10.0.90.10
```

**Isolement**, depuis la VM externe, vers un serveur interne dont le port 445 est vraiment ouvert (sinon le test ne
prouve rien) :

```bash
timeout 5 bash -c '</dev/tcp/10.0.20.10/445' && echo "DANGER : ouvert" || echo "OK : bloqué"
```

## Dépannage

| Problème | Cause probable |
|---|---|
| Tous les visiteurs ont la même adresse | SNAT sur le pare-feu |
| `nmap` devine Linux, ou rien | Le pare-feu réécrit les paquets, ou aucun port « closed » n'est visible |
| « Ports pas libres » à l'installation | Le vrai SSH est encore sur le port 22 |
| Pas d'alerte de test | Sortie DNS, webhook, mail ou syslog bloquée |

La règle de l'étape 5 a été essayée sur un réseau simulé. Le reste du guide n'a pas été essayé sur un vrai réseau
d'entreprise, ni sur Debian.
