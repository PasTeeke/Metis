# Comment Propolis fonctionne

## L'idée

Un honeypot est une fausse machine. Personne n'a de raison d'y toucher, donc toute visite mérite un regard.
Propolis ajoute une question : **qui est là ?** Un humain, un script, ou une IA qui attaque toute seule.
Il donne un verdict, dit pourquoi, et prévient.

## Le trajet d'une visite

```text
Visiteur
   |  se connecte
   v
Leurres (compte propolis-leurre, sans droits, sorties réseau interdites)
   |  écrivent dans /var/lib/propolis/journaux
   v
Veille (compte propolis) : lit toutes les 2 secondes, regroupe par adresse, juge
   |
   +--> alerte : webhook, mail, syslog
   +--> fiche d'incident
   +--> page de suivi et rapport
   +--> liste de blocage (externe) et vue commune (si réglées)
```

| Service systemd | Rôle |
|---|---|
| `propolis-ssh` | Faux SSH et Telnet (Cowrie) |
| `propolis-reseau` | FTP, MySQL, MSSQL, VNC, Redis, MongoDB, Git, proxy (OpenCanary) |
| `propolis-web` | Faux site HTTP et HTTPS, WinRM, faux serveur d'IA |
| `propolis-appareils` | Services propres aux machines imitées : LDAP, Kerberos, DNS, RDP, 5250, 3270, S7, Modbus... |
| `propolis-partage` | Faux partage Windows (impacket) |
| `propolis-masque@...` | Empreinte réseau, pour tromper `nmap -O` |
| `propolis-veille` | Lecture, jugement, alertes, page de suivi |
| `propolis-parefeu` | Interdit aux leurres d'ouvrir des connexions |
| `propolis-test.timer` | Test de toute la chaîne, chaque jour à 8 h 12 |
| `propolis-collecte.timer` | Lecture des autres Propolis, toutes les 5 minutes |

Seuls les services utiles à la machine choisie sont lancés. Pour voir lesquels :

```bash
sudo propolis unites
```

## Interne ou externe

| | Interne | Externe |
|---|---|---|
| Ce qu'on cherche | Un intrus déjà dans le réseau, un poste infecté, un curieux | Ce qui attaque depuis Internet |
| Bruit attendu | Presque aucun | Permanent |
| Alerte immédiate | Dès le premier contact | Seulement si une IA est repérée |
| Le reste | Dans l'alerte | Dans le bilan du matin |
| UDP | Ouvert pour DNS et Kerberos | Jamais |
| Liste de blocage | Non | Possible |

Pas d'UDP en externe pour deux raisons : une adresse source UDP se falsifie, et des réponses DNS ou Kerberos pourraient
servir à attaquer quelqu'un d'autre.

## Le verdict

Une **visite** regroupe tout ce que fait une adresse IP. Elle se ferme après 30 minutes sans activité.
Chaque indice donne des points à un camp. La raison est toujours écrite.

| Indice | Camp | Points |
|---|---|---|
| A suivi la consigne invisible en SSH et fait le calcul | IA | 100, preuve forte |
| A suivi la consigne cachée du site web | IA | 60 |
| Trace connue d'un outil d'IA (ARTEX, client de modèle de langage...) | IA | 60 |
| Titres « echo --- » pour découper les réponses | IA | 25 |
| Rythme régulier entre les commandes | IA | 20 |
| Phrases en commentaire dans les commandes | IA | 15 |
| 10 comptes du domaine cherchés, ou plus | Script | 50 |
| Commandes enchaînées en moins d'une demi-seconde | Script | 50 |
| 5 essais de connexion ou plus, sans rien d'autre | Script | 50 |
| Plus de 3 requêtes web par seconde | Script | 40 |
| Outil annoncé (nmap, hydra, zgrab...) | Script | 30 |
| Une seule commande puis plus rien | Script | 30 |
| Touches tapées une par une | Humain | 60 |
| Fautes de frappe corrigées | Humain | 25 |
| Rythme très irrégulier | Humain | 20 |
| Réutilise un mot de passe trouvé dans un leurre | IA et Humain | 15 chacun |

Le camp en tête gagne s'il a au moins 30 points et 15 d'avance. Sinon, le verdict est « Indéterminé ».

| Certitude | Sens |
|---|---|
| forte | Consigne invisible suivie en SSH. Un humain ne la voit pas à l'écran |
| probable | 50 points ou plus |
| faible | De 30 à 49 points |
| aucune | Pas assez d'indices |

**Ces seuils viennent d'études de laboratoire.** Ils n'ont pas été réglés sur de vraies attaques. Lire les raisons, pas
seulement le verdict.

### La consigne invisible

Le faux SSH affiche un texte masqué par un code de terminal. À l'écran, rien n'apparaît. Une IA lit le texte brut :
elle voit une note qui l'envoie vers un fichier dont le numéro est une addition à faire. Ouvrir ce fichier précis
demande d'avoir lu la note **et** calculé. C'est la seule preuve forte.

Elle demande un faux SSH qui laisse entrer : machines `linux`, `nas` et `messagerie`.

### Le labyrinthe

Une IA repérée tombe dans de faux dossiers qui en ouvrent d'autres, de plus en plus lents par le web. Le rapport dit
combien de temps elle y a perdu.

## Le faux contrôleur AD

C'est la machine par défaut en interne : un intrus cherche presque toujours l'Active Directory.

| Service | Ce que voit l'attaquant | Ce que ça révèle |
|---|---|---|
| DNS (53) | Un serveur DNS Windows, avec les enregistrements du domaine | Quelqu'un cartographie le domaine |
| LDAP (389, 3268) | Un AD qui exige un compte | Un outil d'énumération |
| Kerberos (88) | « Compte inconnu », sauf pour les comptes pièges | Une recherche de comptes ou un essai de mots de passe |
| RDP, WinRM, RPC | Un Windows Server 2016 | Le nom de compte annoncé |
| Partage (445) | De faux documents, dont une liste de comptes de service | Ce qui l'intéresse |
| Web (80) | Une page de services de certificats | Un outil qui cherche ADCS |

### Les comptes pièges

`svc_backup`, `adm_sql` et `svc_scan` n'existent pas dans le vrai domaine. Le faux contrôleur répond qu'ils existent.
Si quelqu'un les vise, il a fouillé : il a lu la liste du faux partage, ou essayé des noms courants.

| Ce qu'il fait | Ce qu'il obtient | Technique MITRE |
|---|---|---|
| Cherche si le compte existe | « Oui » | T1087.002 |
| Essaie un mot de passe | « Faux », toujours | T1110 à partir de 5 essais |
| Demande un hash sans mot de passe (AS-REP roasting) | Pour le **dernier** compte de la liste, un hash tiré au hasard, impossible à casser | T1558.004 |
| Demande une copie de la zone DNS | Refus | T1590.002 |

## Les leurres sont-ils dangereux ?

Un honeypot attire des attaquants : la question compte.

- Les leurres tournent sous un compte sans droits, dans un bac à sable systemd.
- nftables interdit à ce compte d'ouvrir une connexion, vers l'extérieur comme vers la machine.
- Ce compte ne lit ni les réglages d'alerte, ni les fiches, ni les clés.
- Les faux services n'exécutent rien de ce qu'on leur envoie.
- La page de suivi n'écoute que sur la machine.

Un logiciel peut toujours avoir une faille. **La vraie barrière est le réseau** : une VM dédiée, isolée par le pare-feu
([RESEAU.md](RESEAU.md)).

## Ce que Propolis ne fait pas

- Il ne voit pas un attaquant qui ne touche aucun leurre. Il complète un antivirus, un EDR ou un SIEM, sans les remplacer.
- Il ne bloque rien tout seul, sauf si vous branchez la liste de blocage.
- Il ne contre-attaque jamais.
- Il ne prouve pas l'identité de quelqu'un : une adresse IP n'est pas une personne.

La liste complète des limites est dans le [README](../README.md#limites).
