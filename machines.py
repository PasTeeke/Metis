"""Catalogue des machines imitées. Ajouter une machine = ajouter une entrée ici.

hote       nom affiché, par mode                 leurres    services ouverts, par mode
serveur    en-tête Server du site                titre, accueil, page   contenu de la page d'accueil
date_avant l'en-tête Date passe avant Server     basic      le site demande un compte (texte du « realm »)
ftp        bannière FTP (OpenCanary)             propres    services tenus par appareils.py à la place des leurres habituels
ssh        version annoncée ; ssh_ferme : le faux SSH refuse tout, car le shell derrière est un Linux
comptes    comptes pièges du faux domaine, le dernier sans préauthentification Kerberos
masque     empreinte réseau (masque.py), absente si la vraie machine tourne sous Linux
Les bannières viennent des signatures publiques de nmap. Aucune n'a été comparée à une vraie machine.
"""


def deux(interne, externe=None):
    return {'interne': interne, 'externe': externe or interne}


MACHINES = {
    'linux': {'hote': deux('srv-sauvegarde01', 'extranet01'), 'serveur': 'nginx', 'ftp': 'FTP server ready', 'leurres': deux(
        'ssh telnet web https ia ftp mysql mssql rdp vnc redis mongodb git proxy smb winrm', 'ssh web https ia ftp mysql')},
    'windows': {'hote': deux('SRV-FICHIERS01', 'SRV-EXTRANET01'), 'serveur': 'Microsoft-IIS/10.0', 'ftp': 'Microsoft FTP Service',
                'leurres': deux('web https ftp mssql rdp smb winrm', 'web https ftp mssql rdp'), 'masque': 'windows'},
    'controleur-ad': {'hote': deux('SRV-DC01'), 'serveur': 'Microsoft-IIS/10.0', 'titre': 'Services de certificats Active Directory',
                      'accueil': "Demander un certificat, afficher l'etat d'une demande.",
                      'leurres': deux('web dns kerberos rpc ldap catalogue smb rdp winrm', 'web kerberos rpc ldap catalogue rdp'), 'masque': 'windows',
                      'comptes': ['svc_backup', 'adm_sql', 'svc_scan']},
    'as400': {'hote': deux('S10B4F7A', 'S10C52E1'), 'serveur': 'Apache', 'propres': ('ftp', 'telnet'),
              'leurres': deux('web ftp telnet annuaire ddm central base commande connexion'), 'masque': 'as400'},
    'mainframe': {'hote': deux('ZOSPROD1'), 'serveur': 'IBM_HTTP_Server', 'date_avant': True, 'propres': ('ftp', 'telnet'),
                  'titre': 'z/OS Management Facility', 'accueil': 'Acces reserve aux operateurs.', 'leurres': deux('web ftp telnet'), 'masque': 'mainframe'},
    'aix': {'hote': deux('aixprod1'), 'serveur': 'IBM_HTTP_Server', 'date_avant': True, 'propres': ('telnet',),
            'ftp': 'aixprod1 FTP server (Version 4.2 Tue Sep 4 09:12:31 CDT 2012) ready.', 'ssh': 'SSH-2.0-OpenSSH_6.0', 'ssh_ferme': True,
            'titre': 'Production', 'accueil': "Acces reserve a l'equipe systeme.", 'leurres': deux('ssh telnet ftp web'), 'masque': 'aix'},
    'esxi': {'hote': deux('esxi01'), 'serveur': '', 'ssh': 'SSH-2.0-OpenSSH_6.6.1', 'ssh_ferme': True, 'titre': 'VMware ESXi',
             'page': '<script>document.write("<title>" + ID_EESX_Welcome + "</title>");</script>', 'accueil': 'VMware ESXi 6.0.0',
             'leurres': deux('ssh web https vmware'), 'masque': 'esxi'},
    'nas': {'hote': deux('DiskStation'), 'serveur': 'nginx', 'ftp': 'Synology FTP server ready.', 'titre': 'DiskStation - Synology DiskStation',
            'accueil': 'DSM', 'leurres': deux('ssh web https ftp smb', 'ssh web https ftp')},
    'pare-feu': {'hote': deux('FGT60F-SIEGE'), 'serveur': 'xxxxxxxx-xxxxx', 'ssh': 'SSH-2.0-FortiSSH_3.0', 'ssh_ferme': True, 'titre': 'FortiGate',
                 'accueil': 'Please Login', 'leurres': deux('ssh web https')},
    'routeur': {'hote': deux('RTR-SIEGE'), 'serveur': 'cisco-IOS', 'date_avant': True, 'basic': 'level_15_access', 'propres': ('telnet',),
                'ssh': 'SSH-2.0-Cisco-1.25', 'ssh_ferme': True, 'leurres': deux('ssh telnet web'), 'masque': 'cisco'},
    'imprimante': {'hote': deux('NPI4C1A7E'), 'serveur': 'HP HTTP Server; HP HP LaserJet P3015 - CE528A; Serial Number: VNBCB4Q0ZD;',
                   'ftp': 'JD FTP Server Ready', 'propres': ('telnet',), 'titre': 'HP LaserJet P3015', 'accueil': 'Etat : Pret',
                   'leurres': deux('web telnet ftp lpd jetdirect'), 'masque': 'imprimante'},
    'camera': {'hote': deux('IPCAM-PARKING'), 'serveur': 'App-webs/', 'date_avant': True, 'http10': True, 'titre': 'index', 'accueil': 'DS-2CD2142FWD-I',
               'leurres': deux('web rtsp ipcam')},
    'automate': {'hote': deux('PLC-LIGNE2'), 'serveur': '', 'titre': 'SIMATIC 300', 'accueil': 'CPU 315-2 PN/DP', 'leurres': deux('s7 web'),
                 'masque': 'automate'},
    'automate-modbus': {'hote': deux('PLC-POMPES'), 'serveur': 'Schneider-WEB/V2.1.4', 'titre': 'BMX P34 2020', 'accueil': 'Modicon M340',
                        'leurres': deux('modbus web')},
    'messagerie': {'hote': deux('mail'), 'serveur': 'Apache', 'titre': 'Roundcube Webmail', 'accueil': 'Bienvenue dans Roundcube Webmail',
                   'leurres': deux('ssh smtp soumission pop imap web https')},
}
