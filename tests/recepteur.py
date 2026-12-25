"""Reçoit webhook (9099), mail (9025) et syslog (9514) pour l'essai d'installation. Écrit tout dans le fichier donné."""
import http.server, socket, socketserver, sys, threading

SORTIE = sys.argv[1]


def noter(canal, texte):
    with open(SORTIE, 'a', encoding='utf-8') as f:
        f.write(f'{canal} {texte}\n')


class Web(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        noter('WEBHOOK', self.rfile.read(int(self.headers['Content-Length'])).decode())
        self.send_response(200)
        self.send_header('Content-Length', '0')
        self.end_headers()


class Mail(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b'220 essai\r\n')
        while ligne := self.rfile.readline():
            mot = ligne[:4].upper()
            if mot == b'DATA':
                self.wfile.write(b'354 ok\r\n')
                corps = b''
                while (l := self.rfile.readline()) not in (b'.\r\n', b''):
                    corps += l
                noter('MAIL', corps.decode())
            self.wfile.write(b'221 fin\r\n' if mot == b'QUIT' else b'250 ok\r\n')
            if mot == b'QUIT':
                return


def syslog():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 9514))
    while True:
        noter('SYSLOG', s.recv(65535).decode())


threading.Thread(target=syslog, daemon=True).start()
threading.Thread(target=socketserver.ThreadingTCPServer(('127.0.0.1', 9025), Mail).serve_forever, daemon=True).start()
http.server.HTTPServer(('127.0.0.1', 9099), Web).serve_forever()
