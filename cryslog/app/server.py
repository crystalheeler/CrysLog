#!/usr/bin/env python3
"""Serves the detail reports through Home Assistant ingress.

Only the Supervisor's ingress proxy may connect, so a Home Assistant login is always needed.
Pages are static, have no scripts, and send a strict Content-Security-Policy.
"""
import os
import sys
import re
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves the script folder out
import pdf
import report
from common import REPORTS, log

PORT = int(os.environ.get('SSM_PORT', '8653'))  # must match ingress_port in config.yaml
# With host networking the Supervisor reaches add-ons on the hassio bridge; listen only there.
BIND = os.environ.get('SSM_BIND', '172.30.32.1')
ALLOWED = set(os.environ.get('SSM_ALLOWED_CLIENTS', '172.30.32.2').split(','))
PREFIX_RE = re.compile(r'^/api/hassio_ingress/[A-Za-z0-9_-]+$')

CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:16px;max-width:1100px;color:#1c1c1c;background:#fafafa}
h1{font-size:1.5em}h2{border-bottom:2px solid #ddd;padding-bottom:4px;margin-top:32px}h3{margin-top:24px}
table{border-collapse:collapse;margin:6px 0;font-size:.92em}th,td{border:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:top}
table.kv th{background:#f0f0f0;width:150px}table.hits th{background:#f0f0f0}
pre{white-space:pre-wrap;word-break:break-all;font-size:.78em;background:#f4f4f4;padding:8px}
.muted{color:#666}.tag{background:#fff3cd;padding:1px 6px;border-radius:4px;font-size:.9em}
nav{background:#fff;border:1px solid #ddd;padding:8px 12px;margin-bottom:16px}nav a{margin-right:10px}
@media (prefers-color-scheme:dark){body{background:#111;color:#e6e6e6}table.kv th,table.hits th,pre{background:#222}
th,td{border-color:#333}nav{background:#1a1a1a;border-color:#333}a{color:#8ab4f8}.tag{background:#5a4a00}.muted{color:#aaa}}
"""


def page(body, nav):
    return ('<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>CrysLog</title><style>%s</style></head><body>%s%s</body></html>' % (CSS, nav, body)).encode()


class Handler(BaseHTTPRequestHandler):
    server_version = 'CrysLog'
    sys_version = ''

    def log_message(self, fmt, *args):
        log('report server: %s %s' % (self.client_address[0], fmt % args))

    def send(self, code, body, ctype='text/html; charset=utf-8', extra=None):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Cache-Control', 'no-store')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.client_address[0] not in ALLOWED:
            self.send(403, b'Forbidden', 'text/plain')
            return
        prefix = self.headers.get('X-Ingress-Path', '')
        if not PREFIX_RE.match(prefix):
            prefix = ''
        path = self.path.split('?', 1)[0]
        names = report.list_reports()
        if path in ('/', ''):
            self.show(names[0] if names else None, names, prefix)
        elif path.startswith('/r/') and path[3:] in names:
            self.show(path[3:], names, prefix)
        elif path.startswith('/pdf/') and path[5:-4] in names and path.endswith('.pdf'):
            name = path[5:-4]
            with open(os.path.join(REPORTS, name), encoding='utf-8') as f:
                data = pdf.html_to_pdf(f.read(), title=name[:-5])
            self.send(200, data, 'application/pdf', {
                'Content-Disposition': 'attachment; filename="cryslog-report-%s.pdf"' % name[:-5]})
        else:
            self.send(404, page('<p>Not found.</p>', ''))

    def show(self, name, names, prefix):
        links = ' '.join('<a href="%s/r/%s">%s</a>' % (prefix, escape(n), escape(label(n))) for n in names[:40])
        if name:
            nav = ('<nav><b>Showing:</b> %s &nbsp; <a href="%s/pdf/%s.pdf" download>Download PDF</a><br>'
                   '<b>Reports:</b> %s</nav>' % (escape(label(name)), prefix, escape(name), links))
            with open(os.path.join(REPORTS, name), encoding='utf-8') as f:
                body = f.read()
        else:
            nav, body = '', '<h1>CrysLog</h1><p>No reports yet. One is written with each daily summary and device push.</p>'
        self.send(200, page(body, nav))


def label(name):
    d, t, kind = name[:8], name[9:15], name[16:-5]
    return '%s-%s-%s %s:%s %s' % (d[:4], d[4:6], d[6:], t[:2], t[2:4], kind.replace('-', ' '))


def main():
    os.makedirs(REPORTS, exist_ok=True)
    try:
        srv = ThreadingHTTPServer((BIND, PORT), Handler)
    except OSError as e:
        log('cannot listen on %s:%d (%s), using all interfaces; non-ingress clients are still refused' % (BIND, PORT, e))
        srv = ThreadingHTTPServer(('0.0.0.0', PORT), Handler)
    log('report server listening on %s:%d (ingress only: %s)' % (srv.server_address[0], PORT, ', '.join(sorted(ALLOWED))))
    srv.serve_forever()


if __name__ == '__main__':
    if '--check' in sys.argv:
        sys.exit(0)
    main()
