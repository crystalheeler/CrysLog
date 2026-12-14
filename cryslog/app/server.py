#!/usr/bin/env python3
"""Serves the detail reports through Home Assistant ingress.

Only the Supervisor's ingress proxy may connect, so a Home Assistant login is always needed.
Pages are static, have no scripts, and send a strict Content-Security-Policy.
"""
import os
import sys
import re
import time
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
LATEST_ROWS = 5
PREFIX_RE = re.compile(r'^/api/hassio_ingress/[A-Za-z0-9_-]+$')

CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0 16px 16px;color:#1c1c1c;background:#fafafa}
main{max-width:1150px;margin:0 auto}
.logo{text-align:center;padding:14px 0 4px}.logo svg{width:340px;max-width:90%;height:auto}
h1{font-size:1.6em;margin:10px 0 8px}h2{font-size:1.35em;border-bottom:2px solid #ddd;padding-bottom:4px;margin-top:30px}h3{margin-top:20px}
.latest{position:sticky;top:0;z-index:5;background:#fafafa;padding:4px 0 10px;border-bottom:3px solid #7c4dff}
.scroll,.full{border:1px solid #ddd;background:#fff}
.bar{display:flex;align-items:baseline;justify-content:space-between}.hist{font-weight:600;text-decoration:none}
.full table,.scroll table{width:100%;margin:0}
.shade{position:fixed;inset:0;background:rgba(0,0,0,.45);z-index:20}
.modal{position:fixed;top:4vh;left:50%;transform:translateX(-50%);width:min(1100px,94vw);max-height:92vh;display:flex;flex-direction:column;
background:#fafafa;border-radius:10px;box-shadow:0 10px 40px rgba(0,0,0,.4);z-index:21}
.mhead{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:10px 14px;border-bottom:1px solid #ddd}
.mhead span{display:flex;align-items:center;gap:16px}.x{font-size:28px;line-height:1;text-decoration:none;color:#555}
.mbody{overflow-y:auto;padding:0 16px 16px}
.scroll table{width:100%;margin:0}.scroll th{position:sticky;top:0;background:#ece7ff;z-index:1}
.scroll tr.sel td{background:#e3f2fd;font-weight:600}.scroll td a{text-decoration:none}
.when small{color:#777;margin-left:6px}
table{border-collapse:collapse;margin:6px 0;font-size:.92em}th,td{border:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:top}
table.kv th{background:#f0f0f0;width:150px}table.hits th{background:#f0f0f0}
pre{white-space:pre-wrap;word-break:break-all;font-size:.78em;background:#f4f4f4;padding:8px}
.muted{color:#666}.foot{margin-top:28px;font-size:.85em}.tag{background:#fff3cd;padding:1px 6px;border-radius:4px;font-size:.9em}
@media (prefers-color-scheme:dark){body,.latest,.modal{background:#111;color:#e6e6e6}.full{background:#181818;border-color:#333}.x{color:#ccc}table.kv th,table.hits th,pre{background:#222}
.scroll{background:#181818;border-color:#333}.scroll th{background:#2a2245}.scroll tr.sel td{background:#123049}
th,td{border-color:#333}a{color:#8ab4f8}.tag{background:#5a4a00}.muted{color:#aaa}h2{border-color:#333}}
"""

LOGO = """<svg viewBox="0 0 430 120" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="CrysLog">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#00e5ff"/><stop offset=".5" stop-color="#7c4dff"/><stop offset="1" stop-color="#ff4081"/></linearGradient>
<linearGradient id="t" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#00b8d4"/><stop offset=".45" stop-color="#7c4dff"/><stop offset="1" stop-color="#f50057"/></linearGradient></defs>
<g transform="translate(18,10)"><path d="M50 0 L94 16 L94 52 C94 78 74 94 50 100 C26 94 6 78 6 52 L6 16 Z" fill="url(#g)"/>
<path d="M50 14 L74 38 L50 86 L26 38 Z" fill="#fff" fill-opacity=".85"/><path d="M26 38 L74 38 L50 14 Z" fill="#fff"/>
<path d="M26 38 L50 86 L50 38 Z" fill="#b3e5fc" fill-opacity=".9"/></g>
<text x="128" y="80" font-family="Segoe UI,Roboto,Arial,sans-serif" font-size="68" font-weight="800" fill="url(#t)" letter-spacing="1">CrysLog</text>
<path d="M118 22 l3 7 7 3 -7 3 -3 7 -3 -7 -7 -3 7 -3z" fill="#00e5ff"/><path d="M412 14 l2 5 5 2 -5 2 -2 5 -2 -5 -5 -2 5 -2z" fill="#ff4081"/></svg>"""


def page(body, latest=''):
    return ('<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>CrysLog</title><style>%s</style></head><body><main><div class="logo">%s</div>%s%s</main></body></html>'
            % (CSS, LOGO, latest, body)).encode()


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
        elif path == '/history':
            self.history(None, names, prefix)
        elif path.startswith('/h/') and path[3:] in names:
            self.history(path[3:], names, prefix)
        elif path.startswith('/pdf/') and path[5:-4] in names and path.endswith('.pdf'):
            name = path[5:-4]
            with open(os.path.join(REPORTS, name), encoding='utf-8') as f:
                data = pdf.html_to_pdf(f.read(), title=name[:-5])
            self.send(200, data, 'application/pdf', {
                'Content-Disposition': 'attachment; filename="cryslog-report-%s.pdf"' % name[:-5]})
        else:
            self.send(404, page('<p>Not found.</p>'))

    def rows(self, names, selected, prefix, base):
        out = []
        for n in names:
            m = report.meta(n)
            ts = m.get('ts') or time.mktime(time.strptime(n[:15], '%Y%m%d-%H%M%S'))
            day = time.strftime('%a, %d%b', time.localtime(ts))
            href = '%s/%s/%s' % (prefix, base, escape(n))
            out.append('<tr%s><td class="when"><a href="%s">%s</a><small>%s</small></td><td><a href="%s">%s</a></td>'
                       '<td><a href="%s/pdf/%s.pdf" download>PDF</a></td></tr>' % (
                           ' class="sel"' if n == selected else '', href, escape(day),
                           time.strftime('%H:%M', time.localtime(ts)), href,
                           escape(m.get('label') or label(n)), prefix, escape(n)))
        return '<table><tr><th>Date</th><th>Report</th><th>Download</th></tr>%s</table>' % ''.join(out)

    @staticmethod
    def body_of(name):
        with open(os.path.join(REPORTS, name), encoding='utf-8') as f:
            return f.read()

    def show(self, name, names, prefix):
        latest = ''
        if names:
            latest = ('<div class="latest"><div class="bar"><h1>Latest</h1><a class="hist" href="%s/history">History &rsaquo;</a></div>'
                      '<div class="scroll">%s</div></div>' % (prefix, self.rows(names[:LATEST_ROWS], name, prefix, 'r')))
        body = self.body_of(name) if name else '<p>No reports yet. One is written with each daily summary and each device alert push.</p>'
        self.send(200, page(body, latest))

    def history(self, name, names, prefix):
        top = ('<div class="bar"><h1>History</h1><a class="hist" href="%s/">&lsaquo; Latest</a></div>'
               '<p class="muted">%d report(s), kept for the number of days set in the add-on options.</p>' % (prefix, len(names)))
        body = top + '<div class="full">%s</div>' % self.rows(names, name, prefix, 'h')
        if name:
            m = report.meta(name)
            body += ('<a class="shade" href="%s/history" aria-label="Close"></a><div class="modal" role="dialog">'
                     '<div class="mhead"><b>%s</b><span><a href="%s/pdf/%s.pdf" download>Download PDF</a>'
                     '<a class="x" href="%s/history" aria-label="Close">&times;</a></span></div>'
                     '<div class="mbody">%s</div></div>' % (
                         prefix, escape(m.get('label') or label(name)), prefix, escape(name), prefix, self.body_of(name)))
        self.send(200, page(body))


def label(name):
    return name[16:-5].replace('-', ' ')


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
