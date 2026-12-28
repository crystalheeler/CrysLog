#!/usr/bin/env python3
"""Serves the detail reports through Home Assistant ingress.

Only the Supervisor's ingress proxy may connect, so a Home Assistant login is always needed.
Pages are static and send a strict Content-Security-Policy. The only script allowed is OPEN_LINKED
below: Home Assistant always opens the panel at its first page, whatever the link says, so that
page looks at the address (/app/<slug>/r/<report>) and goes to the report the link asked for.
/app/<slug>/notifications opens Home Assistant's own notifications panel, which has no address.
"""
import base64
import hashlib
import os
import sys
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves the script folder out
import activity
import devices
import pdf
import report
from common import REPORTS, load_options, log

PORT = int(os.environ.get('SSM_PORT', '8653'))  # must match ingress_port in config.yaml
# With host networking the Supervisor reaches add-ons on the hassio bridge; listen only there.
BIND = os.environ.get('SSM_BIND', '172.30.32.1')
ALLOWED = set(os.environ.get('SSM_ALLOWED_CLIENTS', '172.30.32.2').split(','))
LATEST_ROWS = 5
PREFIX_RE = re.compile(r'^/api/hassio_ingress/[A-Za-z0-9_-]+$')

CSS = """
:root{--bg:#f6f7f9;--box:#fff;--line:#d9dce1;--head:#eceaf8;--text:#1d2025;--dim:#666c75;--link:#4b3bbd;--sel:#e6f0fb}
body{font:14px/1.35 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0 12px 12px;color:var(--text);background:var(--bg)}
main{max-width:1200px;margin:0 auto}a{color:var(--link)}
.logo{text-align:center;padding:8px 0 2px}.logo svg{width:220px;max-width:70%;height:auto;display:block;margin:0 auto}
h1{font-size:17px;margin:6px 0 4px}h1.rt{text-align:center;font-size:19px;margin:10px 0 6px}
h2{font-size:14px;margin:12px 0 4px;break-after:avoid}
table{border-collapse:collapse;width:100%;background:var(--box)}
th,td{border:1px solid var(--line);padding:3px 7px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:var(--head);font-weight:600;font-size:12.5px;overflow-wrap:normal}
table.head{max-width:860px;margin:0 auto}table.head th{width:15%}table.head td{width:35%}
table.data tr:nth-child(odd) td{background:color-mix(in srgb,var(--box) 96%,var(--text))}
td small{display:block;color:var(--dim);font-size:12px}
.wide{overflow-x:auto}.wide table.data{min-width:720px;table-layout:fixed}.wide table.broad{min-width:1000px}
.lv{display:inline-block;min-width:48px;text-align:center;padding:0 6px;border-radius:9px;font-size:12px;font-weight:600}
.lv.high{background:#c62828;color:#fff}.lv.medium{background:#ffd978;color:#4a3500}.lv.low{background:#cfe3f7;color:#12385c}.lv.quiet{background:#e1e4e8;color:#444}
.latest{padding-bottom:8px;border-bottom:2px solid #7c4dff}
.bar{display:flex;align-items:baseline;justify-content:space-between}nav a,nav b{margin-left:14px;font-weight:600;text-decoration:none}nav b{color:var(--dim)}
.step{margin-top:2px}.step a{text-decoration:none}.data td a{text-decoration:none;font-weight:600}
.list td a{text-decoration:none}.list td:first-child,.list td:nth-child(2),.list td:last-child{white-space:nowrap;width:1%}
.list tr.sel td{background:var(--sel);font-weight:600}.when small{display:inline;margin-left:6px;font-weight:400}
.shade{position:fixed;inset:0;background:rgba(0,0,0,.45);z-index:20}
.modal{position:fixed;top:3vh;left:50%;transform:translateX(-50%);width:min(1200px,96vw);max-height:94vh;display:flex;flex-direction:column;
background:var(--bg);border-radius:8px;box-shadow:0 10px 40px rgba(0,0,0,.4);z-index:21}
.mhead{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:6px 12px;border-bottom:1px solid var(--line)}
.mhead span{display:flex;align-items:center;gap:16px}.x{font-size:26px;line-height:1;text-decoration:none;color:var(--dim)}
.mbody{overflow-y:auto;padding:0 12px 12px}
details{border:1px solid var(--line);background:var(--box);margin:0 0 3px;padding:2px 7px}summary{cursor:pointer}details .wide{margin:4px 0}
pre{white-space:pre-wrap;word-break:break-all;font-size:11px;line-height:1.3;margin:4px 0}
.muted{color:var(--dim);margin:4px 0}.foot{font-size:12px;margin-top:8px}
/* reports saved as finished pages before 1.2.1 */
h3{font-size:13.5px;margin:8px 0 3px}table.kv th{width:150px}.tag{background:#fff3cd;color:#333;padding:1px 6px;border-radius:4px}
@media (prefers-color-scheme:dark){:root{--bg:#111417;--box:#1a1e23;--line:#343a42;--head:#29263f;--text:#e4e7eb;--dim:#a0a7b1;--link:#a99cff;--sel:#17324a}
.lv.low{background:#24496d;color:#dcebfa}.lv.quiet{background:#3a4048;color:#d5d9de}}
@media (max-width:600px){body{margin:0 6px 8px}.when small{display:block;margin:0}table.head th{width:22%}table.head td{width:28%}th,td{padding:3px 5px}}
"""

# Opens the report named in Home Assistant's address: once when the panel opens, and again whenever
# a link is followed while the panel is already open (the frame stays loaded then). For /notifications
# it shows Home Assistant's notifications, and takes that word off the address so a reload doesn't repeat it.
OPEN_LINKED = r"""(function(){try{
var w=window.parent;if(w===window)return;
var root=location.pathname.match(/^\/api\/hassio_ingress\/[A-Za-z0-9_-]+/);if(!root)return;
function go(always){
var n=w.location.pathname.match(/^(\/app\/[^\/]+)\/notifications$/);
if(n){var h=w.document.querySelector('home-assistant'),a=h&&h.shadowRoot.querySelector('home-assistant-main');
w.history.replaceState(w.history.state,'',n[1]);
if(a)a.dispatchEvent(new CustomEvent('hass-show-notifications',{bubbles:true,composed:true}));return}
var m=w.location.pathname.match(/^\/app\/[^\/]+(\/r\/[a-z0-9.:_-]+\.html|\/history|\/devices(?:\/[0-9-]{10})?|\/d\/[0-9-]{10}\/[0-9a-f.:]+)$/),t=m?m[1]:'';
if(!t||(!always&&window.name==='opened '+t))return;
window.name='opened '+t;
if(location.pathname!==root[0]+t)location.replace(root[0]+t)}
function moved(){setTimeout(function(){go(true)},0)}
w.addEventListener('location-changed',moved);
window.addEventListener('pagehide',function(){w.removeEventListener('location-changed',moved)});
go(false)}catch(e){}})();"""
CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-%s'; base-uri 'none'; form-action 'none'"
       % base64.b64encode(hashlib.sha256(OPEN_LINKED.encode()).digest()).decode())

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
            '<title>CrysLog</title><style>%s</style></head><body><main><div class="logo">%s</div>%s%s</main><script>%s</script></body></html>'
            % (CSS, LOGO, latest, body, OPEN_LINKED)).encode()


class Handler(BaseHTTPRequestHandler):
    server_version = 'CrysLog'
    sys_version = ''

    def log_message(self, fmt, *args):
        log('report server: %s %s' % (self.client_address[0], fmt % args))

    def send(self, code, body, ctype='text/html; charset=utf-8', extra=None):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Content-Security-Policy', CSP)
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
        names = newest_first()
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
            bl = report.report_blocks(name)
            data = pdf.blocks_to_pdf(bl, name[:-5]) if bl else pdf.html_to_pdf(report.body(name), title=name[:-5])
            self.send(200, data, 'application/pdf', {
                'Content-Disposition': 'attachment; filename="cryslog-report-%s.pdf"' % name[:-5]})
        elif re.match(r'^/devices(/[^/]+)?$', path):
            self.devices(path[9:], prefix)
        elif re.match(r'^(/pdf)?/d/[^/]+/[^/]+$', path):
            self.device(path, prefix)
        else:
            self.send(404, page('<p>Not found.</p>'))

    def rows(self, names, selected, prefix, base):
        out = []
        for n in names:
            m = report.meta(n)
            ts = m.get('ts') or report.name_time(n)
            href = '%s/%s/%s' % (prefix, base, escape(n))
            level, title, text = report.summary_of(n, m)
            out.append('<tr%s><td class="when"><a href="%s">%s</a><small>%s</small></td><td>%s</td><td><a href="%s"><b>%s</b></a> %s</td>'
                       '<td><a href="%s/pdf/%s.pdf" download>PDF</a></td></tr>' % (
                           ' class="sel"' if n == selected else '', href, time.strftime('%a %d %b', time.localtime(ts)),
                           time.strftime('%H:%M', time.localtime(ts)), report.badge(level) if level else '',
                           href, escape(title), escape(text), prefix, escape(n)))
        return '<table class="list"><tr><th>Date</th><th>Level</th><th>Report</th><th>PDF</th></tr>%s</table>' % ''.join(out)

    @staticmethod
    def nav(here, prefix):
        links = [('Latest', '/'), ('Devices', '/devices'), ('History', '/history')]
        return '<div class="bar"><h1>%s</h1><nav>%s</nav></div>' % (escape(here), ''.join(
            '<b>%s</b>' % t if t == here else '<a href="%s%s">%s</a>' % (prefix, p, t) for t, p in links))

    def devices(self, day, prefix):
        """Every device of a day, with links to the days before and after."""
        top = self.nav('Devices', prefix)
        if not int(load_options().get('activity_days', 30)):
            self.send(200, page(top + '<p>Device activity is off. Set Keep Device Activity to 1 day or more to use it.</p>'))
            return
        db = activity.connect()
        try:
            days = activity.days(db)
            if not days:
                self.send(200, page(top + '<p>Nothing yet. This page needs the DNS log of the gateway (Unbound or dnsmasq).</p>'))
                return
            day = day or days[0]
            if day not in days:
                self.send(404, page(top + '<p>No lookups are kept for this day.</p>'))
                return
            i = days.index(day)
            step = ''.join('<a href="%s/devices/%s">%s</a>' % (prefix, days[j], text) if 0 <= j < len(days) else '<span></span>'
                           for j, text in ((i + 1, '&lsaquo; Day before'), (i - 1, 'Day after &rsaquo;')))
            self.send(200, page('%s<div class="bar step">%s</div>%s' % (top, step, report.to_html(devices.day_blocks(db, day), prefix))))
        finally:
            db.close()

    def device(self, path, prefix):
        """What one device looked up on one day, as a page or as a PDF."""
        as_pdf = path.startswith('/pdf/')
        day, dev = path.split('/')[-2:]
        if as_pdf:
            dev = dev[:-4] if dev.endswith('.pdf') else ''
        if not devices.DAY_RE.match(day) or not devices.DEV_RE.match(dev):
            self.send(404, page('<p>Not found.</p>'))
            return
        db = activity.connect()
        try:
            bl = devices.device_blocks(db, day, dev, full=not as_pdf)
        except ValueError:  # a day such as 2026-02-31
            self.send(404, page('<p>Not found.</p>'))
            return
        finally:
            db.close()
        name = 'cryslog-device-%s-%s' % (dev.replace(':', '-'), day)
        if as_pdf:
            self.send(200, pdf.blocks_to_pdf(bl, name), 'application/pdf', {'Content-Disposition': 'attachment; filename="%s.pdf"' % name})
            return
        self.send(200, page('%s<div class="bar step"><a href="%s/devices/%s">&lsaquo; All devices</a><a href="%s/pdf/d/%s/%s.pdf" download>PDF</a></div>%s' % (
            self.nav('Devices', prefix), prefix, day, prefix, day, dev, report.to_html(bl, prefix))))

    @staticmethod
    def body_of(name, prefix):
        return report.body(name, prefix)

    def show(self, name, names, prefix):
        latest = ''
        if names:
            latest = ('<div class="latest">%s%s</div>' % (self.nav('Latest', prefix), self.rows(names[:LATEST_ROWS], name, prefix, 'r')))
        body = self.body_of(name, prefix) if name else self.nav('Latest', prefix) + '<p>No reports yet. One is written with each notification and each daily summary.</p>'
        self.send(200, page(body, latest))

    def history(self, name, names, prefix):
        top = self.nav('History', prefix) + '<p class="muted">%d report(s), kept for the number of days set in the add-on options.</p>' % len(names)
        body = top + '%s' % self.rows(names, name, prefix, 'h')
        if name:
            m = report.meta(name)
            body += ('<a class="shade" href="%s/history" aria-label="Close"></a><div class="modal" role="dialog">'
                     '<div class="mhead"><b>%s</b><span><a href="%s/pdf/%s.pdf" download>Download PDF</a>'
                     '<a class="x" href="%s/history" aria-label="Close">&times;</a></span></div>'
                     '<div class="mbody"><div class="logo">%s</div>%s</div></div>' % (
                         prefix, escape(report.summary_of(name, m)[1]), prefix, escape(name), prefix, LOGO, self.body_of(name, prefix)))
        self.send(200, page(body))


def newest_first():
    """Today's report keeps its name while it grows, so the order goes by when each was last written."""
    return sorted(report.list_reports(), key=lambda n: report.meta(n).get('ts') or report.name_time(n), reverse=True)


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
