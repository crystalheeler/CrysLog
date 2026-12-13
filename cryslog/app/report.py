"""Builds the detail reports: more than the notification, less than the raw log.

A report is a static HTML fragment saved under /data/reports. The report server wraps it in
a page. Each device gets a section with its name, MAC, the alert groups (what the rule means,
which domains, which other ends, when), nearby DoH/DoT hits from the same device, and the
matching raw log lines starting at the first relevant entry.
"""
import gzip
import os
import re
import time
from html import escape

import lookup
from common import REPORTS

RAW_LINES = 40
RAW_SCAN = 8 << 20
HITS_PER_GROUP = 50
NAME_RE = re.compile(r'^[0-9]{8}-[0-9]{6}-[a-z0-9.:_-]{1,80}\.html$')


def _t(ts):
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))


def safe_name(kind, now):
    kind = re.sub(r'[^a-z0-9.:_-]', '_', kind.lower())[:60]
    return time.strftime('%Y%m%d-%H%M%S', time.localtime(now)) + '-' + kind + '.html'


def raw_excerpt(path, off, dev, sid):
    """Raw lines for this device and rule, starting at the first relevant entry."""
    needle_sid = '"signature_id":%s,' % sid
    needle_dev = '"%s"' % dev
    out = []
    candidates = [path, path + '.gz']
    for p in candidates:
        if not os.path.exists(p):
            continue
        opener = gzip.open if p.endswith('.gz') else open
        try:
            with opener(p, 'rb') as f:
                f.seek(off)
                data = f.read(RAW_SCAN)
        except OSError:
            continue
        for raw in data.split(b'\n'):
            line = raw.decode('utf-8', 'replace')
            if needle_sid in line and needle_dev in line:
                out.append(line[:2000])
                if len(out) >= RAW_LINES:
                    break
        return p, out
    return path, out


def device_block(dev, evs, st, opts, notes, trackers):
    h = []
    lease = st.get('leases', {}).get(dev, {})
    mac = lease.get('mac', '')
    label = notes.get('devices', {}).get(mac) if mac else None
    name = lease.get('name') or ''
    title = dev + (' - ' + name if name else '') + (' - ' + label if label else '')
    h.append('<section id="dev-%s"><h2>Device %s</h2>' % (escape(dev), escape(title)))
    h.append('<table class="kv">')
    h.append('<tr><th>Address</th><td>%s</td></tr>' % escape(dev))
    h.append('<tr><th>DHCP name</th><td>%s</td></tr>' % escape(name or 'not seen in DHCP logs'))
    if mac:
        h.append('<tr><th>MAC</th><td>%s%s</td></tr>' % (escape(mac), ' <span class="tag">randomized / private address, '
                 'likely a phone, tablet or laptop; may be a guest</span>' if lookup.is_random_mac(mac) else ''))
        h.append('<tr><th>Lease seen</th><td>%s to %s</td></tr>' % (_t(lease.get('first', 0)), _t(lease.get('last', 0))))
    if label:
        h.append('<tr><th>Your note</th><td>%s</td></tr>' % escape(label))
    h.append('<tr><th>Alerts</th><td>%d, %s to %s</td></tr></table>' % (len(evs), _t(evs[0]['ts']), _t(evs[-1]['ts'])))

    groups = {}
    for e in evs:
        groups.setdefault(e['sid'], []).append(e)
    for sid, ges in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        g0 = ges[0]
        h.append('<h3>%dx %s</h3>' % (len(ges), escape(g0['sig'])))
        h.append('<table class="kv">')
        h.append('<tr><th>Rule</th><td>sid %s, severity %s%s</td></tr>' % (
            escape(sid), escape(str(g0.get('sev'))), (', category ' + escape(g0['cat'])) if g0.get('cat') else ''))
        for text in lookup.explain_signature(g0['sig'], sid, notes):
            h.append('<tr><th>Meaning</th><td>%s</td></tr>' % escape(text))
        meta = g0.get('meta') or {}
        for k in ('signature_severity', 'confidence', 'attack_target', 'malware_family', 'former_category', 'created_at', 'updated_at'):
            if meta.get(k):
                h.append('<tr><th>%s</th><td>%s</td></tr>' % (escape(k.replace('_', ' ')), escape(', '.join(map(str, meta[k])))))
        h.append('<tr><th>When</th><td>%s to %s</td></tr></table>' % (_t(ges[0]['ts']), _t(ges[-1]['ts'])))

        names = {}
        for e in ges:
            for part in (e.get('q') or '').split(', '):
                if part:
                    names.setdefault(part.split(' (')[0], 0)
                    names[part.split(' (')[0]] += 1
        if names:
            # names with the same description (e.g. subdomains of one company) share one line
            byd = {}
            for n, c in sorted(names.items(), key=lambda kv: -kv[1]):
                desc = tuple(d.rstrip('.') for d in lookup.describe_domain(n, notes, trackers))
                byd.setdefault(desc or ('', n), []).append((n, c))
            h.append('<h4>Names looked up or contacted</h4><ul>')
            for desc, items in byd.items():
                who = ', '.join('<b>%s</b> (%dx)' % (escape(n), c) for n, c in items)
                text = escape('; '.join(desc)) if desc[0] else '<i>unknown, not in your notes or the tracker list</i>'
                h.append('<li>%s - %s</li>' % (who, text))
            h.append('</ul>')

        h.append('<h4>Hits</h4><table class="hits"><tr><th>Time</th><th>Other end</th><th>Port</th><th>Protocol</th><th>Name</th></tr>')
        for e in ges[:HITS_PER_GROUP]:
            h.append('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
                _t(e['ts']), escape(str(e.get('other', ''))), escape(str(e.get('port') or '')),
                escape(' / '.join(x for x in (e.get('proto', ''), e.get('app', '')) if x)), escape(e.get('q') or '')))
        h.append('</table>')
        if len(ges) > HITS_PER_GROUP:
            h.append('<p class="muted">%d more hits not shown.</p>' % (len(ges) - HITS_PER_GROUP))

        path, raw = raw_excerpt(g0['file'], g0['off'], dev, sid)
        h.append('<details><summary>Raw log lines (%d, from the first relevant entry in %s)</summary><pre>%s</pre></details>' % (
            len(raw), escape(path), escape('\n'.join(raw)) or 'The log file is no longer available.'))

    ctx = int(opts.get('context_minutes', 15)) * 60
    lo, hi = evs[0]['ts'] - ctx, evs[-1]['ts'] + ctx
    near = [d for d in st.get('detect_events', []) if d.get('src') == dev and lo <= d.get('ts', 0) <= hi]
    if near:
        h.append('<h3>Encrypted DNS from this device within %d minutes</h3><table class="hits">'
                 '<tr><th>Time</th><th>Type</th><th>Server</th></tr>' % (ctx // 60))
        for d in near[:HITS_PER_GROUP]:
            h.append('<tr><td>%s</td><td>%s</td><td>%s</td></tr>' % (_t(d['ts']), escape(d.get('label', '')), escape(d.get('dst', ''))))
        h.append('</table>')
    h.append('</section>')
    return '\n'.join(h)


def render(title, evs, st, opts, now):
    notes = lookup.load_notes()
    trackers = lookup.load_trackers()
    evs = sorted(evs, key=lambda e: e['ts'])
    devs = {}
    for e in evs:
        devs.setdefault(e['dev'], []).append(e)
    h = ['<h1>%s</h1>' % escape(title),
         '<p class="muted">Generated %s. %d alert(s) from %d device(s). Tracker list: %s.</p>' % (
             _t(now), len(evs), len(devs), '%d domains, Disconnect tracking protection list, CC BY-NC-SA 4.0' % len(trackers)
             if trackers else 'not loaded')]
    if len(devs) > 1:
        h.append('<ul>' + ''.join('<li><a href="#dev-%s">%s</a> (%d)</li>' % (escape(d), escape(d), len(v))
                                  for d, v in sorted(devs.items(), key=lambda kv: -len(kv[1]))) + '</ul>')
    for d, v in sorted(devs.items(), key=lambda kv: -len(kv[1])):
        h.append(device_block(d, v, st, opts, notes, trackers))
    return '\n'.join(h)


def save(kind, title, evs, st, opts, now):
    os.makedirs(REPORTS, exist_ok=True)
    name = safe_name(kind, now)
    tmp = os.path.join(REPORTS, name + '.tmp')
    with open(tmp, 'w') as f:
        f.write(render(title, evs, st, opts, now))
    os.replace(tmp, os.path.join(REPORTS, name))
    return name


def list_reports():
    try:
        return sorted((n for n in os.listdir(REPORTS) if NAME_RE.match(n)), reverse=True)
    except OSError:
        return []


def prune(days, now):
    cutoff = now - days * 86400
    for n in list_reports():
        p = os.path.join(REPORTS, n)
        try:
            if os.path.getmtime(p) < cutoff:
                os.remove(p)
        except OSError:
            pass
