"""Builds the detail reports: more than the notification, less than the raw log.

A report is saved under /data/reports as data (JSON): the alerts, the device facts and the raw
log lines as they were when it was made. The page is rendered when it is opened, so every report
always uses the current layout and the current descriptions. The report server wraps it in a page. Each device gets a section with its name, MAC, the alert groups (what the rule means,
which domains, which other ends, when), nearby DoH/DoT hits from the same device, and the
matching raw log lines starting at the first relevant entry.
"""
import gzip
import json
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


def raw_excerpt(path, off, dev, sid, limit=RAW_LINES):
    """Raw lines for this device and rule, starting at the first relevant entry.

    Only the first `limit` matching lines are taken (one per alert in the report), so alerts
    that came after the report was made are not included."""
    limit = max(1, min(limit, RAW_LINES))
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
                if len(out) >= limit:
                    break
        return p, out
    return path, out


def _hit_rows(ges, notes, trackers):
    """Hits grouped by name, other end and port, so each fact appears once."""
    groups = {}
    for e in ges:
        names = [p for p in (e.get('q') or '').split(', ') if p] or ['']
        for q in names:
            host, _, rr = q.partition(' (')
            key = (host, str(e.get('other', '')), str(e.get('port') or ''),
                   ' / '.join(x for x in (e.get('proto', ''), e.get('app', '')) if x))
            g = groups.setdefault(key, {'n': 0, 'first': e['ts'], 'last': e['ts'], 'types': []})
            g['n'] += 1
            g['last'] = e['ts']
            rr = rr.rstrip(')')
            if rr and rr not in g['types']:
                g['types'].append(rr)
    rows = []
    for (host, other, port, proto), g in groups.items():
        desc = '; '.join(d.rstrip('.') for d in lookup.describe_domain(host, notes, trackers)) if host else ''
        rows.append({'host': host, 'types': ', '.join(g['types']), 'desc': desc, 'other': other, 'port': port,
                     'proto': proto, 'n': g['n'], 'first': g['first'], 'last': g['last']})
    rows.sort(key=lambda r: (r['desc'] == '', r['desc'], r['host'], r['first']))
    return rows


def _when(a, b):
    return _t(a) if int(a) == int(b) else '%s to %s' % (_t(a), time.strftime('%H:%M:%S', time.localtime(b)))


def device_block(dev, evs, st, opts, notes, trackers, raws=None):
    h = []
    lease = st.get('leases', {}).get(dev, {})
    mac = lease.get('mac', '')
    label = notes.get('devices', {}).get(mac) if mac else None
    name = lease.get('name') or ''
    h.append('<section id="dev-%s"><h2>Source Device</h2>' % escape(dev))
    h.append('<table class="kv">')
    h.append('<tr><th>Address</th><td>%s</td></tr>' % escape(dev))
    if label:
        h.append('<tr><th>Your note</th><td>%s</td></tr>' % escape(label))
    h.append('<tr><th>DHCP name</th><td>%s</td></tr>' % escape(name or 'not seen in DHCP logs'))
    if mac:
        h.append('<tr><th>MAC</th><td>%s%s</td></tr>' % (escape(mac), ' <span class="tag">randomized / private address, '
                 'likely a phone, tablet or laptop; may be a guest</span>' if lookup.is_random_mac(mac) else ''))
        h.append('<tr><th>Lease seen</th><td>%s to %s</td></tr>' % (_t(lease.get('first', 0)), _t(lease.get('last', 0))))
    h.append('<tr><th>Alerts</th><td>%d</td></tr></table>' % len(evs))

    groups = {}
    for e in evs:
        groups.setdefault(e['sid'], []).append(e)
    for sid, ges in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        g0 = ges[0]
        h.append('<h2>Detection Data</h2><table class="kv">')
        h.append('<tr><th>Signature</th><td><b>%s</b> (%d hit%s)</td></tr>' % (escape(g0['sig']), len(ges), '' if len(ges) == 1 else 's'))
        h.append('<tr><th>Rule</th><td>sid %s, severity %s%s</td></tr>' % (
            escape(sid), escape(str(g0.get('sev'))), (', category ' + escape(g0['cat'])) if g0.get('cat') else ''))
        for text in lookup.explain_signature(g0['sig'], sid, notes):
            h.append('<tr><th>Meaning</th><td>%s</td></tr>' % escape(text))
        meta = g0.get('meta') or {}
        for k in ('signature_severity', 'confidence', 'attack_target', 'malware_family', 'former_category', 'created_at', 'updated_at'):
            if meta.get(k):
                h.append('<tr><th>%s</th><td>%s</td></tr>' % (escape(k.replace('_', ' ').capitalize()), escape(', '.join(map(str, meta[k])))))
        h.append('<tr><th>When</th><td>%s</td></tr></table>' % _when(ges[0]['ts'], ges[-1]['ts']))

        rows = _hit_rows(ges, notes, trackers)
        shown = rows[:HITS_PER_GROUP]
        same = {k: len({r[k] for r in shown}) == 1 for k in ('other', 'port', 'proto')}
        day = len({time.strftime('%Y%m%d', time.localtime(r['first'])) for r in shown}) == 1
        cols = [('Name', None), ('What it is', None), ('Count', None), ('Time' if day else 'When', None)]
        cols += [(t, k) for t, k in (('Other end', 'other'), ('Port', 'port'), ('Protocol', 'proto')) if not same[k]]
        common = ', '.join(x for x in (
            ('to ' + shown[0]['other']) if same['other'] and shown[0]['other'] else '',
            ('port ' + shown[0]['port']) if same['port'] and shown[0]['port'] else '',
            shown[0]['proto'] if same['proto'] and shown[0]['proto'] else '') if x)
        h.append('<h3>Hits</h3>')
        if common or day:
            h.append('<p class="muted">All hits%s%s.</p>' % ((' ' + escape(common)) if common else '',
                     (' on ' + time.strftime('%a %Y-%m-%d', time.localtime(shown[0]['first']))) if day else ''))
        h.append('<table class="hits"><tr>%s</tr>' % ''.join('<th>%s</th>' % t for t, k in cols))
        fmt = (lambda a, b: time.strftime('%H:%M:%S', time.localtime(a)) + (
            '' if int(a) == int(b) else time.strftime(' to %H:%M:%S', time.localtime(b)))) if day else _when
        i = 0
        while i < len(shown):
            j = i
            while j + 1 < len(shown) and shown[j + 1]['desc'] == shown[i]['desc'] and shown[i]['desc']:
                j += 1
            for k in range(i, j + 1):
                r = shown[k]
                cells = ['<td>%s%s</td>' % (escape(r['host']), (' <span class="muted">(%s)</span>' % escape(r['types'])) if r['types'] else '')]
                if k == i:
                    text = escape(r['desc']) if r['desc'] else '<i>unknown, not in your notes or the tracker list</i>'
                    cells.append('<td rowspan="%d">%s</td>' % (j - i + 1, text))
                cells.append('<td>%d</td><td>%s</td>' % (r['n'], fmt(r['first'], r['last'])))
                cells += ['<td>%s</td>' % escape(r[key]) for t, key in cols[4:]]
                h.append('<tr>%s</tr>' % ''.join(cells))
            i = j + 1
        h.append('</table>')
        if len(rows) > HITS_PER_GROUP:
            h.append('<p class="muted">%d more rows not shown.</p>' % (len(rows) - HITS_PER_GROUP))

        if raws is not None and '%s|%s' % (dev, sid) in raws:
            path, raw = raws['%s|%s' % (dev, sid)]
        else:
            path, raw = raw_excerpt(g0['file'], g0['off'], dev, sid, len(ges))
        raw = raw[:len(ges)]
        h.append('<h2>Raw Logs</h2>')
        h.append('<p class="muted">%d line%s, one per alert above%s, from the first relevant entry in %s.</p>' % (
            len(raw), '' if len(raw) == 1 else 's', '' if len(raw) == len(ges) else
            ' (%d of %d still in the log)' % (len(raw), len(ges)) if len(ges) <= RAW_LINES else ' (first %d)' % RAW_LINES,
            escape(path)))
        h.append('<details><summary>Show raw log lines</summary><pre>%s</pre></details>' % (
            escape('\n'.join(raw)) or 'The log file is no longer available.'))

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


def _detect_part(detect):
    if not detect:
        return ''
    kinds = sorted({d.get('label') or d.get('kind', '').upper() for d in detect})
    n = len(detect)
    return '%d %s connection%s from %d device%s' % (n, '/'.join(kinds), '' if n == 1 else 's',
                                                     len({d.get('src') for d in detect}), '' if len({d.get('src') for d in detect}) == 1 else 's')


def label_for(kind, evs, st, detect=None):
    devs = sorted({e['dev'] for e in evs})
    n = len(evs)
    if kind.startswith('summary') and not evs:
        return ('Weekly' if kind == 'summary-weekly' else 'Daily') + ' summary: no alerts' + ('; ' + _detect_part(detect) if detect else ', nothing detected')
    what = '%d alert%s' % (n, '' if n == 1 else 's')
    if len(devs) == 1:
        nm = st.get('leases', {}).get(devs[0], {}).get('name')
        who = devs[0] + (' (%s)' % nm if nm else '')
    else:
        who = '%d devices' % len(devs)
    head = {'summary': 'Daily summary', 'summary-weekly': 'Weekly summary', 'earlier': 'Found in earlier logs'}.get(kind, 'Device alert')
    return head + ': %s from %s' % (what, who) + ('; ' + _detect_part(detect) if kind.startswith('summary') and detect else '')


def snapshot(kind, title, evs, st, opts, now, detect_all=None):
    """Everything a report needs, frozen at the time it is made. detect_all (summaries only) is every
    DoH/DoT connection since the last summary, shown in its own section."""
    evs = sorted(evs, key=lambda e: e['ts'])
    detect_all = sorted(detect_all or [], key=lambda d: d.get('ts', 0))
    devs = sorted({e['dev'] for e in evs} | {d.get('src') for d in detect_all})
    ctx = int(opts.get('context_minutes', 15)) * 60
    raws = {}
    for e in evs:
        key = '%s|%s' % (e['dev'], e['sid'])
        if key not in raws:
            n = sum(1 for x in evs if x['dev'] == e['dev'] and x['sid'] == e['sid'])
            raws[key] = list(raw_excerpt(e['file'], e['off'], e['dev'], e['sid'], n))
    detect = []
    if evs:
        lo, hi = evs[0]['ts'] - ctx, evs[-1]['ts'] + ctx
        detect = [d for d in st.get('detect_events', []) if d.get('src') in devs and lo <= d.get('ts', 0) <= hi]
    return {'title': title, 'now': now, 'events': evs,
            'leases': {d: st.get('leases', {}).get(d, {}) for d in devs},
            'detect_events': detect, 'detect_all': detect_all, 'context_minutes': ctx // 60, 'raws': raws}


def detect_section(detect, leases):
    """All DoH/DoT connections since the last summary, one row per device and type."""
    groups = {}
    for d in detect:
        groups.setdefault((d.get('src', ''), d.get('label') or d.get('kind', '').upper()), []).append(d)
    h = ['<section><h2>Encrypted DNS (DoH/DoT) since the last summary</h2>',
         '<p class="muted">%d connection%s from %d device%s. Logged only, not blocked.</p>' % (
             len(detect), '' if len(detect) == 1 else 's', len({k[0] for k in groups}), '' if len({k[0] for k in groups}) == 1 else 's'),
         '<table class="hits"><tr><th>Device</th><th>Type</th><th>Connections</th><th>Servers</th><th>First</th><th>Last</th></tr>']
    for (src, lab), ds in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        nm = leases.get(src, {}).get('name')
        servers = sorted({x.get('dst', '') for x in ds})
        h.append('<tr><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            escape(src + (' (%s)' % nm if nm else '')), escape(lab), len(ds), escape(', '.join(servers)),
            _t(ds[0]['ts']), _t(ds[-1]['ts'])))
    h.append('</table></section>')
    return '\n'.join(h)


def render_data(d):
    notes = lookup.load_notes()
    trackers = lookup.load_trackers()
    st = {'leases': d.get('leases', {}), 'detect_events': d.get('detect_events', [])}
    opts = {'context_minutes': d.get('context_minutes', 15)}
    raws = {k: tuple(v) for k, v in (d.get('raws') or {}).items()}
    devs = {}
    for e in d.get('events', []):
        devs.setdefault(e['dev'], []).append(e)
    h = []
    for dev, v in sorted(devs.items(), key=lambda kv: -len(kv[1])):
        h.append(device_block(dev, v, st, opts, notes, trackers, raws))
    if d.get('detect_all'):
        h.append(detect_section(d['detect_all'], st['leases']))
    elif 'detect_all' in d and not devs:
        h.append('<section><h2>Nothing detected</h2><p>No IDS alerts and no DoH/DoT connections since the last summary.</p></section>')
    h.append('<p class="muted foot">%s. Generated %s. Tracker list: %s.</p>' % (
        escape(d.get('title', '')), _t(d.get('now', 0)), '%d domains, Disconnect tracking protection list, CC BY-NC-SA 4.0' % len(trackers)
        if trackers else 'not loaded'))
    return '\n'.join(h)


def render(title, evs, st, opts, now):
    return render_data(snapshot('', title, evs, st, opts, now))


def _write_json(path, obj):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def save(kind, title, evs, st, opts, now, detect_all=None):
    os.makedirs(REPORTS, exist_ok=True)
    name = safe_name(kind, now)
    lk = kind if kind in ('summary', 'earlier') else 'device'
    if kind == 'summary' and title.startswith('Weekly'):
        lk = 'summary-weekly'
    meta = {'label': label_for(lk, evs, st, detect_all), 'ts': now,
            'alerts': len(evs), 'devices': sorted({e['dev'] for e in evs}),
            'data': snapshot(kind, title, evs, st, opts, now, detect_all)}
    _write_json(os.path.join(REPORTS, name[:-5] + '.json'), meta)
    return name


def meta(name):
    try:
        with open(os.path.join(REPORTS, name[:-5] + '.json')) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def body(name):
    """The report's HTML, rendered now from its data (reports from before 1.2.1 may be plain HTML)."""
    d = meta(name).get('data')
    if d:
        return render_data(d)
    with open(os.path.join(REPORTS, name), encoding='utf-8') as f:
        return f.read()


def _name_time(name):
    try:
        return time.mktime(time.strptime(name[:15], '%Y%m%d-%H%M%S'))
    except ValueError:
        return 0


def migrate(st, opts):
    """Turn reports saved as finished HTML into data reports, when their alerts are still known."""
    done = []
    for name in list_reports():
        html = os.path.join(REPORTS, name)
        m = meta(name)
        if m.get('data') or not os.path.exists(html):
            continue
        ts = m.get('ts') or _name_time(name)
        kind = name[16:-5]
        evs = [e for e in st.get('events', []) if ts - 86400 <= e.get('ts', 0) <= ts + 1]
        if kind.startswith('device-'):
            evs = [e for e in evs if e.get('dev') == kind[7:]]
        if not evs:
            continue
        title = ('Alerts for device %s' % kind[7:]) if kind.startswith('device-') else 'Daily summary'
        m.update({'label': m.get('label') or label_for('summary' if kind == 'summary' else 'device', evs, st),
                  'ts': ts, 'alerts': len(evs), 'devices': sorted({e['dev'] for e in evs}),
                  'data': snapshot(kind, title, evs, st, opts, ts)})
        _write_json(html[:-5] + '.json', m)
        os.remove(html)
        done.append(name)
    return done


def list_reports():
    """Report names (<time>-<kind>.html), newest first, whether saved as data or as old HTML."""
    try:
        files = os.listdir(REPORTS)
    except OSError:
        return []
    names = set(n for n in files if NAME_RE.match(n))
    names |= set(n[:-5] + '.html' for n in files if n.endswith('.json') and NAME_RE.match(n[:-5] + '.html'))
    return sorted(names, reverse=True)


def prune(days, now):
    cutoff = now - days * 86400
    for n in list_reports():
        ts = meta(n).get('ts') or _name_time(n)
        if ts and ts < cutoff:
            for p in (os.path.join(REPORTS, n), os.path.join(REPORTS, n[:-5] + '.json')):
                try:
                    os.remove(p)
                except OSError:
                    pass
