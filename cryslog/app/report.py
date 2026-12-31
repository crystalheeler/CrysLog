"""Builds the detail reports: more than the notification, less than the raw log.

A report is saved under /data/reports as data (JSON): the alerts, the device facts and the raw
log lines as they were when it was made. The page is rendered when it is opened, so every report
always uses the current layout and descriptions. blocks() turns the data into headings, tables and
raw log text; the page (to_html) and the PDF (pdf.py) are both drawn from those blocks.
"""
import gzip
import json
import os
import re
import time
from html import escape

import apps
import lookup
from common import REPORTS

RAW_LINES = 40
RAW_SCAN = 8 << 20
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


def _span(a, b, day_only):
    """Short time or time range; the weekday is left out when the whole report is one day."""
    f = '%H:%M' if day_only else '%a %H:%M'
    x, y = time.strftime(f, time.localtime(a)), time.strftime(f, time.localtime(b))
    if x == y:
        return x
    if time.localtime(a)[:3] == time.localtime(b)[:3]:
        y = time.strftime('%H:%M', time.localtime(b))
    return '%s to %s' % (x, y)


def _hosts(e):
    return [q.partition(' (')[0] for q in (e.get('q') or '').split(', ') if q]


def items(evs):
    """Alerts grouped into things that happened: same rule and same address (or site), all devices together.
    The most serious come first, then the most frequent."""
    out = {}
    for e in evs:
        hosts = _hosts(e)
        key = (e['sid'], apps.base(hosts[0]) if hosts else e.get('other', ''))
        g = out.setdefault(key, {'sid': e['sid'], 'sig': e['sig'], 'sev': e.get('sev'), 'evs': [], 'hosts': [], 'devs': [],
                                 'others': [], 'sites': [], 'near': []})
        g['evs'].append(e)
        for k, vals in (('hosts', hosts), ('devs', [e['dev']]), ('others', [e.get('other', '')]),
                        ('sites', [e.get('site')]), ('near', e.get('near') or [])):
            for v in vals:
                if v and v not in g[k]:
                    g[k].append(v)
    return sorted(out.values(), key=lambda g: (g['sev'] or 9, -len(g['evs']), g['evs'][0]['ts']))


def worst(evs):
    sev = min([e.get('sev') or 9 for e in evs], default=None)
    return lookup.level(sev) if sev is not None else 'Quiet'


def _where(g, notes, trackers):
    """(main text, detail) for the address or site of an item."""
    e = g['evs'][0]
    port = 'port %s' % e['port'] if e.get('port') else ''
    if g['hosts']:
        main = g['hosts'][0] if len(g['hosts']) == 1 else '%s (%d names)' % (apps.base(g['hosts'][0]), len(g['hosts']))
        desc = []
        for h in g['hosts']:
            desc += [d.rstrip('.') for d in lookup.describe_domain(h, notes, trackers) if d.rstrip('.') not in desc]
        more = [', '.join(g['hosts'][:8]) + (' and %d more' % (len(g['hosts']) - 8) if len(g['hosts']) > 8 else '')] if len(g['hosts']) > 1 else []
        return main, '; '.join(more + desc)
    sub = [port] if port else []
    if g['sites']:
        main = ', '.join(g['sites'][:3])
        sub.insert(0, ', '.join(g['others']))
        for h in g['sites']:
            sub += [d.rstrip('.') for d in lookup.describe_domain(h, notes, trackers) if d.rstrip('.') not in sub]
    else:
        main = ', '.join(g['others']) or 'unknown'
        if g['near']:
            sub.append('not confirmed, looked up just before: ' + ', '.join(g['near'][:3]))
    if any(x.get('init') == 'in' for x in g['evs']):
        sub.append('started from the outside')
    return main, '; '.join(sub)


def app_or_site(host):
    """For notifications: 'app: YouTube', 'service: Akamai' for things no person opens, or 'site: example.com'."""
    app, cat = apps.shared().find(host)
    if not app:
        return 'site: ' + apps.base(host)
    return ('service: ' if cat in apps.BACKGROUND else 'app: ') + app


def _apps(g):
    """The apps or services behind an item. Names that were only looked up just before are marked as a guess."""
    known, sure = apps.shared(), g['hosts'] or g['sites']
    out = {}
    for h in sure or g['near']:
        app, cat = known.find(h)
        if sure or cat not in apps.BACKGROUND:
            out.setdefault(app or apps.base(h), cat)
    if not out:
        return 'unknown'
    if not sure:
        return {'t': 'maybe ' + ' or '.join(list(out)[:3]), 'sub': 'looked up just before'}
    return {'list': [{'t': t, 'sub': c} for t, c in list(out.items())[:4]]}


def _who(dev, leases, notes, ts):
    return {'t': dev, 'sub': lookup.device_name(dev, leases, notes) or 'no name', 'href': '/d/%s/%s' % (time.strftime('%Y-%m-%d', time.localtime(ts)), dev)}


def _mac(dev, leases):
    mac = (leases.get(dev) or {}).get('mac', '')
    return {'t': mac or 'unknown', 'sub': ('private' if lookup.is_random_mac(mac) else 'fixed') if mac else '-'}


def _last_seen(evs):
    """{device: time of its newest alert}, in the order the devices first appear."""
    out = {}
    for e in evs:
        out[e['dev']] = max(e['ts'], out.get(e['dev'], 0))
    return out


def _rule_rows(evs, leases, notes):
    rules = {}
    for e in sorted(evs, key=lambda e: e.get('sev') or 9):
        rules.setdefault(e['sid'], []).append(e)
    rows = []
    for sid, es in rules.items():
        e, m = es[0], es[0].get('meta') or {}
        get = lambda k: ', '.join(map(str, m.get(k) or [])).replace('_', '-')  # noqa: E731
        extra = ['%s: %s' % (t, get(k)) for k, t in (('malware_family', 'Family'), ('attack_target', 'Target')) if get(k) not in ('', 'Any')]
        rows.append([{'level': lookup.level(e.get('sev'))}, {'t': e['sig'], 'sub': '; '.join([e.get('cat') or ''] + extra).strip('; ')},
                     {'list': [_who(d, leases, notes, ts) for d, ts in _last_seen(es).items()]},
                     ' '.join(lookup.explain_signature(e['sig'], sid, notes)) or 'No explanation available.',
                     get('confidence') or (get('confidence_level') + '%' if get('confidence_level') else '-')])
    return rows


def _detect_rows(detect, leases, notes, one_day):
    groups = {}
    for d in detect:
        groups.setdefault((d.get('src', ''), d.get('label') or d.get('kind', '').upper()), []).append(d)
    rows = []
    for (src, lab), ds in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        servers = sorted({x.get('dst', '') for x in ds})
        rows.append([src, lookup.device_name(src, leases, notes) or 'no name', lab, str(len(ds)),
                     ', '.join(servers[:6]) + (' and %d more' % (len(servers) - 6) if len(servers) > 6 else ''),
                     _span(ds[0]['ts'], ds[-1]['ts'], one_day)])
    return rows


KIND_TITLES = {'summary': 'Daily summary', 'summary-weekly': 'Weekly summary', 'earlier': 'Found in earlier logs',
               'day': 'Alerts today', 'alerts': 'Alerts', 'high': 'High severity alert'}
# These cover many devices, so their encrypted DNS table is folded away until it is opened.
FOLDED = {t for k, t in KIND_TITLES.items() if k != 'high'}


def blocks(d):
    """The report as a list of plain blocks. The page and the PDF are both drawn from these."""
    notes, trackers = lookup.load_notes(), lookup.load_trackers()
    leases, evs = d.get('leases', {}), d.get('events', [])
    every = d.get('detect_all') or []
    near = [] if every else d.get('detect_events') or []
    times = [e['ts'] for e in evs] + [x['ts'] for x in every]
    since, until = d.get('since') or min(times, default=d.get('now', 0)), d.get('now', 0)
    one_day = len({time.localtime(t)[:3] for t in times}) <= 1
    title = d.get('heading') or d.get('title', '').split(': ')[0] or 'Report'
    n_dev, blocked = len({e['dev'] for e in evs}), sum(1 for e in evs if e.get('act') == 'blocked')
    out = [('head', title, [
        ('Generated', _t(d.get('now', 0))), ('Covers', '%s to %s' % (time.strftime('%a %d %b %H:%M', time.localtime(since)),
                                                                     time.strftime('%a %d %b %H:%M', time.localtime(until)))),
        ('Highest level', {'level': worst(evs)}), ('Alerts', '%d from %d device%s' % (len(evs), n_dev, '' if n_dev == 1 else 's') if evs else 'none'),
        ('Encrypted DNS', '%d connection%s' % (len(every or near), '' if len(every or near) == 1 else 's') if every or near else 'none'),
        ('Blocked', '%d of these alerts' % blocked if blocked else 'nothing, alerts are only logged')])]
    if evs:
        rows = []
        for g in items(evs):
            main, sub = _where(g, notes, trackers)
            who = [_who(x, leases, notes, ts) for x, ts in _last_seen(g['evs']).items()]
            rows.append([{'level': lookup.level(g['sev'])}, lookup.short_signature(g['sig'], 60), {'list': who},
                         {'list': [_mac(x, leases) for x in g['devs']]}, {'t': main, 'sub': sub}, _apps(g),
                         str(len(g['evs'])), _span(g['evs'][0]['ts'], g['evs'][-1]['ts'], one_day)])
        out += [('h', 'What happened'), ('table', [('Level', 8), ('Alert', 15), ('Device', 14), ('MAC', 15), ('Where to', 21), ('App or service', 12),
                                                   ('Hits', 5), ('Time', 10)], rows),
                ('h', 'Rules'), ('table', [('Level', 8), ('Rule', 34), ('Device', 14), ('Meaning', 36), ('Sure', 8)], _rule_rows(evs, leases, notes))]
    if every or near:
        out += [('h', 'Encrypted DNS' if every else 'Encrypted DNS close to the alerts'),
                ('fold' if title in FOLDED else 'table', [('Device', 13), ('Name', 21), ('Type', 7), ('Count', 7), ('Servers', 34), ('Time', 18)],
                 _detect_rows(every or near, leases, notes, one_day), _detect_part(every or near))]
    if not evs and not every:
        out.append(('note', 'Nothing detected: no alerts and no encrypted DNS connections.'))
    if evs:
        raw = []
        for g in items(evs):
            for dev in g['devs']:
                key = '%s|%s' % (dev, g['sid'])
                path, lines = (d.get('raws') or {}).get(key) or ('', [])
                if key not in [r[0] for r in raw]:
                    raw.append((key, '%s, rule %s, from %s' % (dev, g['sid'], path) if path else '%s, rule %s' % (dev, g['sid']),
                                '\n'.join(lines) or 'The log file is no longer available.'))
        out += [('h', 'Raw log')] + [('raw', cap, text) for _k, cap, text in raw]
    out.append(('foot', 'Tracker list: %s.' % ('%d domains, Disconnect tracking protection list, CC BY-NC-SA 4.0' % len(trackers)
                                              if trackers else 'not loaded') + ' ' + apps.CREDIT))
    return out


def badge(level):
    return '<span class="lv %s">%s</span>' % (level.lower(), level)


def _cell(c, prefix=''):
    if isinstance(c, str):
        return escape(c)
    if 'level' in c:
        return badge(c['level'])
    if 'list' in c:
        return ''.join('<div>%s</div>' % _cell(x, prefix) for x in c['list'])
    text = '<a href="%s">%s</a>' % (escape(prefix + c['href']), escape(c['t'])) if c.get('href') else escape(c['t'])
    return text + ('<small>%s</small>' % escape(c['sub']) if c.get('sub') else '')


def to_html(bl, prefix=''):
    """prefix goes in front of links to other pages of the report server."""
    h = []
    for b in bl:
        if b[0] == 'head':
            h.append('<h1 class="rt">%s</h1><table class="head">' % escape(b[1]))
            for i in range(0, len(b[2]), 2):
                h.append('<tr>%s</tr>' % ''.join('<th>%s</th><td>%s</td>' % (escape(k), _cell(v)) for k, v in b[2][i:i + 2]))
            h.append('</table>')
        elif b[0] == 'title':
            h.append('<h1 class="rt">%s</h1>' % escape(b[1]))
        elif b[0] == 'h':
            h.append('<h2>%s</h2>' % escape(b[1]))
        elif b[0] in ('table', 'fold'):
            total = sum(w for _c, w in b[1])
            if b[0] == 'fold':
                h.append('<details><summary>%s</summary>' % escape(b[3]))
            h.append('<div class="wide"><table class="data%s"><tr>%s</tr>' % (' broad' if len(b[1]) > 7 else '', ''.join(
                '<th style="width:%d%%">%s</th>' % (round(100 * w / total), escape(t)) for t, w in b[1])))
            h += ['<tr>%s</tr>' % ''.join('<td>%s</td>' % _cell(c, prefix) for c in row) for row in b[2]]
            h.append('</table></div>' + ('</details>' if b[0] == 'fold' else ''))
        elif b[0] == 'raw':
            h.append('<details><summary>%s</summary><pre>%s</pre></details>' % (escape(b[1]), escape(b[2])))
        else:
            h.append('<p class="muted%s">%s</p>' % (' foot' if b[0] == 'foot' else '', escape(b[1])))
    return '\n'.join(h)


def _detect_part(detect):
    if not detect:
        return ''
    kinds = sorted({d.get('label') or d.get('kind', '').upper() for d in detect})
    n = len(detect)
    return '%d %s connection%s from %d device%s' % (n, '/'.join(kinds), '' if n == 1 else 's',
                                                     len({d.get('src') for d in detect}), '' if len({d.get('src') for d in detect}) == 1 else 's')


def label_for(kind, evs, st, detect=None):
    """One line for the report lists: what happened, without repeating the kind or the level."""
    det = _detect_part(detect) if kind.startswith('summary') and detect else ''
    if not evs:
        return 'No alerts' + ('; ' + det if det else '')
    leases, notes = st.get('leases', {}), lookup.load_notes()
    devs = list(dict.fromkeys(e['dev'] for e in evs))
    names = ['%s (%s)' % (d, n) if n else d for d, n in ((d, lookup.device_name(d, leases, notes)) for d in devs)]
    sigs = list(dict.fromkeys(lookup.short_signature(g['sig']) for g in items(evs)))
    return '%s: %s%s%s' % (', '.join(names[:3]) + (' and %d more' % (len(names) - 3) if len(names) > 3 else ''), ', '.join(sigs[:3]),
                           ' and %d more' % (len(sigs) - 3) if len(sigs) > 3 else '', '; ' + det if det else '')


def summary_of(name, m):
    """(level, title, text) for the report lists, also for reports made by older versions."""
    d = m.get('data') or {}
    kind = (m.get('kind') or name[16:-5]).split('-')[0]
    if kind == 'summary' and (d.get('title') or '').startswith('Weekly'):
        kind = 'summary-weekly'
    title = KIND_TITLES.get(kind, 'Alerts')  # before 1.3.0 there was one per device
    if kind == 'day':
        title = 'Alerts'
    if not d:
        return '', title, m.get('label') or name[16:-5].replace('-', ' ')
    return worst(d.get('events', [])), title, label_for(kind, d.get('events', []), d, d.get('detect_all'))


def snapshot(kind, title, evs, st, opts, now, detect_all=None, since=None):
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
    return {'title': title, 'heading': KIND_TITLES.get(kind) if not title.startswith('Weekly') else 'Weekly summary',
            'since': since, 'now': now, 'events': evs,
            'leases': {d: st.get('leases', {}).get(d, {}) for d in devs},
            'detect_events': detect, 'detect_all': detect_all, 'context_minutes': ctx // 60, 'raws': raws}


def render_data(d, prefix=''):
    return to_html(blocks(d), prefix)


def render(title, evs, st, opts, now):
    return render_data(snapshot('', title, evs, st, opts, now))


def _write_json(path, obj):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def save(kind, title, evs, st, opts, now, detect_all=None, name=None, since=None):
    """Writes a report. With name (of an earlier report) that report is replaced, so it can grow in place."""
    os.makedirs(REPORTS, exist_ok=True)
    name = name or safe_name(kind, now)
    _write_json(os.path.join(REPORTS, name[:-5] + '.json'), {
        'kind': kind, 'label': label_for(kind, evs, st, detect_all), 'ts': now, 'alerts': len(evs), 'devices': sorted({e['dev'] for e in evs}),
        'data': snapshot(kind.split('-')[0], title, evs, st, opts, now, detect_all, since)})
    return name


def meta(name):
    try:
        with open(os.path.join(REPORTS, name[:-5] + '.json')) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def report_blocks(name):
    """The report's blocks for the PDF, or None for a report saved as finished HTML before 1.2.1."""
    d = meta(name).get('data')
    return blocks(d) if d else None


def body(name, prefix=''):
    """The report's HTML, rendered now from its data (reports from before 1.2.1 may be plain HTML)."""
    d = meta(name).get('data')
    if d:
        return render_data(d, prefix)
    with open(os.path.join(REPORTS, name), encoding='utf-8') as f:
        return f.read()


def name_time(name):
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
        ts = m.get('ts') or name_time(name)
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
        ts = meta(n).get('ts') or name_time(n)
        if ts and ts < cutoff:
            for p in (os.path.join(REPORTS, n), os.path.join(REPORTS, n[:-5] + '.json')):
                try:
                    os.remove(p)
                except OSError:
                    pass
