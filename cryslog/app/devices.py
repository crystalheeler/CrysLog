"""The device pages: every device of a day, and what one device looked up that day.

Both are drawn from the same blocks as the reports, so they look alike and can be saved as PDF.
"""
import re
import time

import activity
import apps
import lookup
from common import STATE, read_json

DAY_RE = re.compile(r'^\d{4}-\d\d-\d\d$')
DEV_RE = re.compile(r'^[0-9a-f.:]{2,45}$')
MAX_ROWS = 300
COLUMNS = [('App or site', 19), ('Category', 15), ('Lookups', 8), ('First', 7), ('Last', 7), ('Hours', 14), ('Names', 30)]


def _clock(ts):
    return time.strftime('%H:%M', time.localtime(ts))


def _day_text(day):
    return time.strftime('%A %d %B %Y', time.strptime(day, '%Y-%m-%d'))


def _leases(db, day, st):
    """Names and MAC addresses as they were on that day, filled in with what is known now."""
    out = {d: dict(le) for d, le in st.get('leases', {}).items()}
    for dev, (mac, name) in activity.who(db, day).items():
        le = out.get(dev) or {}
        if mac and le.get('mac') != mac:
            le = dict(st.get('names', {}).get(mac) or {}, mac=mac)
        if name:
            le['name'] = name
        out[dev] = le
    return out


def grouped(rows):
    """Lookups of one device put together by app, or by site when no app is known; most lookups first."""
    known, out = apps.shared(), {}
    for _dev, name, n, first, last, hours in rows:
        app, cat = known.find(name)
        title = app or apps.base(name)
        g = out.setdefault((title, cat in apps.BACKGROUND), {'title': title, 'cat': cat, 'n': 0, 'first': first, 'last': last, 'hours': 0, 'names': []})
        g['cat'] = g['cat'] or cat
        g['n'] += n
        g['first'], g['last'] = min(g['first'], first), max(g['last'], last)
        g['hours'] |= hours
        g['names'].append((n, name))
    return sorted(out.values(), key=lambda g: (-g['n'], g['title']))


def _rows(groups):
    out = []
    for g in groups[:MAX_ROWS]:
        names = [x for _n, x in sorted(g['names'], key=lambda x: (-x[0], x[1]))]
        out.append([g['title'], g['cat'] or '-', '{:,}'.format(g['n']), _clock(g['first']), _clock(g['last']), activity.hours_text(g['hours']),
                    ', '.join(names[:4]) + (' and %d more' % (len(names) - 4) if len(names) > 4 else '')])
    return out


def day_blocks(db, day):
    st, notes = read_json(STATE, {}), lookup.load_notes()
    leases = _leases(db, day, st)
    by_dev = {}
    for r in activity.names(db, day):
        by_dev.setdefault(r[0], []).append(r)
    rows = []
    for dev, rs in sorted(by_dev.items(), key=lambda kv: -sum(r[2] for r in kv[1])):
        groups = grouped(rs)
        mine = [g for g in groups if g['cat'] not in apps.BACKGROUND]
        total = sum(g['n'] for g in groups)
        ads = sum(g['n'] for g in groups if g['cat'] == apps.ADS)
        rows.append([{'t': lookup.device_name(dev, leases, notes) or 'no name', 'sub': dev, 'href': '/d/%s/%s' % (day, dev)},
                     ', '.join(g['title'] for g in mine[:8]) + (' and %d more' % (len(mine) - 8) if len(mine) > 8 else '') or 'only background traffic',
                     '{:,}'.format(total), '%d%%' % round(100 * ads / total), _clock(min(r[3] for r in rs)), _clock(max(r[4] for r in rs))])
    out = [('title', 'Devices on ' + _day_text(day))]
    if not rows:
        return out + [('note', 'No lookups are kept for this day.')]
    return out + [('table', [('Device', 21), ('Most used apps and sites', 48), ('Lookups', 8), ('Ads', 6), ('First', 8), ('Last', 8)], rows),
                  ('foot', FOOT)]


def device_blocks(db, day, dev, full=True):
    """full adds the list of every name, which is folded away on the page and left out of the PDF."""
    st, notes = read_json(STATE, {}), lookup.load_notes()
    leases = _leases(db, day, st)
    rows = activity.names(db, day, dev)
    name = lookup.device_name(dev, leases, notes)
    title = '%s (%s)' % (name, dev) if name else dev
    if not rows:
        return [('title', title), ('note', 'No lookups are kept for this device on %s.' % _day_text(day))]
    groups = grouped(rows)
    total = sum(g['n'] for g in groups)
    ads = sum(g['n'] for g in groups if g['cat'] == apps.ADS)
    mine = [g for g in groups if g['cat'] not in apps.BACKGROUND]
    other = [g for g in groups if g['cat'] in apps.BACKGROUND]
    alerts = sum(1 for e in st.get('events', []) if e['dev'] == dev and time.strftime('%Y-%m-%d', time.localtime(e['ts'])) == day)
    out = [('head', title, [
        ('Day', _day_text(day)), ('Active', '%s to %s' % (_clock(min(r[3] for r in rows)), _clock(max(r[4] for r in rows)))),
        ('Lookups', '{:,} for {:,} names'.format(total, len(rows))), ('Ads and tracking', '%d%% of lookups' % round(100 * ads / total)),
        ('MAC', (leases.get(dev) or {}).get('mac') or 'unknown'), ('Alerts', str(alerts) if alerts else 'none')])]
    for heading, part in (('Apps and sites', mine), ('Background: ads and tracking, system, content delivery', other)):
        if part:
            out += [('h', heading), ('table', COLUMNS, _rows(part))]
            if len(part) > MAX_ROWS:
                out.append(('note', '%d more with fewer lookups are left out.' % (len(part) - MAX_ROWS)))
    if full:
        out += [('h', 'Every name'), ('raw', 'All %d names: first, last, lookups, name' % len(rows), '\n'.join(
            '%s  %s  %6d  %s' % (_clock(r[3]), _clock(r[4]), r[2], r[1]) for r in sorted(rows, key=lambda r: r[3])))]
    return out + [('foot', FOOT)]


FOOT = ('From the DNS log of the gateway. An app is the service a name belongs to; other apps can use the same service. Lookups that a device '
        'sends elsewhere, such as over a VPN or its own encrypted DNS, are not in it. ' + apps.CREDIT)
