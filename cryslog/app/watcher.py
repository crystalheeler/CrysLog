#!/usr/bin/env python3
"""Watches the logs that senders deliver and turns them into Home Assistant notifications.

- Suricata EVE alerts (suricata.log). With daily_summary every alert goes into one summary each day (or
  week, summary_period) and there are no separate alert reports. Without it, a device that reaches
  push_threshold flagged attempts goes into the notification. With one_per_day there is one per day that
  updates itself. Otherwise devices within combine_minutes share one, followed by quiet_hours of silence
  for those devices. Severity 1 gets its own right away. Each of these links to its own report.
- The phone only gets the summary and, right away, severity 1 alerts whose rule is sure (lookup.is_sure).
  phone_notifications turns the phone off. Home Assistant's own notification list is not affected.
- The gateway's DNS log (unbound.log or dnsmasq.log): the name behind a flagged address (names.py)
  and which sites each device looked up (activity.py).
- pf filterlog lines whose rule id is listed in detect_rules: counted as DoH / DoT
  connections for the summary and shown on detail reports when they come from the same
  device near the time of an alert.
- DHCP logs (ISC dhcpd, Kea, dnsmasq): device names and MAC addresses for the reports.
A summary section only appears when it has entries; nothing at all is saved or sent on a quiet day.
The summary notification follows summary_push (alerts / activity / off).
"""
import glob
import gzip
import json
import os
import sys
import re
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves the script folder out
import activity
import apps
import lookup
import names
import report
from common import LOG_ROOT, REPORTS, STATE, Net, call, hm, load_options, log, parse_ts, read_json, set_time_zone, supervisor, write_json

API = 'http://supervisor/core/api'
READ_CAP = 8 << 20
KEEP_EVENTS = 5000
KEEP_SECONDS = {'events': 14 * 86400, 'detect_events': 3 * 86400}
SETTLE = 6  # seconds the DNS log gets to arrive before an alert is matched with it
MAX_LINES = 6
SAVE_EVERY = 60  # seconds between saves when only lookups came in
DHCP_LOGS = ('dhcpd.log', 'kea-dhcp4.log', 'dnsmasq-dhcp.log', 'dnsmasq.log')
DNS_LOGS = ('unbound.log', 'dnsmasq.log')

RE_ISC = re.compile(r'DHCPACK (?:on|to) (\S+) to ([0-9a-fA-F:]{17})(?: \(([^)]*)\))?')
RE_DNSMASQ = re.compile(r'DHCPACK\([^)]*\) (\S+) ([0-9a-fA-F:]{17})(?: (\S+))?')
RE_KEA = re.compile(r'DHCP4_LEASE_ALLOC .*?hwtype=\d+ ([0-9a-fA-F:]{17}).*?lease (\S+) has been allocated')


def parse_dhcp(line):
    """(address, mac, name) from a DHCP log line, or Nones."""
    m = RE_ISC.search(line) or RE_DNSMASQ.search(line)
    if m:
        return m.group(1), m.group(2), m.group(3)
    m = RE_KEA.search(line)
    return (m.group(2), m.group(1), None) if m else (None, None, None)


class Watcher:
    def __init__(self, opts):
        self.opts = opts
        self.net = Net(opts)
        self.rules = {}
        for r in opts.get('detect_rules') or []:
            rid = str(r.get('id', '')).strip()
            if rid:
                self.rules[rid] = (r.get('kind', 'doh'), r.get('label') or r.get('kind', 'doh').upper())
        self.st = read_json(STATE, {})
        self.st.setdefault('tails', {})
        self.st.setdefault('dev', {})
        self.st.setdefault('events', [])
        self.st.setdefault('detect', {})
        self.st.setdefault('detect_events', [])
        self.st.setdefault('leases', {})
        self.st.setdefault('today', {})
        self.st.setdefault('pending', {})
        self.panel_path = ''
        self.lookups = names.Lookups()
        gws = opts.get('gateway_addresses') or []
        self.resolver = names.Resolver(gws[0].strip()) if gws else None
        self.own = self.resolver.own_address() if self.resolver else ''
        self.waiting = []  # (time, alert) still to be matched with the DNS log
        self.counter = self.db = None  # lookups per device, see start_activity()
        self.saved = 0
        if self.own and not self.st['leases'].get(self.own, {}).get('name'):
            self.st['leases'].setdefault(self.own, {})['name'] = 'Home Assistant'
        self.urgent = []   # (time, device, rule) of severity 1 alerts to send

    # ---------- notifications ----------
    def push(self, title, lines, tag, name=None, quiet=False, high=False, phone=False):
        """Puts lines in Home Assistant's notification list and, with phone, sends them to the phone.
        Both link to report name, when there is one."""
        target = (self.opts.get('notify_service') or '').strip() if phone and self.opts.get('phone_notifications', True) else ''
        link = self.panel_path + '/r/' + name if self.panel_path and name else ''
        data = {'tag': tag, 'group': 'network-security', 'channel': 'Network security'}
        if self.panel_path:  # a tap opens Home Assistant's notifications panel (see server.py)
            data.update(url=self.panel_path + '/notifications', clickAction=self.panel_path + '/notifications')
        if link:
            data['actions'] = [{'action': 'URI', 'title': 'Open full report', 'uri': link}]
        if quiet:
            data.update(alert_once=True, channel='Network security updates', importance='low', push={'interruption-level': 'passive'})
        if high:
            data.update(ttl=0, priority='high')
        panel = '\n'.join('- ' + x for x in lines) if len(lines) > 1 else ''.join(lines)
        try:
            call(API, '/services/persistent_notification/create', {
                'title': title, 'notification_id': tag, 'message': panel + ('\n\n[Open full report](%s)' % link if link else '')})
            if target:
                call(API, '/services/notify/' + target, {'title': title, 'message': '\n'.join(lines), 'data': data})
            log('PUSH%s%s %s | %s | %s' % (' to the phone' if target else '', ' (quiet)' if quiet else '', title, '; '.join(lines), link))
        except Exception as e:
            log('PUSH FAILED %s: %s' % (title, e))

    def lines_for(self, evs):
        """One line per group of devices: address and name, what, level, and the app or site when known."""
        leases, notes = self.st['leases'], lookup.load_notes()
        groups = {}
        for g in report.items(evs):
            what = groups.setdefault(tuple(sorted(g['devs'])), {'sev': g['sev'] or 9, 'sigs': [], 'apps': []})
            what['sev'] = min(what['sev'], g['sev'] or 9)
            for k, vals in (('sigs', [lookup.short_signature(g['sig'])]), ('apps', [report.app_or_site(h) for h in g['hosts'] + g['sites']])):
                for v in vals:
                    if v not in what[k]:
                        what[k].append(v)
        out = []
        for devs, w in sorted(groups.items(), key=lambda kv: kv[1]['sev']):
            who = []
            for d in devs:
                n = lookup.device_name(d, leases, notes)
                who.append('%s (%s)' % (d, n) if n else d)
            line = '%s: %s, %s' % (', '.join(who), ', '.join(w['sigs'][:3]) + (' and %d more' % (len(w['sigs']) - 3) if len(w['sigs']) > 3 else ''),
                                   lookup.level(w['sev']))
            if self.opts.get('show_app', True) and w['apps']:
                line += ', ' + ', '.join(w['apps'][:2]) + (' and %d more' % (len(w['apps']) - 2) if len(w['apps']) > 2 else '')
            out.append(line)
        if len(out) > MAX_LINES:
            out = out[:MAX_LINES] + ['%d more in the report' % (len(out) - MAX_LINES)]
        return out

    def events_of(self, devs, since):
        return [e for e in self.st['events'] if e['ts'] >= since and (devs is None or e['dev'] in devs)]

    def summary_on(self):
        return bool(self.opts.get('daily_summary', True))

    def combine_seconds(self):
        return int(self.opts.get('combine_minutes', 15)) * 60

    def due_device(self, dev, d, now):
        """A device reached the threshold: put it in today's notification or in the next one."""
        if self.opts.get('one_per_day', True):
            today = self.today(now)
            if dev in today['devs']:
                today['changed'] = True
                d['since'] = 0
            elif d['since'] >= int(self.opts.get('push_threshold', 5)):
                today['devs'].append(dev)
                today['changed'] = True
                d['since'] = 0
        elif d['since'] >= int(self.opts.get('push_threshold', 5)) and now - d['last_alert'] >= int(self.opts.get('quiet_hours', 6)) * 3600:
            p = self.st['pending']
            p.setdefault('start', now)
            devs = p.setdefault('devs', [])
            if dev not in devs:
                devs.append(dev)

    def today(self, now):
        """The state of today's notification. One that was due but not sent at midnight moves to the new day."""
        day, old = time.strftime('%Y-%m-%d', time.localtime(now)), self.st['today']
        if old.get('day') != day:
            late = bool(old.get('devs') and old.get('changed') and not old.get('sent'))
            self.st['today'] = {'day': day, 'devs': old['devs'] if late else [], 'changed': late, 'sent': 0, 'lines': [], 'report': '',
                                'since': old['since'] if late else time.mktime(time.localtime(now)[:3] + (0, 0, 0, 0, 0, -1))}
        return self.st['today']

    def flush(self, now):
        """Sends what is due. Alerts still waiting for their DNS match are held back a few seconds."""
        self.match_sites(now)
        for item in [u for u in self.urgent if now - u[0] >= SETTLE]:
            self.urgent.remove(item)
            _t0, dev, sid = item
            evs = [e for e in self.events_of([dev], now - 86400) if e['sid'] == sid]
            sure, lines, name = any(lookup.is_sure(e) for e in evs), self.lines_for(evs), None
            if not self.summary_on():
                name = self.write_report('high-' + dev, 'High severity alert', evs, now)
            elif sure:
                lines.append('Full details come with the next %s summary.' % ('weekly' if self.opts.get('summary_period') == 'weekly' else 'daily'))
            else:
                log('high, but the rule is not sure; kept for the summary: %s' % '; '.join(lines))
                continue
            self.push('High severity alert', lines, 'ids-high-%s-%s' % (dev, sid), name, high=True, phone=sure)
        if self.summary_on():  # nothing may be left over for when it is turned off
            self.st.update(today={}, pending={})
            return
        if self.waiting:
            return
        t = self.today(now)
        if t['devs'] and t['changed'] and (not t['sent'] or now - t['sent'] >= self.combine_seconds()):
            t['changed'] = False
            name = self.write_report('day', 'Alerts', self.events_of(None, t['since']), now, name=t['report'] or None, since=t['since'])
            lines = self.lines_for(self.events_of(t['devs'], t['since']))
            if name and lines != t['lines']:
                n = len(t['devs'])
                self.push('Network alerts today: %d device%s' % (n, '' if n == 1 else 's'), lines, 'ids-day', name, quiet=bool(t['sent']))
            t.update(sent=now, lines=lines, report=name or t['report'])
        p = self.st['pending']
        if p.get('devs') and now - p['start'] >= self.combine_seconds():
            since = min(self.st['dev'][d].get('since_ts') or now for d in p['devs'])
            evs = self.events_of(p['devs'], since)
            name = self.write_report('alerts', 'Alerts', evs, now, since=since)
            n = len(p['devs'])
            self.push('Network alerts: %d device%s' % (n, '' if n == 1 else 's'), self.lines_for(evs), 'ids-' + time.strftime('%Y%m%d%H%M%S', time.localtime(now)), name)
            for d in p['devs']:
                self.st['dev'][d].update(since=0, since_ts=0, last_alert=now)
            self.st['pending'] = {}

    # ---------- which site ----------
    def start_activity(self):
        """Counts each device's lookups from now on; history.py adds the stored logs."""
        if int(self.opts.get('activity_days', 30)):
            self.db, self.counter = activity.connect(), activity.Counter()
        else:
            activity.remove()
            self.st.pop('counted', None)

    def on_dns(self, line, path, off, now=None):
        hit = names.parse_query(line)
        if not hit or not self.net.is_local(hit[0]):
            return
        ts = parse_ts(line.split(' ', 1)[0]) or now or time.time()
        if hit[0] == self.own and self.resolver.asked_recently(hit[1], ts):
            return
        self.lookups.add(hit[0], hit[1], ts)
        if self.counter and not hit[1].endswith('.arpa'):
            self.counter.add(hit[0], hit[1], ts)
        what = names.device_hint(hit[1])
        le = self.st['leases'].get(hit[0])
        if what and le and le.get('hint') != what:
            le['hint'] = what
            log('%s looks like a %s (asked for %s)' % (hit[0], what, hit[1]))

    def match_sites(self, now):
        """Finds the name behind the address of each new alert, from what the device just looked up."""
        for item in [w for w in self.waiting if now - w[0] >= SETTLE]:
            self.waiting.remove(item)
            e = item[1]
            asked = self.lookups.recent(e['dev'], e['ts'])
            site = names.find_site(asked, e['other'], self.resolver) if self.resolver else None
            if site:
                e['site'] = site
                log('%s is %s for %s' % (e['other'], site, e['dev']))
            else:
                e['near'] = asked[:3]

    # ---------- log tailing ----------
    def latest_files(self, name):
        """Newest dated file with this name for each sender folder."""
        out = {}
        for path in sorted(glob.glob(os.path.join(LOG_ROOT, '*', '*', name))):
            out[path.split(os.sep)[-3]] = path
        return out

    def tail(self, key, path, handler, now, backfill=False):
        """Feeds complete new lines to handler(line, path, offset, now). Follows day rollover.
        backfill starts up to READ_CAP bytes before the end of a file that was not followed yet."""
        t = self.st['tails'].get(key)
        if t is None:
            try:
                size = os.path.getsize(path)
            except OSError:
                return
            t = self.st['tails'][key] = {'file': path, 'pos': max(0, size - READ_CAP) if backfill else size}
            self.saved = 0
            log('following %s from byte %d' % (path, t['pos']))
        if t['file'] != path:
            while self._read(t, handler, now):
                pass
            log('day rollover: %s -> %s' % (t['file'], path))
            t['file'], t['pos'] = path, 0
        while self._read(t, handler, now):
            pass

    def _read(self, t, handler, now):
        path = t['file']
        try:
            size = os.path.getsize(path)
        except OSError:
            return False
        if size < t['pos']:
            t['pos'] = 0
        if size == t['pos']:
            return False
        with open(path, 'rb') as f:
            f.seek(t['pos'])
            chunk = f.read(READ_CAP)
        end = chunk.rfind(b'\n')
        if end < 0:
            return False
        off = t['pos']
        for raw in chunk[:end].split(b'\n'):
            try:
                handler(raw.decode('utf-8', 'replace'), path, off, now)
            except Exception as e:
                log('could not handle a line in %s at %d: %s' % (path, off, e))
            off += len(raw) + 1
        t['pos'] += end + 1
        return t['pos'] < size

    # ---------- Suricata ----------
    def on_suricata(self, line, path, off, now=None):
        i = line.find(': {')
        if i < 0 or '"event_type":"alert"' not in line:
            return
        try:
            ev = json.loads(line[i + 2:])
        except ValueError:
            return
        self.handle_alert(ev, path, off, now or time.time())

    def alert_record(self, ev, path, off, now):
        dev, other = self.net.device_side(ev.get('src_ip', ''), ev.get('dest_ip', ''))
        if not dev:
            return None
        a = ev.get('alert', {})
        started = (ev.get('flow') or {}).get('src_ip')
        return {'ts': parse_ts(ev.get('timestamp')) or now, 'dev': dev, 'init': ('out' if started == dev else 'in') if started else '', 'other': other,
                'sid': str(a.get('signature_id', '0')), 'sig': a.get('signature', 'unknown signature'),
                'sev': a.get('severity'), 'act': a.get('action', ''), 'cat': a.get('category', ''), 'proto': ev.get('proto', ''),
                'app': ev.get('app_proto', ''),
                'port': ev.get('dest_port') if dev == ev.get('src_ip') else ev.get('src_port'),
                'q': query_of(ev), 'meta': a.get('metadata') or {}, 'file': path, 'off': off}

    def handle_alert(self, ev, path, off, now):
        rec = self.alert_record(ev, path, off, now)
        if not rec:
            return
        dev, other, sid, sig, ts = rec['dev'], rec['other'], rec['sid'], rec['sig'], rec['ts']
        asked = [q.partition(' (')[0] for q in rec['q'].split(', ') if q]
        if dev == self.own and asked and all(self.resolver.asked_recently(q.lower(), now) for q in asked):
            log('ignored: %s, caused by CrysLog checking %s' % (sig, rec['q']))
            return
        if not asked and not self.net.is_local(other):
            self.waiting.append((now, rec))
        a = ev.get('alert', {})
        self.st['events'].append(rec)
        d = self.st['dev'].setdefault(dev, {})
        for k in ('total', 'since', 'day', 'last_alert', 'since_ts'):
            d.setdefault(k, 0)
        d['total'] += 1
        d['since'] += 1
        d['day'] += 1
        d.pop('sigs', None)  # kept by 1.2.6 and older
        log('ALERT %s <-> %s sid %s "%s" sev %s%s' % (dev, other, sid, sig, a.get('severity'),
                                                     (' q ' + rec['q']) if rec['q'] else ''))
        if d['since'] == 1 or not d['since_ts']:
            d['since_ts'] = ts
        if a.get('severity') == 1:
            seen = d.setdefault('high', {})
            if now - seen.get(sid, 0) >= int(self.opts.get('quiet_hours', 6)) * 3600:
                seen[sid] = now
                self.urgent.append((now, dev, sid))
        if self.summary_on():
            d.update(since=0, since_ts=0)
        else:
            self.due_device(dev, d, now)

    # ---------- filterlog (DoH / DoT detect rules) ----------
    def on_filterlog(self, line, path, off, now=None):
        for rid in self.rules:
            if rid in line:
                self.detect_line(line, rid, now or time.time())
                return

    def detect_line(self, line, rid, now):
        kind, label = self.rules[rid]
        i = line.find(rid)
        j = line.rfind(': ', 0, i)
        p = line[j + 2:].strip().split(',')
        try:
            if p[3] != rid:
                return
            src, dst = (p[18], p[19]) if p[8] == '4' else (p[15], p[16])
        except IndexError:
            return
        ts = parse_ts(line.split(' ', 1)[0]) or now
        d = self.st['detect'].setdefault(kind, {}).setdefault(src, {'n': 0, 'first': ts, 'last': ts, 'dsts': [], 'label': label})
        d['n'] += 1
        d['last'] = ts
        if dst not in d['dsts'] and len(d['dsts']) < 5:
            d['dsts'].append(dst)
        self.st['detect_events'].append({'ts': ts, 'kind': kind, 'label': label, 'src': src, 'dst': dst})
        log('%s connection %s -> %s (%d since last summary)' % (label, src, dst, d['n']))

    # ---------- DHCP ----------
    def on_dhcp(self, line, path, off, now=None):
        ip, mac, name = parse_dhcp(line)
        if not ip:
            return
        ts = parse_ts(line.split(' ', 1)[0]) or now or time.time()
        le = self.st['leases'].get(ip)
        if not le or le.get('mac') != mac.lower():
            known = self.st.setdefault('names', {}).get(mac.lower()) or {}
            le = self.st['leases'][ip] = {'mac': mac.lower(), 'name': known.get('name', ''), 'first': ts}
            if known.get('hint'):
                le['hint'] = known['hint']
            log('DHCP %s = %s%s' % (ip, mac.lower(), (' (%s)' % name) if name else ''))
        if name:
            le['name'] = name
        le['last'] = ts
        if self.counter:
            self.counter.seen(ip, le['mac'], le.get('name'), ts)
        if le.get('name') or le.get('hint'):
            self.st.setdefault('names', {})[le['mac']] = {k: le[k] for k in ('name', 'hint') if le.get(k)}

    # ---------- earlier logs ----------
    def backfill(self, now=None):
        """Once: write reports for alerts already in the stored logs from before CrysLog started
        reading them (within report_retention_days). No notifications are sent for these."""
        if self.st.get('backfilled'):
            return []
        now = now or time.time()
        boundary = min([e['ts'] for e in self.st['events']] + [now])
        first_day = time.strftime('%Y-%m-%d', time.localtime(boundary - int(self.opts.get('report_retention_days', 30)) * 86400))
        last_day = time.strftime('%Y-%m-%d', time.localtime(boundary))
        days = {}
        for folder in sorted(glob.glob(os.path.join(LOG_ROOT, '*', '[0-9]' * 4 + '-[0-9][0-9]-[0-9][0-9]'))):
            if first_day <= os.path.basename(folder) <= last_day:
                days.setdefault(os.path.basename(folder), []).append(folder)
        evs = []
        old = {'leases': {}, 'detect_events': []}
        cur = (self.st['leases'], self.st['detect_events'], self.st['detect'])
        self.st['leases'], self.st['detect_events'], self.st['detect'] = old['leases'], old['detect_events'], {}
        try:
            for day in sorted(days):
                found = []
                for folder in days[day]:
                    path = os.path.join(folder, 'suricata.log')
                    for line, off in _lines(path, '"event_type":"alert"'):
                        i = line.find(': {')
                        try:
                            ev = json.loads(line[i + 2:]) if i >= 0 else None
                        except ValueError:
                            ev = None
                        rec = ev and self.alert_record(ev, path, off, now)
                        if rec and rec['ts'] < boundary:
                            found.append(rec)
                if not found:
                    continue
                evs += found
                for folder in days[day]:
                    for name in DHCP_LOGS:
                        for line, off in _lines(os.path.join(folder, name), 'DHCP'):
                            self.on_dhcp(line, '', off, now)
                    if self.rules:
                        for line, off in _lines(os.path.join(folder, 'filterlog.log'), tuple(self.rules)):
                            self.on_filterlog(line, '', off, now)
        finally:
            self.st['leases'], self.st['detect_events'], self.st['detect'] = cur
        st = {'leases': dict(cur[0]), 'detect_events': old['detect_events']}
        st['leases'].update(old['leases'])
        written = []
        byday = {}
        for e in evs:
            byday.setdefault(time.strftime('%Y-%m-%d', time.localtime(e['ts'])), []).append(e)
        for day, de in sorted(byday.items()):
            de.sort(key=lambda e: e['ts'])
            try:
                name = report.save('earlier', 'Found in earlier logs', de, st, self.opts, de[-1]['ts'])
                written.append(name)
                log('earlier logs: report %s written (%d alerts, no notification)' % (name, len(de)))
            except Exception as e:
                log('earlier logs: report for %s failed: %s' % (day, e))
        self.st['backfilled'] = boundary
        log('earlier logs checked from %s to %s: %d alert(s), %d report(s)' % (first_day, last_day, len(evs), len(written)))
        return written

    # ---------- reports ----------
    def write_report(self, kind, title, evs, now, detect_all=None, name=None, since=None):
        if not evs and detect_all is None:
            return None
        try:
            name = report.save(kind, title, evs, self.st, self.opts, now, detect_all, name, since)
            log('report written: %s (%d alerts, %d DoH/DoT)' % (name, len(evs), len(detect_all or [])))
            return name
        except Exception as e:
            log('report failed: %s' % e)
            return None

    def summary(self, now=None):
        now = now or time.time()
        lt = time.localtime(now)
        today = time.strftime('%Y-%m-%d', lt)
        if 'summary_from' not in self.st:  # first start: the first summary covers the time from here
            self.st['summary_from'] = now
            if lt.tm_hour >= int(self.opts.get('summary_hour', 8)):
                self.st['summary_date'] = today
        if not self.summary_on():
            # Alerts get their own reports. When it is turned on again, the summary starts about there;
            # moved once an hour only, because each change is saved to disk.
            if now - self.st['summary_from'] >= 3600:
                self.st.update(summary_from=now, detect={})
                for d in self.st['dev'].values():
                    d['day'] = 0
            return
        if lt.tm_hour < int(self.opts.get('summary_hour', 8)) or self.st.get('summary_date') == today:
            return
        weekly = self.opts.get('summary_period') == 'weekly'
        if weekly and time.strftime('%A', lt).lower() != (self.opts.get('summary_weekday') or 'monday'):
            return
        period = 'Weekly' if weekly else 'Daily'
        self.st['summary_date'] = today
        since = self.st['summary_from'] or (now - 86400)
        alerted = any(d.get('day') for d in self.st['dev'].values())
        evs = [e for e in self.st['events'] if e['ts'] >= since] if alerted else []
        det = [d for d in self.st['detect_events'] if since <= d.get('ts', 0) <= now]
        # A summary report goes on the dashboard whenever there was activity (alerts or DoH/DoT).
        name = self.write_report('summary', '%s summary: %s to %s' % (period, hm(since), hm(now)), evs, now, det, since=since) if evs or det else None
        lines = self.lines_for(evs)
        if det and not evs:
            n = len({d.get('src') for d in det})
            lines.append('Encrypted DNS: %d connection%s from %d device%s' % (len(det), '' if len(det) == 1 else 's', n, '' if n == 1 else 's'))
        mode = self.opts.get('summary_push') or 'alerts'
        if (mode == 'alerts' and evs) or (mode == 'activity' and lines):
            n = len({e['dev'] for e in evs})
            self.push('%s network summary%s' % (period, ': %d device%s' % (n, '' if n == 1 else 's') if n else ''), lines, 'ids-summary', name, quiet=True, phone=True)
        self.st['detect'] = {}
        self.st['summary_from'] = now
        for d in self.st['dev'].values():
            d['day'] = 0

    # ---------- housekeeping ----------
    def prune(self, now):
        for k, seconds in KEEP_SECONDS.items():
            keep_from = min(now - seconds, self.st.get('summary_from') or now)
            evs = [e for e in self.st[k] if e.get('ts', 0) >= keep_from]
            self.st[k] = evs[-KEEP_EVENTS:]
        self.lookups.prune(now)
        if self.db:
            activity.prune(self.db, int(self.opts.get('activity_days', 30)), now)
        report.prune(int(self.opts.get('report_retention_days', 30)), now)

    def followed(self, path, pos):
        """Notes once from where path was counted. A file that was already followed by 1.3.0, or that
        existed at the first start, is counted from pos; a file of a new day from its beginning."""
        seen = self.st.setdefault('counted', {})
        host_name = path.split(os.sep)[-3] + '|' + os.path.basename(path)
        if seen.get(host_name) != path:
            first = host_name not in seen
            if first:
                self.counter.rows.clear()  # lines before pos belong to history.py
            activity.follow(self.db, path, pos if first else 0)
            self.db.commit()
            seen[host_name] = path

    def save(self, now, before):
        """Saves what changed. New lookups alone are saved once a minute, to spare the SD card."""
        if self.state() == before and now - self.saved < SAVE_EVERY:
            return
        if self.db:
            try:
                self.counter.flush(self.db)
                self.db.commit()
            except Exception as e:
                self.db.rollback()
                log('could not save lookups: %s' % e)
        write_json(STATE, self.st)
        self.saved = now

    def state(self):
        """The state without the read positions of the DNS logs, to see whether anything else changed."""
        return json.dumps(dict(self.st, tails={k: v for k, v in self.st['tails'].items() if '|names|' not in k}), sort_keys=True)

    def step(self, now=None):
        now = now or time.time()
        for name in DNS_LOGS:  # first, so the names are known when an alert arrives
            for host, path in self.latest_files(name).items():
                key = '%s|names|%s' % (host, name)
                self.tail(key, path, self.on_dns, now)
                if self.db and key in self.st['tails']:
                    self.followed(path, self.st['tails'][key]['pos'])
        for host, path in self.latest_files('suricata.log').items():
            self.tail(host + '|suricata', path, self.on_suricata, now)
        if self.rules:
            for host, path in self.latest_files('filterlog.log').items():
                self.tail(host + '|filterlog', path, self.on_filterlog, now)
        for name in DHCP_LOGS:
            for host, path in self.latest_files(name).items():
                self.tail(host + '|' + name, path, self.on_dhcp, now, backfill=True)
        self.flush(now)
        self.summary(now)


def _lines(path, needles):
    """(line, offset) for lines containing any needle, from path or path.gz (offsets are in the
    uncompressed text, which is how reports find raw lines again)."""
    if isinstance(needles, str):
        needles = (needles,)
    for p, opener in ((path, open), (path + '.gz', gzip.open)):
        if not os.path.exists(p):
            continue
        off = 0
        try:
            with opener(p, 'rb') as f:
                for raw in f:
                    line = raw.decode('utf-8', 'replace')
                    if any(n in line for n in needles):
                        yield line.rstrip('\n'), off
                    off += len(raw)
        except (OSError, EOFError) as e:
            log('earlier logs: could not read %s: %s' % (p, e))
        return


def query_of(ev):
    """The name a device asked for: DNS query, TLS SNI or HTTP host."""
    dns = ev.get('dns') or {}
    qs = dns.get('queries') or []
    if qs:
        return ', '.join('%s (%s)' % (q.get('rrname', '?'), q.get('rrtype', '?')) for q in qs[:3])
    if dns.get('rrname'):
        return '%s (%s)' % (dns['rrname'], dns.get('rrtype', '?'))
    if (ev.get('tls') or {}).get('sni'):
        return ev['tls']['sni'] + ' (TLS)'
    if (ev.get('http') or {}).get('hostname'):
        return ev['http']['hostname'] + ' (HTTP)'
    return ''


def first_start_sidebar(info):
    """Shows the report page in the sidebar once, on first start. Later choices by the user are kept."""
    marker = os.path.join(os.path.dirname(STATE), 'sidebar_initialized')
    if os.path.exists(marker):
        return
    if not info.get('ingress_panel'):
        try:
            supervisor('/addons/self/options', {'ingress_panel': True}, 'POST')
            log('first start: turned on "Show in sidebar"')
        except Exception as e:
            log('first start: could not turn on "Show in sidebar": %s' % e)
    try:
        with open(marker, 'w') as f:
            f.write(str(int(time.time())))
    except OSError:
        pass


def main():
    opts = load_options()
    w = Watcher(opts)
    set_time_zone()
    try:
        info = supervisor('/addons/self/info')['data']
        w.panel_path = '/app/' + info['slug']
        first_start_sidebar(info)
    except Exception as e:
        log('add-on info lookup failed, reports will not be linked: %s' % e)
    os.makedirs(REPORTS, exist_ok=True)
    lookup.load_notes()
    try:
        for n in report.migrate(w.st, opts):
            log('report %s converted to data; it now uses the current layout' % n)
    except Exception as e:
        log('report conversion failed: %s' % e)
    try:
        w.backfill()
        write_json(STATE, w.st)
    except Exception as e:
        log('earlier logs check failed: %s' % e)
    log('watcher started; notify service %s; LAN %s; gateways %s; detect rules %d; reports at %s' % (
        (opts.get('notify_service') if opts.get('phone_notifications', True) else '') or '(none, HA notifications only)',
        ', '.join(opts.get('lan_networks') or []) or 'private ranges', ', '.join(opts.get('gateway_addresses') or []) or 'none',
        len(w.rules), w.panel_path or 'not linked'))
    w.start_activity()
    last_prune = 0
    while True:
        now = time.time()
        before = w.state()
        if now - last_prune > 3600:
            lookup.refresh_trackers(opts, now)
            apps.refresh(opts, now)
            w.prune(now)
            last_prune = now
        w.step(now)
        w.save(now, before)
        time.sleep(5)


if __name__ == '__main__':
    if '--check' in sys.argv:
        sys.exit(0)
    main()
