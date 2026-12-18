#!/usr/bin/env python3
"""Watches the logs that senders deliver and turns them into Home Assistant notifications.

- Suricata EVE alerts (suricata.log): push when a device reaches push_threshold flagged
  attempts, then quiet_hours of silence for that device (its notification is updated without
  sound); immediate push for severity 1 alerts; one summary each day (or week, summary_period) at summary_hour.
- pf filterlog lines whose rule id is listed in detect_rules: counted as DoH / DoT
  connections for the summary and shown on detail reports when they come from the same
  device near the time of an alert.
- DHCP logs (ISC dhcpd, Kea, dnsmasq): device names and MAC addresses for the reports.
A summary section only appears when it has entries; nothing at all is saved or sent on a quiet day.
The summary push follows summary_push (alerts / activity / off).
"""
import glob
import gzip
import json
import os
import sys
import re
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves the script folder out
import lookup
import report
from common import LOG_ROOT, REPORTS, STATE, Net, hm, load_options, log, parse_ts, read_json, write_json

API = 'http://supervisor/core/api'
SUPERVISOR = 'http://supervisor'
UPDATE_EVERY = 1800
READ_CAP = 8 << 20
KEEP_EVENTS = 5000
KEEP_SECONDS = 3 * 86400
DHCP_LOGS = ('dhcpd.log', 'kea-dhcp4.log', 'dnsmasq-dhcp.log', 'dnsmasq.log')

RE_ISC = re.compile(r'DHCPACK (?:on|to) (\S+) to ([0-9a-fA-F:]{17})(?: \(([^)]*)\))?')
RE_DNSMASQ = re.compile(r'DHCPACK\([^)]*\) (\S+) ([0-9a-fA-F:]{17})(?: (\S+))?')
RE_KEA = re.compile(r'DHCP4_LEASE_ALLOC .*?hwtype=\d+ ([0-9a-fA-F:]{17}).*?lease (\S+) has been allocated')


def _token():
    return os.environ.get('SUPERVISOR_TOKEN', '')


def call(base, path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers={
        'Authorization': 'Bearer ' + _token(), 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode() or 'null')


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
        self.panel_path = ''

    # ---------- notifications ----------
    def push(self, title, message, tag, quiet=False, high=False, panel=None):
        target = (self.opts.get('notify_service') or '').strip()
        data = {'tag': tag, 'group': 'network-security', 'channel': 'Network security'}
        if self.panel_path:
            data['url'] = self.panel_path
            data['clickAction'] = self.panel_path
        if quiet:
            data['alert_once'] = True
            data['push'] = {'interruption-level': 'passive'}
        if high:
            data['ttl'] = 0
            data['priority'] = 'high'
        try:
            if target:
                call(API, '/services/notify/' + target, {'title': title, 'message': message, 'data': data})
            call(API, '/services/persistent_notification/create', {
                'title': title, 'notification_id': tag,
                'message': panel or (time.strftime('%Y-%m-%d %H:%M') + ' - ' + message)})
            log('PUSH %s | %s' % (title, message))
        except Exception as e:
            log('PUSH FAILED %s: %s' % (title, e))

    def report_link(self):
        return ' [Open detailed report](%s)' % self.panel_path if self.panel_path else ''

    # ---------- log tailing ----------
    def latest_files(self, name):
        """Newest dated file with this name for each sender folder."""
        out = {}
        for path in sorted(glob.glob(os.path.join(LOG_ROOT, '*', '*', name))):
            out[path.split(os.sep)[-3]] = path
        return out

    def tail(self, key, path, handler, backfill=False):
        """Feeds complete new lines to handler(line, path, offset). Follows day rollover."""
        t = self.st['tails'].get(key)
        if t is None:
            try:
                size = os.path.getsize(path)
            except OSError:
                return
            t = self.st['tails'][key] = {'file': path, 'pos': max(0, size - READ_CAP) if backfill else size}
            log('following %s from byte %d' % (path, t['pos']))
        if t['file'] != path:
            while self._read(t, handler):
                pass
            log('day rollover: %s -> %s' % (t['file'], path))
            t['file'], t['pos'] = path, 0
        while self._read(t, handler):
            pass

    def _read(self, t, handler):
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
                handler(raw.decode('utf-8', 'replace'), path, off)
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
        return {'ts': parse_ts(ev.get('timestamp')) or now, 'dev': dev, 'other': other,
                'sid': str(a.get('signature_id', '0')), 'sig': a.get('signature', 'unknown signature'),
                'sev': a.get('severity'), 'cat': a.get('category', ''), 'proto': ev.get('proto', ''),
                'app': ev.get('app_proto', ''),
                'port': ev.get('dest_port') if dev == ev.get('src_ip') else ev.get('src_port'),
                'q': query_of(ev), 'meta': a.get('metadata') or {}, 'file': path, 'off': off}

    def handle_alert(self, ev, path, off, now):
        rec = self.alert_record(ev, path, off, now)
        if not rec:
            return
        dev, other, sid, sig, ts = rec['dev'], rec['other'], rec['sid'], rec['sig'], rec['ts']
        a = ev.get('alert', {})
        self.st['events'].append(rec)
        d = self.st['dev'].setdefault(dev, {})
        for k in ('total', 'since', 'day', 'last_alert', 'last_upd'):
            d.setdefault(k, 0)
        d['total'] += 1
        d['since'] += 1
        d['day'] += 1
        s = d.setdefault('sigs', {}).setdefault(sig, {'n': 0, 'sev': a.get('severity'), 'others': [], 'first': ts})
        s['n'] += 1
        s['last'] = ts
        if other not in s['others'] and len(s['others']) < 5:
            s['others'].append(other)
        log('ALERT %s <-> %s sid %s "%s" sev %s%s' % (dev, other, sid, sig, a.get('severity'),
                                                     (' q ' + rec['q']) if rec['q'] else ''))
        detail = 'Latest: %s (other end %s). Total so far: %d.' % (sig, other, d['total'])
        quiet_s = int(self.opts.get('quiet_hours', 6)) * 3600
        if a.get('severity') == 1:
            seen = d.setdefault('high', {})
            if now - seen.get(sid, 0) >= quiet_s:
                seen[sid] = now
                self.device_report(dev, now)
                self.push('HIGH severity alert: device %s' % dev, '%s. Other end: %s.' % (sig, other),
                          'ids-high-%s-%s' % (dev, sid), high=True)
        if d['since'] >= int(self.opts.get('push_threshold', 5)) and now - d['last_alert'] >= quiet_s:
            self.device_report(dev, now)
            self.push('Device %s: %d flagged connection attempts' % (dev, d['since']), detail, 'ids-dev-' + dev)
            d['since'] = 0
            d['last_alert'] = now
            d['last_upd'] = now
        elif d['last_alert'] and now - d['last_alert'] < quiet_s and now - d['last_upd'] >= UPDATE_EVERY:
            self.device_report(dev, now)
            self.push('Device %s: %d more flagged attempts' % (dev, d['since']), detail, 'ids-dev-' + dev, quiet=True)
            d['last_upd'] = now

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
        ip = mac = name = None
        m = RE_ISC.search(line)
        if m:
            ip, mac, name = m.group(1), m.group(2), m.group(3)
        else:
            m = RE_DNSMASQ.search(line)
            if m:
                ip, mac, name = m.group(1), m.group(2), m.group(3)
            else:
                m = RE_KEA.search(line)
                if m:
                    mac, ip = m.group(1), m.group(2)
        if not ip:
            return
        ts = parse_ts(line.split(' ', 1)[0]) or now or time.time()
        le = self.st['leases'].get(ip)
        if not le or le.get('mac') != mac.lower():
            le = self.st['leases'][ip] = {'mac': mac.lower(), 'name': '', 'first': ts}
            log('DHCP %s = %s%s' % (ip, mac.lower(), (' (%s)' % name) if name else ''))
        if name:
            le['name'] = name
        le['last'] = ts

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
                name = report.save('earlier', 'Alerts found in the stored logs for %s' % day, de, st, self.opts, de[-1]['ts'])
                written.append(name)
                log('earlier logs: report %s written (%d alerts, no notification)' % (name, len(de)))
            except Exception as e:
                log('earlier logs: report for %s failed: %s' % (day, e))
        self.st['backfilled'] = boundary
        log('earlier logs checked from %s to %s: %d alert(s), %d report(s)' % (first_day, last_day, len(evs), len(written)))
        return written

    # ---------- reports ----------
    def device_report(self, dev, now):
        since = self.st.get('summary_from') or (now - 86400)
        evs = [e for e in self.st['events'] if e['dev'] == dev and e['ts'] >= since]
        self.write_report('device-' + dev, 'Alerts for device %s since %s' % (dev, hm(since)), evs, now)

    def write_report(self, kind, title, evs, now, detect_all=None):
        if not evs and detect_all is None:
            return None
        try:
            name = report.save(kind, title, evs, self.st, self.opts, now, detect_all)
            log('report written: %s (%d alerts, %d DoH/DoT)' % (name, len(evs), len(detect_all or [])))
            return name
        except Exception as e:
            log('report failed: %s' % e)
            return None

    def summary(self, now=None):
        now = now or time.time()
        lt = time.localtime(now)
        today = time.strftime('%Y-%m-%d', lt)
        if lt.tm_hour < int(self.opts.get('summary_hour', 8)) or self.st.get('summary_date') == today:
            return
        weekly = self.opts.get('summary_period') == 'weekly'
        if weekly and time.strftime('%A', lt).lower() != (self.opts.get('summary_weekday') or 'monday'):
            return
        period = 'Weekly' if weekly else 'Daily'
        first = 'summary_date' not in self.st
        self.st['summary_date'] = today
        since = self.st.get('summary_from') or (now - 86400)
        if first:
            self.st['summary_from'] = now
            return
        rows = sorted(((d.get('day', 0), ip) for ip, d in self.st['dev'].items() if d.get('day', 0)), reverse=True)
        lines, short = [], []
        evs = [e for e in self.st['events'] if e['ts'] >= since] if rows else []
        det = [d for d in self.st['detect_events'] if since <= d.get('ts', 0) <= now]
        # A summary report goes on the dashboard whenever there was activity (alerts or DoH/DoT).
        if evs or det:
            self.write_report('summary', '%s summary: %s to %s' % (period, hm(since), hm(now)), evs, now, det)
        if rows:
            total = sum(n for n, ip in rows)
            lines.append('**%d flagged alerts from %d device(s) since the last summary.** Nothing was blocked.' % (total, len(rows)))
            for n, ip in rows[:10]:
                sigs = self.st['dev'][ip].get('sigs', {})
                top = sorted(sigs.items(), key=lambda kv: -kv[1]['n'])
                lines.append('')
                name = self.st['leases'].get(ip, {}).get('name')
                lines.append('**Device %s%s** - %d alert(s)%s' % (ip, (' (%s)' % name) if name else '', n, self.report_link()))
                for sname, v in top[:6]:
                    lines.append('- %dx %s (severity %s; other end: %s; %s to %s)' % (
                        v['n'], sname, v.get('sev'), ', '.join(v['others']) or 'unknown', hm(v['first']), hm(v.get('last'))))
                short.append('%s: %d (%s)' % (ip, n, top[0][0] if top else 'no detail'))
            lines.append('')
            lines.append('Severity 1 is the most serious, 3 the least. The detailed report has the domains, '
                         'device names, rule details and the matching raw log lines.')
        for kind in ('doh', 'dot'):
            rows_k = sorted(((v.get('n', 0), ip) for ip, v in self.st['detect'].get(kind, {}).items() if v.get('n')), reverse=True)
            if not rows_k:
                continue
            label = 'DNS-over-HTTPS' if kind == 'doh' else 'DNS-over-TLS'
            if lines:
                lines.append('')
            lines.append('**%s: %d connection(s) from %d device(s) since the last summary.** Logged only, not blocked.' % (
                label, sum(n for n, ip in rows_k), len(rows_k)))
            for n, ip in rows_k[:10]:
                v = self.st['detect'][kind][ip]
                lines.append('- %s: %d connection(s) to %s (%s to %s)' % (
                    ip, n, ', '.join(v['dsts']) or 'unknown', hm(v['first']), hm(v['last'])))
            short.append('%s: ' % ('DoH' if kind == 'doh' else 'DoT') + ', '.join('%s %d' % (ip, n) for n, ip in rows_k[:5]))
        mode = self.opts.get('summary_push') or 'alerts'
        if (mode == 'alerts' and rows) or (mode == 'activity' and lines):
            self.push('Network security %s summary' % period.lower(), '; '.join(short)[:400], 'ids-summary', quiet=True, panel='\n'.join(lines))
        self.st['detect'] = {}
        self.st['summary_from'] = now
        for d in self.st['dev'].values():
            d['day'] = 0
            d['sigs'] = {}

    # ---------- housekeeping ----------
    def prune(self, now):
        keep_from = min(now - KEEP_SECONDS, self.st.get('summary_from') or now)
        for k in ('events', 'detect_events'):
            evs = [e for e in self.st[k] if e.get('ts', 0) >= keep_from]
            self.st[k] = evs[-KEEP_EVENTS:]
        report.prune(int(self.opts.get('report_retention_days', 30)), now)

    def step(self, now=None):
        now = now or time.time()
        for host, path in self.latest_files('suricata.log').items():
            self.tail(host + '|suricata', path, self.on_suricata)
        if self.rules:
            for host, path in self.latest_files('filterlog.log').items():
                self.tail(host + '|filterlog', path, self.on_filterlog)
        for name in DHCP_LOGS:
            for host, path in self.latest_files(name).items():
                self.tail(host + '|' + name, path, self.on_dhcp, backfill=True)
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
            call(SUPERVISOR, '/addons/self/options', {'ingress_panel': True}, method='POST')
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
    try:
        os.environ['TZ'] = call(API, '/config')['time_zone']
        time.tzset()
    except Exception as e:
        log('time zone lookup failed: %s' % e)
    try:
        info = call(SUPERVISOR, '/addons/self/info')['data']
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
        opts.get('notify_service') or '(none, HA notifications only)',
        ', '.join(opts.get('lan_networks') or []) or 'private ranges', ', '.join(opts.get('gateway_addresses') or []) or 'none',
        len(w.rules), w.panel_path or 'not linked'))
    last_prune = 0
    while True:
        now = time.time()
        before = json.dumps(w.st, sort_keys=True)
        if now - last_prune > 3600:
            lookup.refresh_trackers(opts, now)
            w.prune(now)
            last_prune = now
        w.step(now)
        if json.dumps(w.st, sort_keys=True) != before:
            write_json(STATE, w.st)
        time.sleep(5)


if __name__ == '__main__':
    if '--check' in sys.argv:
        sys.exit(0)
    main()
