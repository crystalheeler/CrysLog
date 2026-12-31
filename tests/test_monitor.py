"""Offline tests with made-up addresses. Run: python3 -m unittest discover -s tests"""
import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix='cryslog-test-')
os.environ.update(SSM_DATA=os.path.join(TMP, 'data'), SSM_CONFIG=os.path.join(TMP, 'config'),
                  SSM_LOG_ROOT=os.path.join(TMP, 'logs'), SSM_PORT='18099', SSM_BIND='127.0.0.1',
                  SSM_ALLOWED_CLIENTS='127.0.0.1', TZ='UTC')
time.tzset()
sys.path.insert(0, os.path.join(ROOT, 'cryslog', 'app'))

import activity  # noqa: E402
import apps  # noqa: E402
import common  # noqa: E402
import devices  # noqa: E402
import history  # noqa: E402
import lookup  # noqa: E402
import migrate  # noqa: E402
import names  # noqa: E402
import pdf  # noqa: E402
import render_conf  # noqa: E402
import report  # noqa: E402
import server  # noqa: E402
import watcher  # noqa: E402

DAY = '2030-01-02'
HOST = 'gw.example'
OPTS = {'lan_networks': ['192.168.50.0/24'], 'gateway_addresses': ['192.168.50.1'], 'push_threshold': 5,
        'quiet_hours': 6, 'summary_hour': 8, 'context_minutes': 15, 'report_retention_days': 30,
        'detect_rules': [{'id': 'doh-rule-uuid', 'kind': 'doh', 'label': 'DoH'}], 'tracker_list': False}


def eve(i, q='tracker.example-ads.cc', sid=2027758, sev=2):
    return {"timestamp": "%sT06:30:%02d.000000+0000" % (DAY, i), "event_type": "alert", "src_ip": "192.168.50.30",
            "src_port": 50000 + i, "dest_ip": "192.168.50.1", "dest_port": 53, "proto": "UDP", "app_proto": "dns",
            "alert": {"signature_id": sid, "signature": "ET DNS Query for .cc TLD", "category": "Potentially Bad Traffic",
                      "severity": sev, "metadata": {"confidence": ["High"]}},
            "dns": {"queries": [{"rrname": q, "rrtype": "A"}]}}


def write_logs():
    d = os.path.join(os.environ['SSM_LOG_ROOT'], HOST, DAY)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, 'suricata.log'), 'w') as f:
        f.write('%sT06:29:00+00:00 %s suricata[1]: {"event_type":"flow"}\n' % (DAY, HOST))
        for i in range(8):
            f.write('%sT06:30:%02d+00:00 %s suricata[1]: %s\n' % (DAY, i, HOST, json.dumps(eve(i), separators=(',', ':'))))
    csv4 = '100,,,doh-rule-uuid,igc1,match,pass,out,4,0x0,,64,1,0,DF,6,tcp,60,192.168.50.30,203.0.113.9,40000,443,0,S'
    with open(os.path.join(d, 'filterlog.log'), 'w') as f:
        f.write('%sT06:35:00+00:00 %s filterlog[2]: %s\n' % (DAY, HOST, csv4))
        f.write('%sT09:35:00+00:00 %s filterlog[2]: %s\n' % (DAY, HOST, csv4.replace('192.168.50.30', '192.168.50.31')))
    with open(os.path.join(d, 'dhcpd.log'), 'w') as f:
        f.write('%sT05:00:00+00:00 %s dhcpd[3]: DHCPACK on 192.168.50.30 to aa:bb:cc:00:00:01 (Phone) via igc1\n' % (DAY, HOST))


class MonitorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        write_logs()
        os.makedirs(os.environ['SSM_CONFIG'], exist_ok=True)
        lookup.load_notes()
        with open(os.path.join(os.environ['SSM_CONFIG'], 'notes.json'), 'w') as f:
            json.dump({'domains': {'example-ads.cc': 'Test ad network'}, 'devices': {'aa:bb:cc:00:00:01': 'Guest phone'}}, f)
        os.makedirs(os.environ['SSM_DATA'], exist_ok=True)
        with open(os.path.join(os.environ['SSM_DATA'], 'trackers.json'), 'w') as f:
            json.dump({'domains': lookup.parse_disconnect({'categories': {'Advertising': [
                {'Example Ads': {'https://example-ads.cc': ['example-ads.cc']}}]}})}, f)
        cls.w = watcher.Watcher(dict(OPTS, daily_summary=False))
        cls.pushes = []
        cls.w.push = lambda *a, **k: cls.pushes.append((a, k))
        cls.w.panel_path = '/app/abc_cryslog'
        # start every tail at byte 0 so the sample files are read
        for name, key in (('suricata.log', 'suricata'), ('filterlog.log', 'filterlog'), ('dhcpd.log', 'dhcpd.log')):
            for host, path in cls.w.latest_files(name).items():
                cls.w.st['tails'][host + '|' + key] = {'file': path, 'pos': 0}
        cls.w.st['summary_date'] = '2030-01-01'
        cls.w.st['summary_from'] = time.mktime(time.strptime(DAY + ' 00:00', '%Y-%m-%d %H:%M'))
        cls.w.step(now=time.mktime(time.strptime(DAY + ' 07:00', '%Y-%m-%d %H:%M')))
        cls.w.st['summary_from'] = time.mktime(time.strptime(DAY + ' 00:00', '%Y-%m-%d %H:%M'))  # as if the summary had been on
        cls.w.st['dev']['192.168.50.30']['day'] = 8

    def test_alerts_counted_and_device_push(self):
        self.assertEqual(self.w.st['dev']['192.168.50.30']['total'], 8)
        day = [p for p in self.pushes if p[0][2] == 'ids-day']
        self.assertEqual(len(day), 1)
        self.assertEqual(day[0][0][0], 'Network alerts today: 1 device')
        self.assertEqual(day[0][0][1], ['192.168.50.30 (Guest phone): .cc Domain Lookup, Medium, site: example-ads.cc'])
        self.assertTrue(day[0][0][3].endswith('-day.html'))
        self.assertFalse(day[0][1]['quiet'])

    def test_dhcp_and_detect(self):
        self.assertEqual(self.w.st['leases']['192.168.50.30']['name'], 'Phone')
        self.assertEqual(len(self.w.st['detect_events']), 2)

    def test_summary_and_report(self):
        self.w.opts['daily_summary'] = True
        self.addCleanup(self.w.opts.update, daily_summary=False)
        self.w.summary(now=time.mktime(time.strptime(DAY + ' 08:01', '%Y-%m-%d %H:%M')))
        a, k = [p for p in self.pushes if p[0][2] == 'ids-summary'][-1]
        self.assertEqual(a[0], 'Daily network summary: 1 device')
        self.assertEqual(a[1], ['192.168.50.30 (Guest phone): .cc Domain Lookup, Medium, site: example-ads.cc'])
        self.assertTrue(a[3].endswith('-summary.html'))
        n = [n for n in report.list_reports() if n.endswith('-summary.html')][0]
        self.assertEqual(report.summary_of(n, report.meta(n)), (
            'Medium', 'Daily summary', '192.168.50.30 (Guest phone): .cc Domain Lookup; 1 DoH connection from 1 device'))
        summ = [n for n in report.list_reports() if n.endswith('-summary.html')]
        self.assertTrue(summ)
        self.assertFalse(os.path.exists(os.path.join(os.environ['SSM_DATA'], 'reports', summ[0])))  # saved as data
        self.assertIn('data', report.meta(summ[0]))
        html = report.body(summ[0])
        self.assertIn('tracker.example-ads.cc', html)
        self.assertIn('Note: Test ad network; Example Ads: Advertising (tracker list)', html)
        self.assertIn('Guest phone', html)
        self.assertIn('<h2>Raw log</h2>', html)
        self.assertIn('<h2>Encrypted DNS</h2>', html)
        self.assertEqual(html.count('suricata[1]:'), 8)  # one raw line per alert
        # only one raw line per alert: later alerts from the same device are not pulled in
        e0 = self.w.st['events'][0]
        self.assertEqual(len(report.raw_excerpt(e0['file'], e0['off'], e0['dev'], e0['sid'], 3)[1]), 3)
        # a report about the alerts only: DoH from the same device 5 minutes later is shown, the other device's is not
        html = report.render('Alerts', self.w.st['events'], self.w.st, self.w.opts, e0['ts'] + 60)
        self.assertIn('Encrypted DNS close to the alerts', html)
        self.assertIn('203.0.113.9', html)
        self.assertNotIn('192.168.50.31', html)

    def test_detect_only_day_report_without_push(self):
        w = watcher.Watcher(OPTS)
        pushes = []
        w.push = lambda *a, **k: pushes.append((a, k))
        start = time.mktime(time.strptime('2030-01-05 08:00', '%Y-%m-%d %H:%M'))
        w.st.update(summary_date='2030-01-05', summary_from=start, dev={}, events=[],
                    leases={'192.168.50.31': {'name': 'Guest iPhone'}},
                    detect_events=[{'ts': start + 3600 * i, 'kind': 'doh', 'label': 'DoH', 'src': '192.168.50.31',
                                    'dst': '203.0.113.%d' % (9 + i % 2)} for i in range(3)],
                    detect={'doh': {'192.168.50.31': {'n': 3, 'dsts': ['203.0.113.9'], 'first': start, 'last': start}}})
        before = set(report.list_reports())
        w.summary(now=start + 86400 + 60)
        self.assertEqual(pushes, [])  # no notification without a real alert
        new = sorted(set(report.list_reports()) - before)
        self.assertEqual(len(new), 1)
        self.assertTrue(new[0].endswith('-summary.html'))
        self.assertEqual(report.summary_of(new[0], report.meta(new[0])), ('Quiet', 'Daily summary', 'No alerts; 3 DoH connections from 1 device'))
        html = report.body(new[0])
        self.assertIn('<td>192.168.50.31</td><td>Guest iPhone</td>', html)
        self.assertIn('203.0.113.10, 203.0.113.9', html)
        self.assertEqual(w.st['detect'], {})
        # a quiet day after that: no report, no push
        w.summary(now=start + 2 * 86400 + 60)
        self.assertEqual(set(report.list_reports()) - before, set(new))
        self.assertEqual(pushes, [])
        os.remove(os.path.join(os.environ['SSM_DATA'], 'reports', new[0][:-5] + '.json'))

    def _detect_watcher(self, start, **opts):
        w = watcher.Watcher(dict(OPTS, **opts))
        w.pushes = []
        w.push = lambda *a, **k: w.pushes.append((a, k))
        w.st.update(summary_date='x', summary_from=start, dev={}, events=[], leases={},
                    detect_events=[{'ts': start + 3600, 'kind': 'doh', 'label': 'DoH', 'src': '192.168.50.32', 'dst': '203.0.113.9'}],
                    detect={'doh': {'192.168.50.32': {'n': 1, 'dsts': ['203.0.113.9'], 'first': start, 'last': start}}})
        return w

    def test_summary_push_modes(self):
        start = time.mktime(time.strptime('2030-02-05 08:00', '%Y-%m-%d %H:%M'))
        rdir = os.path.join(os.environ['SSM_DATA'], 'reports')
        for mode, n in (('activity', 1), ('off', 0), ('alerts', 0)):
            before = set(report.list_reports())
            w = self._detect_watcher(start, summary_push=mode)
            w.summary(now=start + 86400 + 60)
            self.assertEqual(len(w.pushes), n, mode)
            new = set(report.list_reports()) - before
            self.assertEqual(len(new), 1, mode)  # the report is saved whatever the push mode
            for x in new:
                os.remove(os.path.join(rdir, x[:-5] + '.json'))

    def test_weekly_summary(self):
        start = time.mktime(time.strptime('2030-02-05 08:00', '%Y-%m-%d %H:%M'))  # a Tuesday
        w = self._detect_watcher(start, summary_period='weekly', summary_weekday='monday', summary_push='activity')
        before = set(report.list_reports())
        for day in range(1, 6):  # Wednesday to Sunday: nothing
            w.summary(now=start + day * 86400 + 60)
        self.assertEqual(w.pushes, [])
        self.assertEqual(set(report.list_reports()), before)
        w.summary(now=start + 6 * 86400 + 60)  # Monday
        self.assertEqual(w.pushes[0][0][0], 'Weekly network summary')
        new = sorted(set(report.list_reports()) - before)
        self.assertEqual(report.summary_of(new[0], report.meta(new[0])), ('Quiet', 'Weekly summary', 'No alerts; 1 DoH connection from 1 device'))
        os.remove(os.path.join(os.environ['SSM_DATA'], 'reports', new[0][:-5] + '.json'))

    def test_earlier_logs_become_reports(self):
        prev = '2030-01-01'
        d = os.path.join(os.environ['SSM_LOG_ROOT'], HOST, prev)
        os.makedirs(d, exist_ok=True)
        with gzip.open(os.path.join(d, 'suricata.log.gz'), 'wt') as f:
            f.write('%sT10:00:00+00:00 %s suricata[1]: {"event_type":"flow"}\n' % (prev, HOST))
            for i in range(3):
                e = eve(i, q='old%d.example-ads.cc' % i)
                e['timestamp'] = '%sT10:00:%02d.000000+0000' % (prev, i)
                e['src_ip'] = '192.168.50.40'
                f.write('%sT10:00:%02d+00:00 %s suricata[1]: %s\n' % (prev, i, HOST, json.dumps(e, separators=(',', ':'))))
        with open(os.path.join(d, 'dhcpd.log'), 'w') as f:
            f.write('%sT09:00:00+00:00 %s dhcpd[3]: DHCPACK on 192.168.50.40 to aa:bb:cc:00:00:40 (Tablet) via igc1\n' % (prev, HOST))
        pushes = len(self.pushes)
        leases = json.dumps(self.w.st['leases'], sort_keys=True)
        written = self.w.backfill(now=time.mktime(time.strptime(DAY + ' 07:30', '%Y-%m-%d %H:%M')))
        self.assertEqual(len(written), 1)
        m = report.meta(written[0])
        self.assertEqual(report.summary_of(written[0], m), ('Medium', 'Found in earlier logs', '192.168.50.40 (Tablet): .cc Domain Lookup'))
        html = report.body(written[0])
        self.assertIn('old2.example-ads.cc', html)
        self.assertEqual(html.count('suricata[1]:'), 3)  # raw lines found again in the .gz file
        self.assertNotIn('tracker.example-ads.cc', html)  # alerts CrysLog already read are not repeated
        self.assertEqual(len(self.pushes), pushes)  # no notifications for old alerts
        self.assertEqual(json.dumps(self.w.st['leases'], sort_keys=True), leases)  # current leases untouched
        self.assertEqual(self.w.backfill(), [])  # only once
        os.remove(os.path.join(os.environ['SSM_DATA'], 'reports', written[0][:-5] + '.json'))
        shutil.rmtree(d)

    def test_old_html_report_is_converted(self):
        rdir = os.path.join(os.environ['SSM_DATA'], 'reports')
        ts = max(e['ts'] for e in self.w.st['events']) + 60
        old = time.strftime('%Y%m%d-%H%M%S', time.localtime(ts)) + '-device-192.168.50.30.html'
        with open(os.path.join(rdir, old), 'w') as f:
            f.write('<h2>Device 192.168.50.30</h2><h3>5x old layout</h3>')
        gone = time.strftime('%Y%m%d-%H%M%S', time.localtime(ts)) + '-device-192.168.50.99.html'
        with open(os.path.join(rdir, gone), 'w') as f:
            f.write('<p>alerts no longer known</p>')
        self.assertEqual(report.migrate(self.w.st, self.w.opts), [old])
        self.assertIn(old, report.list_reports())
        self.assertFalse(os.path.exists(os.path.join(rdir, old)))
        html = report.body(old)
        self.assertIn('<h2>What happened</h2>', html)
        self.assertNotIn('old layout', html)
        self.assertEqual(report.summary_of(old, report.meta(old))[1], 'Alerts')
        self.assertEqual(report.body(gone), '<p>alerts no longer known</p>')  # kept as it was
        ancient = '20200101-000000-device-192.168.50.30.html'
        with open(os.path.join(rdir, ancient[:-5] + '.json'), 'w') as f:
            json.dump({'ts': time.mktime(time.strptime('2020-01-01', '%Y-%m-%d')), 'data': {'events': []}}, f)
        report.prune(30, ts)
        self.assertNotIn(ancient, report.list_reports())
        self.assertIn(old, report.list_reports())
        for n in (old[:-5] + '.json', gone):
            os.remove(os.path.join(rdir, n))

    def check_script(self, r):
        """The policy must allow exactly the script that is in the page."""
        body = r.read().decode()
        script = body.split('<script>')[1].split('</script>')[0]
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        self.assertIn("script-src 'sha256-%s'" % digest, r.headers['Content-Security-Policy'])
        self.assertEqual(body.count('<script'), 1)
        return body

    def test_server_and_pdf(self):
        if not report.list_reports():
            self.test_summary_and_report()
        t = threading.Thread(target=server.main, daemon=True)
        t.start()
        time.sleep(0.5)
        body = self.check_script(urllib.request.urlopen('http://127.0.0.1:18099/'))
        self.assertIn('<h1>Latest</h1>', body)
        self.assertIn('<h2>What happened</h2>', body)
        self.assertIn('/history', body)
        hist = urllib.request.urlopen('http://127.0.0.1:18099/history').read().decode()
        self.assertIn('<h1>History</h1>', hist)
        modal = urllib.request.urlopen('http://127.0.0.1:18099/h/%s' % report.list_reports()[0]).read().decode()
        self.assertIn('class="modal"', modal)
        self.assertIn('Download PDF', modal)
        name = report.list_reports()[0]
        data = urllib.request.urlopen('http://127.0.0.1:18099/pdf/%s.pdf' % name).read()
        self.assertTrue(data.startswith(b'%PDF-1.4') and data.rstrip().endswith(b'%%EOF'))
        self.check_script(urllib.request.urlopen('http://127.0.0.1:18099/devices'))
        self.assertIn('No lookups', urllib.request.urlopen('http://127.0.0.1:18099/d/2030-01-02/192.168.50.30').read().decode())
        for bad in ('/d/2030-02-31/192.168.50.30', '/d/2030-01-02/%3Cb%3E', '/pdf/d/2030-01-02/192.168.50.30'):
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen('http://127.0.0.1:18099' + bad)
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen('http://127.0.0.1:18099/r/../../etc/passwd')

    def test_pdf_structure(self):
        data = pdf.html_to_pdf('<h1>T (x)</h1>' + '<p>line</p>' * 200, 'T')
        self.assertRegex(data, rb'/Count [2-9]')
        xref = int(data.rsplit(b'startxref\n', 1)[1].split(b'\n')[0])
        self.assertTrue(data[xref:].startswith(b'xref'))

    def test_block_pdf(self):
        rows = [[{'level': 'High'}, {'t': 'x' * 400, 'sub': 'more'}, {'list': ['a', {'t': 'b', 'sub': 'c'}]}]] * 40
        data = pdf.blocks_to_pdf([('head', 'T', [('A', 'b'), ('C', {'level': 'Low'})]), ('h', 'H'),
                                  ('table', [('L', 1), ('T', 2), ('D', 1)], rows), ('raw', 'cap', 'y' * 5000), ('foot', 'end')], 'T')
        self.assertRegex(data, rb'/Count [2-9]')
        xref = int(data.rsplit(b'startxref\n', 1)[1].split(b'\n')[0])
        self.assertTrue(data[xref:].startswith(b'xref'))
        self.assertEqual(pdf.wrap('aaaa bbbb', 'F3', 10, 30), ['aaaa', 'bbbb'])

    def test_conf(self):
        conf = render_conf.render({'listen_port': 6514, 'allowed_senders': ['192.168.50.1', 'fd00::1/128']})
        self.assertIn('netmask("192.168.50.1/32") or netmask6("fd00::1/128")', conf)
        self.assertIn('peer-verify(required-trusted)', conf)
        self.assertIn('$(sanitize ${HOST})', conf)

    def test_sections_and_moved_settings(self):
        sections = {'notifications': {'push_threshold': 5, 'quiet_hours': 6}, 'log_receiver': {'allowed_senders': [], 'listen_port': 6514}}
        old = {'push_threshold': 9, 'allowed_senders': ['192.168.50.1'], 'notify_service': 'phone', 'detect_rules': [{'id': 'a'}]}
        new = migrate.move(old, sections)
        self.assertEqual(new, {'notifications': {'push_threshold': 9, 'quiet_hours': 6, 'notify_service': 'phone'},
                               'log_receiver': {'allowed_senders': ['192.168.50.1'], 'listen_port': 6514}, 'detect_rules': [{'id': 'a'}]})
        self.assertIsNone(migrate.move(new, sections))  # only once
        self.assertEqual(common.flatten(new)['allowed_senders'], ['192.168.50.1'])

    # ---------- notifications ----------
    def live(self, **opts):
        w = watcher.Watcher(dict(OPTS, **dict({'daily_summary': False}, **opts)))
        w.st.update(events=[], dev={}, leases={'192.168.50.60': {'name': 'Tablet', 'mac': '00:11:22:33:44:55'}}, today={}, pending={})
        w.panel_path, w.sent = '/app/abc_cryslog', []
        w.t0 = time.mktime(time.strptime('2030-03-05 10:00', '%Y-%m-%d %H:%M'))
        self.addCleanup(self._remove_new, set(report.list_reports()))
        self.addCleanup(setattr, watcher, 'call', watcher.call)
        watcher.call = lambda base, path, body=None, method=None: w.sent.append((path, body))
        return w

    def _remove_new(self, before):
        for n in set(report.list_reports()) - before:
            os.remove(os.path.join(common.REPORTS, n[:-5] + '.json'))

    def alert(self, w, dev, at, n=1, sev=2, other='198.51.100.7', sig='ET CINS Active Threat Intelligence Poor Reputation IP group 183', **meta):
        for _ in range(n):
            e = {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S.000000+0000', time.gmtime(w.t0 + at)), 'src_ip': dev, 'dest_ip': other, 'dest_port': 443,
                 'alert': {'signature_id': 1000 + sev, 'signature': sig, 'severity': sev, 'metadata': meta}, 'flow': {'src_ip': dev}}
            w.handle_alert(e, '/nonexistent', 0, w.t0 + at)

    def phone(self, w):
        return [b for p, b in w.sent if '/notify/' in p]

    def listed(self, w):
        return [b for p, b in w.sent if 'persistent' in p]

    def test_one_notification_per_day(self):
        w = self.live(notify_service='phone')
        self.alert(w, '192.168.50.60', 0, 5)
        w.flush(w.t0 + 1)
        self.assertEqual(w.sent, [])  # waits a moment for the DNS log
        w.flush(w.t0 + 10)
        first, = self.listed(w)
        self.assertEqual(first['title'], 'Network alerts today: 1 device')
        self.assertTrue(first['message'].startswith('192.168.50.60 (Tablet): Poor Reputation IP, Medium\n'))
        link = re.search(r'\[Open full report\]\((.*)\)', first['message']).group(1)
        self.assertRegex(link, r'^/app/abc_cryslog/r/\d{8}-\d{6}-day\.html$')
        self.assertIn(link[len('/app/abc_cryslog/r/'):], report.list_reports())
        # a second device: the same notification, same report, and the shared address is one line
        self.alert(w, '192.168.50.61', 60, 5)
        w.flush(w.t0 + 70)
        self.assertEqual(len(self.listed(w)), 1)  # combine_minutes
        w.flush(w.t0 + 16 * 60)
        second = self.listed(w)[1]
        self.assertEqual(second['title'], 'Network alerts today: 2 devices')
        self.assertIn('192.168.50.60 (Tablet), 192.168.50.61: Poor Reputation IP, Medium', second['message'])
        self.assertIn(link, second['message'])
        self.assertEqual(second['notification_id'], first['notification_id'])
        self.assertIn('192.168.50.61', report.body(link.rsplit('/', 1)[1]))
        # more of the same changes nothing worth sending; the next day starts anew
        self.alert(w, '192.168.50.60', 3600, 3)
        w.flush(w.t0 + 3700)
        self.assertEqual(len(self.listed(w)), 2)
        self.alert(w, '192.168.50.60', 86400, 5)
        w.flush(w.t0 + 86400 + 10)
        self.assertNotIn(link, self.listed(w)[2]['message'])
        self.assertEqual(self.phone(w), [])  # Medium never goes to the phone

    def test_notification_due_at_midnight_is_not_lost(self):
        w = self.live()
        late = 14 * 3600 - 2  # 23:59:58
        self.alert(w, '192.168.50.60', late, 5)
        w.flush(w.t0 + late + 10)
        self.assertIn('192.168.50.60 (Tablet): Poor Reputation IP, Medium', self.listed(w)[0]['message'])

    def test_sure(self):
        c2 = 'ThreatFox botnet C2 traffic (ip:port - confidence level: %d%%)'
        for want, sev, sig, meta in ((True, 1, c2 % 100, {}), (True, 1, c2 % 75, {}), (False, 1, c2 % 74, {'confidence': ['High']}),
                                     (True, 1, 'x', {'confidence_level': ['100']}), (True, 1, 'x', {'confidence_level': ['90']}), (False, 1, 'x', {'confidence_level': ['50'], 'confidence': ['High']}),
                                     (True, 1, 'x', {'confidence': ['High']}), (False, 1, 'x', {'confidence': ['Medium']}), (False, 1, 'x', {}),
                                     (False, 2, c2 % 100, {'confidence': ['High']}), (False, None, 'x', {'confidence': ['High']})):
            self.assertEqual(lookup.is_sure({'sev': sev, 'sig': sig, 'meta': meta}), want, (sev, sig, meta))

    def test_high_severity_goes_out_alone(self):
        w = self.live(notify_service='phone')
        self.alert(w, '192.168.50.60', 0, sev=1, sig='ThreatFox Unknown malware botnet C2 traffic (ip:port - confidence level: 100%)')
        w.flush(w.t0 + 10)
        p, = self.phone(w)
        self.assertEqual((p['title'], p['message']), ('High severity alert', '192.168.50.60 (Tablet): Malware Server (100% sure), High'))
        self.assertEqual(p['data']['clickAction'], '/app/abc_cryslog/notifications')  # a tap opens Home Assistant's list
        self.assertIn('-high-192.168.50.60.html', p['data']['actions'][0]['uri'])
        self.alert(w, '192.168.50.60', 60, sev=1, confidence=['High'])
        w.flush(w.t0 + 70)
        self.assertEqual(len(self.phone(w)), 1)  # quiet_hours for the same rule and device

    def test_high_but_not_sure_stays_off_the_phone(self):
        w = self.live(notify_service='phone')
        self.alert(w, '192.168.50.60', 0, sev=1, sig='ThreatFox Unknown malware botnet C2 traffic (ip:port - confidence level: 50%)')
        w.flush(w.t0 + 10)
        self.assertEqual((len(self.phone(w)), len(self.listed(w))), (0, 1))

    def test_phone_switch(self):
        for on in (True, False):
            w = self.live(notify_service='phone', phone_notifications=on, daily_summary=on)
            self.alert(w, '192.168.50.60', 0, sev=1, confidence=['High'])
            w.flush(w.t0 + 10)
            w.push('Daily network summary', ['x'], 'ids-summary', quiet=True, phone=True)
            self.assertEqual((len(self.phone(w)), len(self.listed(w))), (2 if on else 0, 2))

    def test_everything_goes_into_the_summary(self):
        w = self.live(notify_service='phone', daily_summary=True)
        w.st.update(summary_date='2030-03-05', summary_from=w.t0, detect_events=[])
        before = set(report.list_reports())
        self.alert(w, '192.168.50.60', 0, 9)
        self.alert(w, '192.168.50.61', 5, sev=1)  # not sure
        self.alert(w, '192.168.50.62', 5, sev=1, confidence=['High'])
        for at in (20, 3000, 7000):
            w.flush(w.t0 + at)
        self.assertEqual(set(report.list_reports()), before)  # no separate reports
        p, = self.phone(w)
        self.assertEqual(p['message'], '192.168.50.62: Poor Reputation IP, High\nFull details come with the next daily summary.')
        self.assertNotIn('actions', p['data'])
        self.assertEqual(p['data']['clickAction'], '/app/abc_cryslog/notifications')
        self.assertEqual(len(self.listed(w)), 1)
        w.summary(w.t0 + 22 * 3600 + 60)
        name, = set(report.list_reports()) - before
        for d in ('60', '61', '62'):
            self.assertIn('192.168.50.' + d, report.body(name))
        self.assertEqual(self.phone(w)[1]['title'], 'Daily network summary: 3 devices')
        self.assertIn(name, self.phone(w)[1]['data']['actions'][0]['uri'])

    def test_summary_off_and_on_again(self):
        w = self.live(daily_summary=False)
        w.st.update(summary_date='2030-03-04', summary_from=w.t0, detect_events=[])
        before = set(report.list_reports())
        self.alert(w, '192.168.50.60', 0, 1)
        w.summary(w.t0 + 60)
        self.assertEqual(w.st['summary_from'], w.t0)  # not written every few seconds
        w.summary(w.t0 + 26 * 3600)
        self.assertEqual((set(report.list_reports()), w.sent, w.st['summary_from']), (before, [], w.t0 + 26 * 3600))
        w.opts['daily_summary'] = True
        w.summary(w.t0 + 26 * 3600 + 60)
        self.assertEqual(w.sent, [])  # the old alert had its turn

    def test_first_summary_covers_the_first_day(self):
        w = self.live(daily_summary=True)
        for k in ('summary_date', 'summary_from'):
            w.st.pop(k, None)
        w.st['detect_events'] = []
        w.summary(w.t0)
        self.alert(w, '192.168.50.60', 60, 1)
        w.summary(w.t0 + 3600)
        self.assertEqual(w.sent, [])
        w.summary(w.t0 + 22 * 3600 + 60)
        self.assertEqual(len(self.listed(w)), 1)

    def test_combined_window(self):
        w = self.live(one_per_day=False)
        self.alert(w, '192.168.50.60', 0, 5)
        self.alert(w, '192.168.50.61', 720, 5, other='198.51.100.8')
        w.flush(w.t0 + 730)
        self.assertEqual(w.sent, [])
        w.flush(w.t0 + 901)
        p, = self.listed(w)
        self.assertEqual(p['title'], 'Network alerts: 2 devices')
        self.assertEqual(p['message'].count('\n- ') + 1, 2)
        self.alert(w, '192.168.50.60', 1000, 9)
        w.flush(w.t0 + 3000)
        self.assertEqual(len(self.listed(w)), 1)  # quiet_hours

    # ---------- names ----------
    def test_site_behind_an_address(self):
        w = self.live()
        answers = {'video.example.net': ['198.51.100.7'], 'other.example.org': ['198.51.100.99']}
        w.resolver.addresses = lambda n, v6=False: answers.get(n, [])
        stamp = time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(w.t0 - 1))
        for n in ('video.example.net', 'other.example.org'):
            w.on_dns('%s gw unbound[9]: [9:0] query: 192.168.50.60 %s. A IN' % (stamp, n), '', 0)
        self.alert(w, '192.168.50.60', 0, 5)
        self.alert(w, '192.168.50.60', 0, 1, other='198.51.100.50')
        w.flush(w.t0 + 10)
        self.assertEqual(w.st['events'][0]['site'], 'video.example.net')
        self.assertNotIn('site', w.st['events'][5])
        self.assertIn('other.example.org', w.st['events'][5]['near'])
        self.assertIn('Medium, site: example.net', w.sent[0][1]['message'])

    def test_own_lookups_are_not_alerts(self):
        w = self.live()
        w.own = '192.168.50.24'
        w.resolver.asked['bad.example.cc'] = w.t0
        e = dict(eve(0, q='bad.example.cc'), src_ip=w.own)
        w.handle_alert(e, '', 0, w.t0 + 5)
        self.assertEqual(w.st['events'], [])
        w.handle_alert(dict(eve(0, q='else.example.cc'), src_ip=w.own), '', 0, w.t0 + 5)
        self.assertEqual(len(w.st['events']), 1)

    def test_dns_formats(self):
        self.assertEqual(names.parse_query('x unbound[1]: [1:0] info: 192.168.50.9 A.Example.com. HTTPS IN'), ('192.168.50.9', 'a.example.com'))
        self.assertEqual(names.parse_query('x dnsmasq[1]: query[A] a.example.com from 192.168.50.9'), ('192.168.50.9', 'a.example.com'))
        self.assertIsNone(names.parse_query('x unbound[1]: reply: 192.168.50.9 a. A IN NOERROR 0 1 2'))
        q = names._packet('a.example.com', 1, 7)
        ans = q[:2] + b'\x81\x80\0\1\0\1\0\0\0\0' + q[12:] + b'\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\xc6\x33\x64\x07'
        self.assertEqual(names.parse_answer(ans, 7), ['198.51.100.7'])

    def test_short_signature(self):
        self.assertEqual(lookup.short_signature('ET CINS Active Threat Intelligence Poor Reputation IP group 183'), 'Poor Reputation IP')
        self.assertEqual([lookup.level(x) for x in (1, 2, 3, None)], ['High', 'Medium', 'Low', 'Low'])

    def test_entry_scripts_start_isolated(self):
        import subprocess
        for name in ('watcher.py', 'server.py', 'history.py', 'render_conf.py', 'migrate.py'):
            path = os.path.join(ROOT, 'cryslog', 'app', name)
            args = [sys.executable, '-I', path, '--check'] if name in ('watcher.py', 'server.py', 'history.py') else [sys.executable, '-I', '-c', 'import ast;ast.parse(open(%r).read())' % path]
            r = subprocess.run(args, capture_output=True, text=True, cwd='/')
            self.assertEqual(r.returncode, 0, name + ': ' + r.stderr)

    def test_ingress_port_matches(self):
        with open(os.path.join(ROOT, 'cryslog', 'config.yaml')) as f:
            self.assertIn('ingress_port: 8653', f.read())
        with open(os.path.join(ROOT, 'cryslog', 'app', 'server.py')) as f:
            self.assertIn("'SSM_PORT', '8653'", f.read())

    # ---------- apps and activity ----------
    def test_app_lists(self):
        ag = apps.parse_adguard({'blocked_services': [{'name': 'Chatter', 'group': 'messenger', 'rules': ['||chatter.example^', '||*bad^']}]})
        self.assertEqual(ag, {'chatter.example': ['Chatter', 'Messages and calls']})
        ai = apps.parse_ai('service,host_pattern,role\nBot,*.bot.example,api\nBot,log.bot.example,telemetry\n')
        self.assertEqual(ai, {'bot.example': ['Bot', 'AI'], 'log.bot.example': ['Bot', apps.ADS]})
        v2 = apps.parse_v2fly('lists:\n  - name: big-shop\n    length: 2\n    rules:\n      - "domain:shop.example"\n      - "full:ads.shop.example:@ads"\n'
                              '  - name: category-ecommerce\n    rules:\n      - "domain:shop.example"\n      - "domain:store.example"\n      - "regexp:x"\n')
        self.assertEqual(v2, {'shop.example': ['Big Shop', 'Shopping'], 'ads.shop.example': ['Big Shop', apps.ADS], 'store.example': ['', 'Shopping']})
        common.write_json(apps.APPS, {'format': apps.FORMAT, 'lists': {'ai': ai, 'adguard': ag, 'v2fly': v2}})
        self.addCleanup(os.remove, apps.APPS)
        a = apps.shared()
        self.assertEqual(a.find('eu.chatter.example'), ('Chatter', 'Messages and calls'))
        self.assertEqual(a.find('www.store.example'), ('', 'Shopping'))
        self.assertEqual(a.find('tracker.example-ads.cc'), ('', apps.ADS))  # from the tracker list
        self.assertEqual(a.find('nothing.example'), ('', ''))
        # real apps by name, from CrysLog's own list
        self.assertEqual([a.find(n)[0] for n in ('us04web.zoom.us', 'api16-normal.tiktokv.com', 'i.ytimg.com', 'web.whatsapp.com')],
                         ['Zoom', 'TikTok', 'YouTube', 'WhatsApp'])
        self.assertEqual([report.app_or_site(n) for n in ('us04web.zoom.us', 'a.fastly.net', 'x.y.example')],
                         ['app: Zoom', 'service: Fastly', 'site: y.example'])

    def test_app_list_download(self):
        self.addCleanup(setattr, apps, '_fetch', apps._fetch)
        self.addCleanup(lambda: os.path.exists(apps.APPS) and os.remove(apps.APPS))
        asked = []

        def fetch(url):
            asked.append(url)
            if url == apps.V2FLY_URL:
                raise OSError('offline')
            return 'service,host_pattern,role\nBot,*.bot.example,api\n' if url == apps.AI_URL else json.dumps(
                {'blocked_services': [{'name': 'Chatter', 'group': 'x', 'rules': ['||chatter.example^']}]})
        apps._fetch = fetch
        self.assertFalse(apps.refresh({'app_lists': False}, 1000))
        self.assertTrue(apps.refresh({}, 1000))
        self.assertFalse(apps.refresh({}, 1000 + 3600))
        self.assertTrue(apps.refresh({}, 1000 + 7 * 3600))  # one list failed: again after 6 hours
        self.assertEqual(len(asked), 6)
        self.assertEqual(sorted(common.read_json(apps.APPS, {})['lists']), ['adguard', 'ai'])

    def dns(self, w, dev, name, at, kind='A'):
        return '%s gw unbound[9]: [9:0] query: %s %s. %s IN' % (time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(w.t0 + at)), dev, name, kind)

    def folder(self, day, name='unbound.log'):
        d = os.path.join(common.LOG_ROOT, 'dnsgw', day)
        os.makedirs(d, exist_ok=True)
        return os.path.join(d, name)

    def test_lookups_are_counted_once(self):
        """Lines before the watcher started belong to history.py, later ones to the watcher, across midnight too."""
        activity.remove()
        self.addCleanup(activity.remove)
        self.addCleanup(shutil.rmtree, os.path.join(common.LOG_ROOT, 'dnsgw'), True)
        self.addCleanup(setattr, watcher, 'STATE', watcher.STATE)
        watcher.STATE = os.path.join(TMP, 'other-state.json')
        w = self.live()
        w.st['tails'] = {}
        w.summary = lambda now: None
        dev = '192.168.50.60'
        with open(self.folder('2030-03-05', 'dhcpd.log'), 'w') as f:
            f.write('2030-03-05T05:00:00+00:00 gw dhcpd[3]: DHCPACK on %s to 00:11:22:33:44:55 (Old-name) via igc1\n' % dev)
        with gzip.open(self.folder('2030-03-04') + '.gz', 'wt') as f:
            f.write(self.dns(w, dev, 'a.zoom.us', -86400) + '\n' + self.dns(w, '203.0.113.5', 'not-local.example', -86400) + '\n')
        today = self.folder('2030-03-05')
        with open(today, 'w') as f:
            f.write('\n'.join([self.dns(w, dev, 'a.zoom.us', -60), self.dns(w, dev, 'a.zoom.us', -60, 'HTTPS'), self.dns(w, dev, '1.0.0.10.in-addr.arpa', -50)]) + '\n')
        w.start_activity()
        before = w.state()
        w.step(w.t0)
        w.save(w.t0, before)
        with open(today, 'a') as f:
            f.write(self.dns(w, dev, 'a.zoom.us', 5) + '\n' + self.dns(w, dev, 'news.example', 7200) + '\n')
        w.step(w.t0 + 7205)
        with open(self.folder('2030-03-06'), 'w') as f:
            f.write(self.dns(w, dev, 'news.example', 86400) + '\n')
        before = w.state()
        w.step(w.t0 + 86400)
        w.save(w.t0 + 86400, before)
        db = activity.connect()
        self.addCleanup(db.close)
        net = common.Net(OPTS)
        live = {r[0]: r[1:] for r in db.execute('SELECT path, live_from, done FROM files')}
        self.assertEqual(live[self.folder('2030-03-06')], (0, 1))
        self.assertGreater(live[today][0], 0)
        history.read_file(db, today, live[today][0], net)
        history.read_file(db, self.folder('2030-03-04'), None, net)
        self.assertEqual(activity.days(db), ['2030-03-06', '2030-03-05', '2030-03-04'])
        rows = {r[1]: r[2:] for r in activity.names(db, '2030-03-05', dev)}
        t0 = int(w.t0)
        self.assertEqual(rows, {'a.zoom.us': (2, t0 - 60, t0 + 5, 1 << 9 | 1 << 10), 'news.example': (1, t0 + 7200, t0 + 7200, 1 << 12)})
        self.assertEqual([r[0] for r in activity.names(db, '2030-03-04')], [dev])
        self.assertEqual(activity.who(db, '2030-03-05')[dev], ('00:11:22:33:44:55', 'Old-name'))
        # what the pages show
        page = report.to_html(devices.day_blocks(db, '2030-03-05'), '/api/hassio_ingress/x')
        self.assertIn('<a href="/api/hassio_ingress/x/d/2030-03-05/%s">Old-name</a>' % dev, page)
        self.assertIn('Zoom, news.example', page)
        bl = devices.device_blocks(db, '2030-03-05', dev)
        self.assertIn(['Zoom', 'Messages and calls', '2', '09:59', '10:00', '9-10', 'a.zoom.us'], [r for b in bl if b[0] == 'table' for r in b[2]])
        self.assertTrue(pdf.blocks_to_pdf(devices.device_blocks(db, '2030-03-05', dev, full=False)).startswith(b'%PDF'))
        self.assertIn('No lookups', report.to_html(devices.device_blocks(db, '2030-03-05', '192.168.50.99')))
        activity.prune(db, 1, w.t0 + 86400)
        self.assertEqual(activity.days(db), ['2030-03-06', '2030-03-05'])

    def test_lookups_alone_do_not_wear_the_card(self):
        self.addCleanup(setattr, watcher, 'STATE', watcher.STATE)
        watcher.STATE = os.path.join(TMP, 'quiet-state.json')
        w = self.live()
        w.st['tails']['h|names|unbound.log'] = {'file': 'x', 'pos': 1}
        w.save(w.t0, w.state())
        for at, writes in ((5, False), (55, False), (61, True)):
            os.remove(watcher.STATE) if os.path.exists(watcher.STATE) else None
            before = w.state()
            w.st['tails']['h|names|unbound.log']['pos'] += 100
            w.save(w.t0 + at, before)
            self.assertEqual(os.path.exists(watcher.STATE), writes)
        os.remove(watcher.STATE)
        before = w.state()
        w.st['leases']['192.168.50.61'] = {}
        w.save(w.t0 + 62, before)  # anything else is saved at once
        self.assertTrue(os.path.exists(watcher.STATE))

    def test_report_tables(self):
        evs = [{'ts': 1000 + i, 'dev': d, 'other': '198.51.100.7', 'sid': '7', 'sig': 'Some rule', 'sev': 2} for i, d in enumerate(('192.168.50.60', '192.168.50.61'))]
        dns = [{'ts': 1000, 'kind': 'doh', 'label': 'DoH', 'src': '192.168.50.60', 'dst': '203.0.113.9'}]
        d = {'heading': 'Alerts today', 'events': evs, 'detect_events': dns, 'now': 2000, 'leases': {'192.168.50.60': {'mac': 'aa:bb:cc:00:00:07', 'name': 'Tablet'}}}
        bl = report.blocks(d)
        self.assertEqual([b[1] for b in bl if b[0] == 'h'], ['What happened', 'Rules', 'Encrypted DNS close to the alerts', 'Raw log'])
        what, rules = [b for b in bl if b[0] == 'table']
        self.assertEqual([c for c, _w in what[1]], ['Level', 'Alert', 'Device', 'MAC', 'Where to', 'App or service', 'Hits', 'Time'])
        self.assertEqual([m['t'] for m in what[2][0][3]['list']], ['aa:bb:cc:00:00:07', 'unknown'])
        self.assertEqual([c for c, _w in rules[1]], ['Level', 'Rule', 'Device', 'Meaning', 'Sure'])
        self.assertEqual((rules[2][0][0], [x['t'] for x in rules[2][0][2]['list']]), ({'level': 'Medium'}, ['192.168.50.60', '192.168.50.61']))
        # encrypted DNS is folded on Alerts and summaries, open on the report of one device, and always a table in the PDF
        folded = '<details><summary>1 DoH connection from 1 device</summary>'
        for title, fold in (('Alerts today', True), ('Daily summary', True), ('Weekly summary', True), ('High severity alert', False)):
            self.assertEqual(folded in report.render_data(dict(d, heading=title)), fold)
        self.assertNotIn(folded, report.render_data(dict(d, heading=None, title='Alerts for device 192.168.50.60 since Sun 08:15')))
        self.assertTrue(pdf.blocks_to_pdf(bl).startswith(b'%PDF'))

    def test_names_of_the_own_network(self):
        a = apps.shared()
        self.assertEqual([a.find(n) for n in ('printer', 'nas.local')], [('Local network', apps.SYSTEM)] * 2)
        v2 = apps.parse_v2fly('lists:\n  - name: apple-pki\n    rules:\n      - "domain:certs.example"\n  - name: primevideo\n    rules:\n      - "domain:pv.example"\n')
        self.assertEqual((v2['certs.example'][1], v2['pv.example'][0]), (apps.SYSTEM, 'Prime Video'))

    def test_hours_text(self):
        self.assertEqual(activity.hours_text(1 << 0 | 7 << 7 | 1 << 14 | 15 << 20), '0, 7-9, 14, 20-23')

    def test_old_report_title_is_whole(self):
        head = report.blocks({'title': 'Alerts for 192.168.50.60 since Sun 08:15', 'events': [], 'now': 1000})[0]
        self.assertEqual(head[1], 'Alerts for 192.168.50.60 since Sun 08:15')
        self.assertEqual(report.blocks({'title': 'Daily summary: Sat 08:00 to Sun 08:00', 'events': [], 'now': 1000})[0][1], 'Daily summary')

    def test_config_has_every_option(self):
        """Every option in config.yaml has a default and a translation. Plain text checks: no YAML parser here."""
        with open(os.path.join(ROOT, 'cryslog', 'config.yaml')) as f:
            schema = f.read().split('\nschema:\n')[1]
        with open(os.path.join(ROOT, 'cryslog', 'translations', 'en.yaml')) as f:
            texts = f.read()
        for k in set(re.findall(r'^    ([a-z_]+):', schema, re.M)) - {'kind', 'label'}:
            self.assertIn(k, common.DEFAULTS)
            self.assertIn('      %s:\n        name: ' % k, texts)

    def test_random_mac(self):
        self.assertTrue(lookup.is_random_mac('aa:bb:cc:00:00:01'))
        self.assertFalse(lookup.is_random_mac('00:11:22:33:44:55'))


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
