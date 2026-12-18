"""Offline tests with made-up addresses. Run: python3 -m unittest discover -s tests"""
import gzip
import json
import os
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

import lookup  # noqa: E402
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
        cls.w = watcher.Watcher(OPTS)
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

    def test_alerts_counted_and_device_push(self):
        self.assertEqual(self.w.st['dev']['192.168.50.30']['total'], 8)
        titles = [p[0][0] for p in self.pushes]
        self.assertIn('Device 192.168.50.30: 5 flagged connection attempts', titles)

    def test_dhcp_and_detect(self):
        self.assertEqual(self.w.st['leases']['192.168.50.30']['name'], 'Phone')
        self.assertEqual(len(self.w.st['detect_events']), 2)

    def test_summary_and_report(self):
        self.w.summary(now=time.mktime(time.strptime(DAY + ' 08:01', '%Y-%m-%d %H:%M')))
        a, k = [p for p in self.pushes if p[0][0] == 'Network security daily summary'][-1]
        panel = k['panel']
        self.assertIn('[Open detailed report](/app/abc_cryslog)', panel)
        self.assertIn('Device 192.168.50.30 (Phone)', panel)
        summ_label = report.meta([n for n in report.list_reports() if n.endswith('-summary.html')][0])['label']
        self.assertEqual(summ_label, 'Daily summary: 8 alerts from 192.168.50.30 (Phone); 1 DoH connection from 1 device')
        names = report.list_reports()
        summ = [n for n in names if n.endswith('-summary.html')]
        self.assertTrue(summ)
        self.assertFalse(os.path.exists(os.path.join(os.environ['SSM_DATA'], 'reports', summ[0])))  # saved as data
        self.assertIn('data', report.meta(summ[0]))
        html = report.body(summ[0])
        self.assertIn('tracker.example-ads.cc', html)
        self.assertIn('Note: Test ad network; Example Ads: Advertising (tracker list)', html)
        self.assertIn('Example Ads: Advertising (tracker list)', html)
        self.assertIn('Guest phone', html)
        self.assertIn('randomized', html)
        self.assertIn('<h2>Raw Logs</h2>', html)
        self.assertIn('Encrypted DNS (DoH/DoT) since the last summary', html)
        self.assertIn('8 lines, one per alert above,', html)
        # only one raw line per alert: later alerts from the same device are not pulled in
        e0 = self.w.st['events'][0]
        self.assertEqual(len(report.raw_excerpt(e0['file'], e0['off'], e0['dev'], e0['sid'], 3)[1]), 3)
        # DoH from the same device 5 minutes later is shown; the other device 3 hours later is not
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
        self.assertEqual(report.meta(new[0])['label'], 'Daily summary: no alerts; 3 DoH connections from 1 device')
        html = report.body(new[0])
        self.assertIn('Encrypted DNS (DoH/DoT) since the last summary', html)
        self.assertIn('192.168.50.31 (Guest iPhone)', html)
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
        self.assertEqual(w.pushes[0][0][0], 'Network security weekly summary')
        new = sorted(set(report.list_reports()) - before)
        self.assertEqual(report.meta(new[0])['label'], 'Weekly summary: no alerts; 1 DoH connection from 1 device')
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
        self.assertEqual(m['label'], 'Found in earlier logs: 3 alerts from 192.168.50.40 (Tablet)')
        html = report.body(written[0])
        self.assertIn('old2.example-ads.cc', html)
        self.assertIn('3 lines, one per alert above', html)  # raw lines found again in the .gz file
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
        self.assertIn('Source Device', html)
        self.assertNotIn('old layout', html)
        self.assertIn('Device alert:', report.meta(old)['label'])
        self.assertEqual(report.body(gone), '<p>alerts no longer known</p>')  # kept as it was
        ancient = '20200101-000000-device-192.168.50.30.html'
        with open(os.path.join(rdir, ancient[:-5] + '.json'), 'w') as f:
            json.dump({'ts': time.mktime(time.strptime('2020-01-01', '%Y-%m-%d')), 'data': {'events': []}}, f)
        report.prune(30, ts)
        self.assertNotIn(ancient, report.list_reports())
        self.assertIn(old, report.list_reports())
        for n in (old[:-5] + '.json', gone):
            os.remove(os.path.join(rdir, n))

    def test_server_and_pdf(self):
        if not report.list_reports():
            self.test_summary_and_report()
        t = threading.Thread(target=server.main, daemon=True)
        t.start()
        time.sleep(0.5)
        body = urllib.request.urlopen('http://127.0.0.1:18099/').read().decode()
        self.assertIn('<h1>Latest</h1>', body)
        self.assertIn('Source Device', body)
        self.assertIn('/history', body)
        hist = urllib.request.urlopen('http://127.0.0.1:18099/history').read().decode()
        self.assertIn('<h1>History</h1>', hist)
        modal = urllib.request.urlopen('http://127.0.0.1:18099/h/%s' % report.list_reports()[0]).read().decode()
        self.assertIn('class="modal"', modal)
        self.assertIn('Download PDF', modal)
        name = report.list_reports()[0]
        data = urllib.request.urlopen('http://127.0.0.1:18099/pdf/%s.pdf' % name).read()
        self.assertTrue(data.startswith(b'%PDF-1.4') and data.rstrip().endswith(b'%%EOF'))
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen('http://127.0.0.1:18099/r/../../etc/passwd')

    def test_pdf_structure(self):
        data = pdf.html_to_pdf('<h1>T (x)</h1>' + '<p>line</p>' * 200, 'T')
        self.assertRegex(data, rb'/Count [2-9]')
        xref = int(data.rsplit(b'startxref\n', 1)[1].split(b'\n')[0])
        self.assertTrue(data[xref:].startswith(b'xref'))

    def test_conf(self):
        conf = render_conf.render({'listen_port': 6514, 'allowed_senders': ['192.168.50.1', 'fd00::1/128']})
        self.assertIn('netmask("192.168.50.1/32") or netmask6("fd00::1/128")', conf)
        self.assertIn('peer-verify(required-trusted)', conf)
        self.assertIn('$(sanitize ${HOST})', conf)

    def test_entry_scripts_start_isolated(self):
        import subprocess
        for name in ('watcher.py', 'server.py', 'render_conf.py'):
            path = os.path.join(ROOT, 'cryslog', 'app', name)
            args = [sys.executable, '-I', path, '--check'] if name != 'render_conf.py' else [sys.executable, '-I', '-c', 'import ast;ast.parse(open(%r).read())' % path]
            r = subprocess.run(args, capture_output=True, text=True, cwd='/')
            self.assertEqual(r.returncode, 0, name + ': ' + r.stderr)

    def test_ingress_port_matches(self):
        with open(os.path.join(ROOT, 'cryslog', 'config.yaml')) as f:
            self.assertIn('ingress_port: 8653', f.read())
        with open(os.path.join(ROOT, 'cryslog', 'app', 'server.py')) as f:
            self.assertIn("'SSM_PORT', '8653'", f.read())

    def test_random_mac(self):
        self.assertTrue(lookup.is_random_mac('aa:bb:cc:00:00:01'))
        self.assertFalse(lookup.is_random_mac('00:11:22:33:44:55'))


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
