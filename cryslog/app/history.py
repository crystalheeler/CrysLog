#!/usr/bin/env python3
"""Reads the DNS logs that were stored before the watcher started counting lookups, once per file.

Started by run.sh with the lowest priority, newest day first. Each file is added in one transaction
and marked as done, so a restart goes on with the next file and nothing is counted twice.
"""
import glob
import gzip
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves the script folder out
import activity
import names
from common import LOG_ROOT, Net, load_options, log, parse_ts, set_time_zone
from watcher import DHCP_LOGS, DNS_LOGS, parse_dhcp

REST = 0.02  # seconds of rest after every 2,000 lines


def read(path, end, handler, needle):
    """Feeds the lines of path (or path.gz) that contain needle, up to byte end (None: all)."""
    for p, opener in ((path, open), (path + '.gz', gzip.open)):
        if not os.path.exists(p):
            continue
        pos = 0
        with opener(p, 'rb') as f:
            for i, raw in enumerate(f):
                pos += len(raw)
                if end is not None and pos > end:
                    break
                if needle in raw:
                    handler(raw.decode('utf-8', 'replace').rstrip('\n'))
                if i % 2000 == 1999:
                    time.sleep(REST)
        return


def read_file(db, path, end, net):
    count = activity.Counter()

    def dns(line):
        hit = names.parse_query(line)
        ts = hit and net.is_local(hit[0]) and not hit[1].endswith('.arpa') and parse_ts(line.split(' ', 1)[0])
        if ts:
            count.add(hit[0], hit[1], ts)

    def dhcp(line):
        ip, mac, name = parse_dhcp(line)
        ts = ip and parse_ts(line.split(' ', 1)[0])
        if ts:
            old = count.who.get((time.strftime('%Y-%m-%d', time.localtime(ts)), ip)) or ('', '')
            count.seen(ip, mac.lower(), name or (old[1] if old[0] == mac.lower() else ''), ts)

    read(path, end, dns, b'quer')
    for other in DHCP_LOGS:
        read(os.path.join(os.path.dirname(path), other), None, dhcp, b'DHCP')
    rows = count.flush(db)
    db.execute('INSERT INTO files VALUES(?,0,1) ON CONFLICT DO UPDATE SET done=1', (path,))
    db.commit()
    return rows


def main():
    opts = load_options()
    set_time_zone()
    keep = int(opts.get('activity_days', 30))
    if not keep:
        return
    db, net = activity.connect(), Net(opts)
    for _ in range(120):  # the watcher first notes from where it reads today's files
        today = time.strftime('%Y-%m-%d')
        if any(r[0].split(os.sep)[-2] == today for r in db.execute('SELECT path FROM files')):
            break
        time.sleep(5)
    first = time.strftime('%Y-%m-%d', time.localtime(time.time() - keep * 86400))
    found = set()
    for name in DNS_LOGS:
        for p in glob.glob(os.path.join(LOG_ROOT, '*', '*', name + '*')):
            p = p[:-3] if p.endswith('.gz') else p
            if os.path.basename(p) == name and first <= p.split(os.sep)[-2] <= today:
                found.add(p)
    known = {r[0]: r[1:] for r in db.execute('SELECT path, live_from, done FROM files')}
    todo = [p for p in found if not known.get(p, (0, 0))[1]]
    for p in sorted(todo, key=lambda p: p.split(os.sep)[-2], reverse=True):
        live = known.get(p)
        if not live and p.split(os.sep)[-2] == today:
            continue  # the watcher has only just found it and reads all of it
        t0 = time.time()
        try:
            rows = read_file(db, p, live[0] if live else None, net)
            log('earlier lookups: %s read, %d names in %d s' % (p, rows, time.time() - t0))
        except Exception as e:
            db.rollback()
            log('earlier lookups: %s failed: %s' % (p, e))


if __name__ == '__main__':
    if '--check' in sys.argv:
        sys.exit(0)
    main()
