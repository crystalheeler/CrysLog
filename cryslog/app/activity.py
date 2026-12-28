"""Which sites each device looked up, and when: one row per day, device and name.

Kept in a small SQLite file (Python standard library). Only the looked-up name, how often, the
first and last time and the hours of the day are kept, never the content. Apps are named when a
page is shown, so better lists also improve earlier days. Nothing leaves this host.
"""
import os
import sqlite3
import time

from common import DATA

DB = os.path.join(DATA, 'activity.db')
SCHEMA = """
CREATE TABLE IF NOT EXISTS use(day TEXT, dev TEXT, name TEXT, n INTEGER, first INTEGER, last INTEGER, hours INTEGER,
    PRIMARY KEY(day, dev, name)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS who(day TEXT, dev TEXT, mac TEXT, name TEXT, PRIMARY KEY(day, dev)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, live_from INTEGER, done INTEGER) WITHOUT ROWID;
"""


def connect():
    db = sqlite3.connect(DB, timeout=60)
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('PRAGMA synchronous=NORMAL')
    db.executescript(SCHEMA)
    return db


def remove():
    """Deletes everything that was kept, for when the option is turned off."""
    for end in ('', '-wal', '-shm'):
        try:
            os.remove(DB + end)
        except OSError:
            pass


class Counter:
    """Collects lookups in memory and adds them to the database in one go."""

    def __init__(self):
        self.rows = {}
        self.who = {}
        self._day = (0, 0, '')

    def _when(self, ts):
        """(day, hour) in local time; cached per hour, because this runs for every lookup."""
        lo, hi, val = self._day
        if not lo <= ts < hi:
            lt = time.localtime(ts)
            lo = int(ts) - lt.tm_min * 60 - lt.tm_sec
            hi, val = lo + 3600, (time.strftime('%Y-%m-%d', lt), lt.tm_hour)
            self._day = (lo, hi, val)
        return val

    def add(self, dev, name, ts):
        """A phone asks for the IPv4 address, the IPv6 address and more at once: that is one lookup."""
        day, hour = self._when(ts)
        ts = int(ts)
        r = self.rows.get((day, dev, name))
        if r is None:
            self.rows[(day, dev, name)] = [1, ts, ts, 1 << hour]
            return
        if abs(ts - r[2]) > 1:
            r[0] += 1
        r[1], r[2] = min(r[1], ts), max(r[2], ts)
        r[3] |= 1 << hour

    def seen(self, dev, mac, name, ts):
        self.who[(self._when(ts)[0], dev)] = (mac or '', name or '')

    def flush(self, db):
        """Adds everything to db; the caller commits."""
        db.executemany('INSERT INTO use VALUES(?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n, first=min(first,excluded.first), '
                       'last=max(last,excluded.last), hours=hours|excluded.hours', [k + tuple(v) for k, v in self.rows.items()])
        db.executemany("INSERT INTO who VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET mac=excluded.mac, "
                       "name=CASE excluded.name WHEN '' THEN name ELSE excluded.name END", [k + v for k, v in self.who.items()])
        n = len(self.rows)
        self.rows, self.who = {}, {}
        return n


def follow(db, path, pos):
    """The watcher reads path from pos on; the part before it is left to history.py."""
    db.execute('INSERT OR IGNORE INTO files VALUES(?,?,?)', (path, pos, 0 if pos else 1))


def prune(db, days, now):
    old = time.strftime('%Y-%m-%d', time.localtime(now - days * 86400))
    for table in ('use', 'who'):
        db.execute('DELETE FROM %s WHERE day < ?' % table, (old,))
    db.commit()


# ---------- reading ----------
def days(db):
    return [r[0] for r in db.execute('SELECT DISTINCT day FROM use ORDER BY day DESC')]


def devices(db, day):
    """{device: (names, lookups, first, last)} of a day."""
    return {r[0]: r[1:] for r in db.execute('SELECT dev, count(*), sum(n), min(first), max(last) FROM use WHERE day=? GROUP BY dev', (day,))}


def names(db, day, dev=None):
    """(device, name, lookups, first, last, hours) rows of a day."""
    q, a = 'SELECT dev, name, n, first, last, hours FROM use WHERE day=?', [day]
    if dev:
        q, a = q + ' AND dev=?', a + [dev]
    return db.execute(q, a).fetchall()


def who(db, day):
    """{device: (mac, name)}: the newest entry up to that day."""
    return {r[0]: r[1:] for r in db.execute('SELECT dev, mac, name FROM who WHERE day<=? ORDER BY day', (day,))}


def hours_text(mask):
    """Hours of the day as ranges: '7-9, 14, 20-23' (24-hour clock)."""
    out, h = [], 0
    while h < 24:
        if mask >> h & 1:
            end = h
            while end < 23 and mask >> (end + 1) & 1:
                end += 1
            out.append(str(h) if end == h else '%d-%d' % (h, end))
            h = end
        h += 1
    return ', '.join(out)
