"""Which site was a flagged address? Matches alerts with the names the same device just looked up.

The gateway's DNS log (Unbound with "Log Queries", or dnsmasq) says which device asked for which name.
When a device connects to a flagged address, the names it asked for shortly before are resolved again
through the gateway. A name that has the flagged address is the site; anything else stays unconfirmed.
Names go to your own gateway only, never to another service.
"""
import collections
import ipaddress
import os
import re
import socket
import struct
import time

from common import log

RE_UNBOUND = re.compile(r'(?:query|info): ([0-9a-fA-F.:]+) (\S+?)\.? (?:A|AAAA|HTTPS) IN\s*$')
RE_DNSMASQ = re.compile(r'query\[(?:A|AAAA|HTTPS|type=65)\] (\S+) from ([0-9a-fA-F.:]+)')
KEEP = 600          # seconds a looked-up name stays a candidate
MAX_NAMES = 300     # per device
CANDIDATES = 12     # names checked per alert
CACHE = 300

# Names that only one kind of device asks for. Shown as "likely ...", never as a fact.
DEVICE_HINTS = (
    (re.compile(r'(^|\.)ftvpes(-[a-z]+)?\.amazon\.com$'), 'Fire TV'),
    (re.compile(r'\.(lgtvsdp|lgtvcommon)\.com$'), 'LG TV'),
    (re.compile(r'\.samsungcloudsolution\.(com|net)$'), 'Samsung TV'),
    (re.compile(r'\.sr\.roku\.com$'), 'Roku'),
)


def parse_query(line):
    """(device, name) from a DNS log line, or None."""
    m = RE_UNBOUND.search(line)
    if m:
        return m.group(1), m.group(2).lower()
    m = RE_DNSMASQ.search(line)
    if m:
        return m.group(2), m.group(1).lower().rstrip('.')
    return None


def device_hint(name):
    for rx, what in DEVICE_HINTS:
        if rx.search(name):
            return what
    return None


class Lookups:
    """Names each device asked for in the last few minutes (memory only, never saved)."""

    def __init__(self):
        self.dev = {}

    def add(self, dev, name, ts):
        q = self.dev.setdefault(dev, collections.deque(maxlen=MAX_NAMES))
        q.append((ts, name))

    def recent(self, dev, ts, limit=CANDIDATES):
        """Different names asked for before ts (log times are whole seconds), newest first."""
        out = []
        for t, name in reversed(self.dev.get(dev, ())):
            if t > ts + 1 or name in out or name.endswith('.arpa'):
                continue
            if t < ts - KEEP or len(out) >= limit:
                break
            out.append(name)
        return out

    def prune(self, now):
        for dev in [d for d, q in self.dev.items() if not q or q[-1][0] < now - 2 * KEEP]:
            del self.dev[dev]


def _packet(name, qtype, qid):
    labels = b''.join(bytes([len(p)]) + p for p in name.encode('idna' if not name.isascii() else 'ascii').split(b'.'))
    return struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0) + labels + b'\0' + struct.pack('>HH', qtype, 1)


def _skip_name(data, i):
    while True:
        n = data[i]
        if n >= 0xC0:
            return i + 2
        if n == 0:
            return i + 1
        i += n + 1


def parse_answer(data, qid):
    """Addresses in a DNS answer packet."""
    rid, flags, qd, an = struct.unpack('>HHHH', data[:8])
    if rid != qid or not flags & 0x8000:
        return []
    i = 12
    for _ in range(qd):
        i = _skip_name(data, i) + 4
    out = []
    for _ in range(an):
        i = _skip_name(data, i)
        rtype, _cls, _ttl, n = struct.unpack('>HHIH', data[i:i + 10])
        i += 10
        if (rtype, n) in ((1, 4), (28, 16)):
            out.append(str(ipaddress.ip_address(data[i:i + n])))
        i += n
    return out


class Resolver:
    """Asks the gateway for a name's addresses and remembers which names it asked for."""

    def __init__(self, server, timeout=1.5):
        self.server = server
        self.timeout = timeout
        self.cache = {}
        self.asked = {}

    def addresses(self, name, v6=False):
        now = time.time()
        hit = self.cache.get((name, v6))
        if hit and now - hit[0] < CACHE:
            return hit[1]
        self.asked[name] = now
        out = []
        try:
            fam = socket.AF_INET6 if ':' in self.server else socket.AF_INET
            qid = int.from_bytes(os.urandom(2), 'big')
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(self.timeout)
                s.connect((self.server, 53))
                s.send(_packet(name, 28 if v6 else 1, qid))
                out = parse_answer(s.recv(4096), qid)
        except (OSError, ValueError, IndexError, struct.error) as e:
            log('name check: %s via %s failed: %s' % (name, self.server, e))
        self.cache[(name, v6)] = (now, out)
        if len(self.cache) > 500:
            self.cache = {k: v for k, v in self.cache.items() if now - v[0] < CACHE}
            self.asked = {k: t for k, t in self.asked.items() if now - t < CACHE}
        return out

    def asked_recently(self, name, now, within=120):
        return now - self.asked.get(name, 0) < within

    def own_address(self):
        """This host's address towards the gateway; no packet is sent."""
        try:
            fam = socket.AF_INET6 if ':' in self.server else socket.AF_INET
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.connect((self.server, 53))
                return s.getsockname()[0]
        except OSError:
            return ''


def find_site(names, address, resolver):
    """The first of these names that has this address, or None."""
    for name in names:
        if address in resolver.addresses(name, ':' in address):
            return name
    return None
