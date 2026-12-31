"""Shared paths, options and helpers for the watcher, reports and report server."""
import ipaddress
import json
import os
import time
import urllib.request
from datetime import datetime

DATA = os.environ.get('SSM_DATA', '/data')
CONFIG = os.environ.get('SSM_CONFIG', '/config')
LOG_ROOT = os.environ.get('SSM_LOG_ROOT', '/share/syslog')
OPTIONS = os.environ.get('SSM_OPTIONS', os.path.join(DATA, 'options.json'))
STATE = os.path.join(DATA, 'state.json')
REPORTS = os.path.join(DATA, 'reports')
TRACKERS = os.path.join(DATA, 'trackers.json')
NOTES = os.path.join(CONFIG, 'notes.json')

DEFAULTS = {
    'listen_port': 6514,
    'allowed_senders': [],
    'lan_networks': [],
    'gateway_addresses': [],
    'phone_notifications': True,
    'daily_summary': True,
    'notify_service': '',
    'push_threshold': 5,
    'quiet_hours': 6,
    'one_per_day': True,
    'combine_minutes': 15,
    'show_app': True,
    'app_lists': True,
    'activity_days': 30,
    'summary_period': 'daily',
    'summary_weekday': 'monday',
    'summary_hour': 8,
    'summary_push': 'alerts',
    'log_retention_days': 90,
    'report_retention_days': 30,
    'context_minutes': 15,
    'detect_rules': [],
    'tracker_list': True,
    'tracker_list_url': 'https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json',
}


def log(msg):
    print(time.strftime('%Y-%m-%d %H:%M:%S'), msg, flush=True)


def flatten(saved):
    """The Configuration tab has sections; the code uses plain option names."""
    out = {}
    for k, v in saved.items():
        out.update(v if isinstance(v, dict) else {k: v})
    return out


def load_options():
    opts = dict(DEFAULTS)
    try:
        with open(OPTIONS) as f:
            opts.update(flatten(json.load(f) or {}))
    except (OSError, ValueError) as e:
        log('options not readable (%s), using defaults' % e)
    return opts


class Net:
    """Decides which side of an alert is the local device."""

    def __init__(self, opts):
        self.lans = []
        for n in opts.get('lan_networks') or []:
            try:
                self.lans.append(ipaddress.ip_network(n.strip(), strict=False))
            except ValueError:
                log('ignoring invalid lan_networks entry %r' % n)
        self.gateways = set()
        for g in opts.get('gateway_addresses') or []:
            try:
                self.gateways.add(str(ipaddress.ip_address(g.strip())))
            except ValueError:
                log('ignoring invalid gateway_addresses entry %r' % g)

    def is_local(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if self.lans:
            return any(a in n for n in self.lans)
        return a.is_private and not a.is_loopback and not a.is_link_local

    def device_side(self, src, dst):
        """Returns (device, other end) or (None, None) when neither side is a local device."""
        if self.is_local(src) and src not in self.gateways:
            return src, dst
        if self.is_local(dst) and dst not in self.gateways:
            return dst, src
        return None, None


def parse_ts(text):
    """Parses EVE or ISO syslog timestamps to epoch seconds; None when unparseable."""
    if not text:
        return None
    for fmt in ('%Y-%m-%dT%H:%M:%S.%f%z', '%Y-%m-%dT%H:%M:%S%z'):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            pass
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def hm(t, fmt='%a %H:%M'):
    return time.strftime(fmt, time.localtime(t)) if t else '?'


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, obj):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def call(base, path, body=None, method=None):
    """A request to the Supervisor or, through it, to Home Assistant."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers={
        'Authorization': 'Bearer ' + os.environ.get('SUPERVISOR_TOKEN', ''), 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode() or 'null')


def supervisor(path, body=None, method=None):
    return call('http://supervisor', path, body, method)


def set_time_zone():
    """Uses Home Assistant's time zone for this process."""
    try:
        os.environ['TZ'] = call('http://supervisor/core/api', '/config')['time_zone']
        time.tzset()
    except Exception as e:
        log('time zone lookup failed: %s' % e)
