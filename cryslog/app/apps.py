"""Turns a looked-up name into an app or service and a category.

Sources; the longest matching domain wins, and on a tie the first of these:
1. "apps" in the local notes file, which the user edits.
2. CrysLog's own list (apps.txt).
3. Open lists, downloaded once a week over HTTPS when app_lists is on, and only checked locally:
   ai-service-indicators (CC BY 4.0), AdGuard HostlistsRegistry services (GPL-3.0) and
   v2fly domain-list-community (MIT). They are not part of CrysLog and not redistributed with it.
4. The tracker list (lookup.py), for a category only.
"App" means the service that the name belongs to; several apps can use the same service.
"""
import csv
import io
import json
import os
import re
import time
import urllib.request

import lookup
from common import DATA, LOG_ROOT, log, read_json, write_json

APPS = os.path.join(DATA, 'apps.json')
OWN = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'apps.txt')
AI_URL = 'https://raw.githubusercontent.com/synapticcybersecurity/ai-service-indicators/main/data/ai_services.csv'
ADGUARD_URL = 'https://raw.githubusercontent.com/AdguardTeam/HostlistsRegistry/main/assets/services.json'
V2FLY_URL = 'https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat_plain.yml'
MAX_BYTES = 20 << 20
REFRESH_EVERY = 7 * 86400
FORMAT = 2  # raise when parsing changes, so that lists are fetched again after an update

LOCAL = ('.local', '.lan', '.home', '.internal', '.home.arpa', '.localdomain')

ADS, SYSTEM, CDN = 'Ads and tracking', 'System', 'Content delivery'
BACKGROUND = (ADS, SYSTEM, CDN)  # traffic that nobody asked for; listed apart

ADGUARD_GROUPS = {'ai': 'AI', 'cdn': CDN, 'dating': 'Dating', 'gambling': 'Gambling', 'gaming': 'Games', 'hosting': 'Web hosting',
                  'messenger': 'Messages and calls', 'privacy': 'VPN and privacy', 'shopping': 'Shopping', 'social_network': 'Social media',
                  'software': 'Software', 'streaming': 'Streaming'}
# The first list that has a domain names its category.
V2FLY_CATEGORIES = (
    ('category-ads-all', ADS), ('category-ads', ADS), ('category-telemetry', ADS), ('category-consent-management', ADS), ('category-porn', 'Adult'),
    ('category-betting-ru', 'Gambling'), ('category-ai-!cn', 'AI'), ('category-ai-cn', 'AI'), ('category-vpnservices', 'VPN and privacy'),
    ('category-anticensorship', 'VPN and privacy'), ('category-proxy-tunnels', 'VPN and privacy'), ('category-doh', 'Encrypted DNS'),
    ('category-remote-control', 'Remote access'), ('category-public-tracker', 'File sharing'), ('category-pt', 'File sharing'),
    ('category-cryptocurrency', 'Cryptocurrency'), ('category-password-management', 'Password manager'), ('category-communication', 'Messages and calls'),
    ('category-voip', 'Messages and calls'), ('category-social-media-!cn', 'Social media'), ('category-social-media-cn', 'Social media'),
    ('category-games', 'Games'), ('category-game-platforms-download', 'Games'), ('category-netdisk-!cn', 'Cloud storage'),
    ('category-netdisk-cn', 'Cloud storage'), ('category-ntp', SYSTEM), ('category-stun', 'Messages and calls'), ('category-speedtest', 'Tools'),
    ('category-urlshortner', 'Short links'), ('category-android-app-download', 'App store'), ('category-antivirus', 'Security'),
    ('category-cdn-!cn', CDN), ('category-cdn-cn', CDN), ('category-ddns', 'Dynamic DNS'), ('category-ecommerce', 'Shopping'),
    ('category-finance', 'Banking and payments'), ('category-forums', 'Forums'), ('category-tech-media', 'News'), ('category-media', 'News'),
    ('category-entertainment', 'Streaming'), ('category-container', 'Developer'), ('category-dev', 'Developer'),
    ('category-scholar-!cn', 'Education'), ('category-browser-!cn', 'Software'))
# talkatone lists the ad companies that the app uses, not the app.
V2FLY_SKIP = re.compile(r'^(?:category-|geolocation-|tld-)|^(?:cn|private|gfw|greatfire|talkatone)$')
V2FLY_SYSTEM = re.compile(r'-pki$|^connectivity-check$')
NAMES = {'aws': 'Amazon Web Services', 'google-deepmind': 'Google AI', 'meta': 'Meta', 'mi': 'Xiaomi', 'hp': 'HP', 'hpe': 'HPE', 'ibm': 'IBM',
         'amd': 'AMD', 'nvidia': 'NVIDIA', 'lg': 'LG', 'imdb': 'IMDb', 'tmdb': 'TMDB', 'tvdb': 'TheTVDB', 'openai': 'OpenAI', 'ikea': 'IKEA', 'dhl': 'DHL',
         'ups': 'UPS', 'digicert': 'DigiCert', 'globalsign': 'GlobalSign', 'wordpress': 'WordPress', 'vk': 'VK', 'qcloud': 'Tencent Cloud',
         'aliyun': 'Alibaba Cloud', 'itunes': 'iTunes', 'msn': 'MSN', 'tplink': 'TP-Link', 'jsdelivr': 'jsDelivr', 'kfc': 'KFC', 'tiktok': 'TikTok', 'bytedance': 'ByteDance',
         'icloud': 'iCloud', 'nytimes': 'The New York Times', 'homedepot': 'Home Depot', 'foxnews': 'Fox News', 'wikimedia': 'Wikipedia', 'jquery': 'jQuery',
         'sslcom': 'SSL.com', 'pubmatic': 'PubMatic', 'openx': 'OpenX', 'cdn77': 'CDN77', 'primevideo': 'Prime Video'}


def pretty(ident):
    """A readable name for a v2fly list: 'apple-update' -> 'Apple Update', 'bbc' -> 'BBC'."""
    if ident in NAMES:
        return NAMES[ident]
    words = ident.replace('-pki', '-certificates').split('-')
    return ' '.join(w.upper() if len(w) <= 3 and len(words) == 1 else w[:1].upper() + w[1:] for w in words)


def parse_own(text):
    out = {}
    for line in text.splitlines():
        part = [p.strip() for p in line.split('|')]
        if len(part) == 3 and not line.startswith('#'):
            for d in part[2].split():
                out[d] = [part[0], part[1]]
    return out


def parse_ai(text):
    """Whole services only: hosts of one domain with different services keep their own rows."""
    out = {}
    for row in csv.DictReader(io.StringIO(text)):
        host = (row.get('host_pattern') or '').strip().lower()
        d = host[2:] if host.startswith('*.') else host
        if d and '*' not in d and '.' in d and row.get('service'):
            hit = [row['service'].strip(), ADS if row.get('role') == 'telemetry' else 'AI']
            if host.startswith('*.'):
                out.setdefault(d, hit)
            else:
                out[d] = hit
    return out


def parse_adguard(data):
    out = {}
    for s in data.get('blocked_services') or []:
        for r in s.get('rules') or []:
            m = re.match(r'^\|\|([a-z0-9.-]+\.[a-z0-9-]+)\^$', r)
            if m and s.get('name'):
                out[m.group(1)] = [s['name'], ADGUARD_GROUPS.get(s.get('group'), '')]
    return out


def parse_v2fly(text):
    """domain -> [name, category]. A domain in several lists belongs to the shortest, most specific one."""
    lists, cur = {}, None
    for line in text.splitlines():
        if line.startswith('  - name: '):
            cur = lists.setdefault(line[10:].strip().strip('"'), {})
        elif line.startswith('      - ') and cur is not None:
            kind, _, rest = line[8:].strip().strip('"').partition(':')
            if kind in ('domain', 'full'):
                d, _, attrs = rest.partition(':')
                cur[d.lower()] = '@ads' in attrs or '@telemetry' in attrs
    cats = {}
    for ident, cat in V2FLY_CATEGORIES:
        for d in lists.get(ident, ()):
            cats.setdefault(d, cat)
    out, size = {}, {}
    for ident, domains in lists.items():
        if V2FLY_SKIP.search(ident):
            continue
        votes = {}
        for d in domains:
            if d in cats and cats[d] != ADS:
                votes[cats[d]] = votes.get(cats[d], 0) + 1
        usual = SYSTEM if V2FLY_SYSTEM.search(ident) else max(votes, key=votes.get) if votes and max(votes.values()) * 2 >= len(domains) else ''
        for d, ads in domains.items():
            if d not in size or len(domains) < size[d]:
                size[d] = len(domains)
                out[d] = [pretty(ident), ADS if ads else cats.get(d) or usual]
    for d, cat in cats.items():
        out.setdefault(d, ['', cat])
    return out


def _fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'cryslog'})
    with urllib.request.urlopen(req, timeout=60) as r:
        body = r.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError('list larger than %d bytes' % MAX_BYTES)
    return body.decode('utf-8')


def refresh(opts, now=None):
    """Downloads the lists when they are missing or a week old. A list that fails keeps its old copy."""
    if not opts.get('app_lists', True):
        return False
    now = now or time.time()
    old = read_json(APPS, {})
    if old.get('format') == FORMAT and now - old.get('tried', 0) < (REFRESH_EVERY if not old.get('failed') else 6 * 3600):
        return False
    new = {'format': FORMAT, 'tried': int(now), 'failed': False, 'lists': dict(old.get('lists') or {})}
    for key, url, parse in (('ai', AI_URL, parse_ai), ('adguard', ADGUARD_URL, lambda t: parse_adguard(json.loads(t))), ('v2fly', V2FLY_URL, parse_v2fly)):
        try:
            found = parse(_fetch(url))
            if not found:
                raise ValueError('no domains found')
            new['lists'][key] = found
            log('app list %s updated: %d domains' % (key, len(found)))
        except Exception as e:
            new['failed'] = True
            log('app list %s update failed: %s' % (key, e))
    write_json(APPS, new)
    return True


CREDIT = ('App names: CrysLog, AdGuard HostlistsRegistry (GPL-3.0), v2fly domain-list-community (MIT), '
          'ai-service-indicators by Synaptic Cybersecurity (CC BY 4.0).')


class Apps:
    """Names apps; reads the lists again when a file changes."""

    def __init__(self):
        with open(OWN, encoding='utf-8') as f:
            self.own = parse_own(f.read())
        self.stamp = None
        self.reload()

    def reload(self):
        stamp = tuple(_mtime(p) for p in (APPS, lookup.TRACKERS, lookup.NOTES))
        if stamp == self.stamp:
            return
        self.stamp = stamp
        saved = read_json(APPS, {}).get('lists') or {}
        mine = {}
        for d, text in lookup.load_notes()['apps'].items():
            name, _, cat = text.partition(',')
            mine[d] = [name.strip(), cat.strip()]
        self.sources = [mine, self.own] + [saved[k] for k in ('ai', 'adguard', 'v2fly') if saved.get(k)]
        self.trackers = lookup.load_trackers()
        self.local = LOCAL + local_domains()
        self.cache = {}

    def find(self, name):
        """(app, category); either can be ''."""
        hit = self.cache.get(name)
        if hit is None:
            if len(self.cache) > 20000:
                self.cache = {}
            hit = self.cache[name] = self._find(name)
        return hit

    def _find(self, name):
        app = cat = ''
        for suffix in lookup.suffixes(name):
            hits = [s[suffix] for s in self.sources if suffix in s]
            for h in hits:
                cat = cat or h[1]
            app = next((h[0] for h in hits if h[0]), '')
            if app:
                break
            t = self.trackers.get(suffix)
            if t and not cat and t[1] in ('Advertising', 'Analytics', 'FingerprintingGeneral', 'FingerprintingInvasive', 'Cryptomining', 'EmailAggressive'):
                cat = ADS
        if not app and not cat and ('.' not in name or ('.' + name).endswith(self.local)):
            return 'Local network', SYSTEM
        return app, cat

    def label(self, name):
        """'YouTube, Streaming', or '' when the lists don't know the name."""
        return ', '.join(x for x in self.find(name) if x)


def local_domains():
    """The home's own domain, from the names of the log senders: gate.my.house -> .my.house"""
    try:
        hosts = [h.lower() for h in os.listdir(LOG_ROOT) if os.path.isdir(os.path.join(LOG_ROOT, h))]
    except OSError:
        return ()
    return tuple('.' + h.split('.', 1)[1] for h in hosts if h.count('.') > 1 and not h.replace('.', '').isdigit())


def _mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0


_shared = None


def shared():
    """One set of lists per process."""
    global _shared
    if _shared is None:
        _shared = Apps()
    _shared.reload()
    return _shared


def base(host):
    """The registered part of a name, good enough for grouping (a.b.example.com -> example.com)."""
    p = host.split('.')
    n = 3 if len(p) > 2 and len(p[-1]) == 2 and len(p[-2]) <= 3 else 2
    return '.'.join(p[-n:])
