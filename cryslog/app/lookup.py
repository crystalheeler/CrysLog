"""Plain-English descriptions for domains, signatures and devices.

Sources, in order:
1. The local notes file (/config/notes.json), which the user edits.
2. A tracker list downloaded once a day over HTTPS (Disconnect's services.json by default),
   checked locally. Domains are never sent anywhere.
3. Built-in explanations of common rule families.
"""
import json
import os
import re
import time
import urllib.request

from common import CONFIG, NOTES, TRACKERS, log, read_json, write_json

NOTES_EXAMPLE = {
    "_help": "Plain-English notes shown on the detail reports. Keys are lower-case. "
             "Domains match the name and all its subdomains. Devices are matched by MAC address.",
    "domains": {"example-tracker.com": "Example: ad-tracking company. Harmless but noisy."},
    "signatures": {"2000000": "Example: what this rule means for your network."},
    "apps": {"example.com": "Example app, Streaming"},
    "devices": {"00:11:22:33:44:55": "Example: living-room TV"},
}
MAX_LIST_BYTES = 10 << 20
REFRESH_EVERY = 86400

FAMILIES = [
    ('ET DNS Query for .', 'A device looked up a name under a top-level domain that is often abused. '
                           'On its own this is usually harmless; check what the domain is.'),
    ('ET DNS', 'Unusual DNS activity. Check which name was looked up.'),
    ('ET POLICY', 'Allowed but noteworthy activity (policy rule), not proof of an attack.'),
    ('ET INFO', 'Informational rule: unusual but often legitimate traffic.'),
    ('ET HUNTING', 'Hunting rule: a weak signal worth a look, often legitimate.'),
    ('ET MALWARE', 'Traffic that matches a known malware pattern. Check the device.'),
    ('ET TROJAN', 'Traffic that matches a known trojan pattern. Check the device.'),
    ('ET MOBILE_MALWARE', 'Traffic that matches known mobile malware. Check the phone or tablet.'),
    ('ET CNC', 'Contact with a known malware command-and-control server. Check the device.'),
    ('ET BOTCC', 'Contact with a known botnet command-and-control address. Check the device.'),
    ('ET COINMINER', 'Cryptocurrency-mining traffic. Check the device for unwanted miners.'),
    ('ET PHISHING', 'Contact with a known phishing site.'),
    ('ET EXPLOIT', 'Traffic that looks like an exploit attempt.'),
    ('ET EXPLOIT_KIT', 'Contact with a known exploit kit.'),
    ('ET SCAN', 'Network scanning activity.'),
    ('ET ATTACK_RESPONSE', 'Traffic that looks like the response of a compromised system.'),
    ('ET TOR', 'Traffic to or from a Tor relay.'),
    ('ET DROP', 'Traffic with an address on the Spamhaus DROP list (hijacked or criminal networks).'),
    ('ET COMPROMISED', 'Traffic with an address listed as compromised.'),
    ('ET CINS', 'Traffic with an address on the CINS Army list of poorly reputed hosts.'),
    ('ET DSHIELD', 'Traffic with an address on the DShield block list of active attackers.'),
    ('ThreatFox', 'abuse.ch ThreatFox indicator: known malware infrastructure.'),
    ('URLhaus', 'abuse.ch URLhaus indicator: a site that hosts malware.'),
    ('SSLBL', 'abuse.ch SSL blacklist: a certificate or TLS fingerprint used by malware.'),
    ('Feodo', 'abuse.ch Feodo Tracker: known botnet command-and-control server.'),
]


def load_notes():
    if not os.path.exists(NOTES):
        try:
            os.makedirs(CONFIG, exist_ok=True)
            write_json(NOTES, {"domains": {}, "signatures": {}, "apps": {}, "devices": {}})
            write_json(os.path.join(CONFIG, 'notes.example.json'), NOTES_EXAMPLE)
            log('created an empty notes file at %s' % NOTES)
        except OSError as e:
            log('could not create notes file: %s' % e)
    raw = read_json(NOTES, {})
    out = {}
    for k in ('domains', 'signatures', 'apps', 'devices'):
        v = raw.get(k) if isinstance(raw, dict) else None
        out[k] = {str(a).lower().strip('.'): str(b) for a, b in (v or {}).items()} if isinstance(v, dict) else {}
    return out


def parse_disconnect(data):
    """Maps domain -> [company, category, homepage] from Disconnect's services.json."""
    out = {}
    cats = data.get('categories', {}) if isinstance(data, dict) else {}
    for cat, entities in cats.items():
        if not isinstance(entities, list):
            continue
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            for company, sites in ent.items():
                if not isinstance(sites, dict):
                    continue
                for home, domains in sites.items():
                    if not isinstance(domains, list):
                        continue
                    for d in domains:
                        if isinstance(d, str) and d:
                            out.setdefault(d.lower().strip('.'), [company, cat, home])
    return out


def refresh_trackers(opts, now=None):
    """Downloads the tracker list when it is missing or older than a day. Returns True on update."""
    if not opts.get('tracker_list', True):
        return False
    now = now or time.time()
    try:
        if now - os.path.getmtime(TRACKERS) < REFRESH_EVERY:
            return False
    except OSError:
        pass
    url = opts.get('tracker_list_url') or ''
    if not url.startswith('https://'):
        log('tracker list URL must use https, skipping: %r' % url)
        return False
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'cryslog'})
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read(MAX_LIST_BYTES + 1)
        if len(body) > MAX_LIST_BYTES:
            raise ValueError('list larger than %d bytes' % MAX_LIST_BYTES)
        mapping = parse_disconnect(json.loads(body.decode('utf-8')))
        if not mapping:
            raise ValueError('no domains found in list')
        write_json(TRACKERS, {'fetched': int(now), 'url': url, 'domains': mapping})
        log('tracker list updated: %d domains' % len(mapping))
        return True
    except Exception as e:  # keep the old copy on any failure
        log('tracker list update failed: %s' % e)
        try:
            os.utime(TRACKERS, (now - REFRESH_EVERY + 3600, now - REFRESH_EVERY + 3600))
        except OSError:
            pass
        return False


def load_trackers():
    return read_json(TRACKERS, {}).get('domains', {})


def suffixes(name):
    labels = name.lower().strip('.').split('.')
    for i in range(len(labels) - 1):
        yield '.'.join(labels[i:])


def describe_domain(name, notes, trackers):
    """Returns a list of description strings (may be empty)."""
    if not name:
        return []
    out = []
    for suf in suffixes(name):
        if suf in notes.get('domains', {}):
            out.append('Note: ' + notes['domains'][suf])
            break
    for suf in suffixes(name):
        hit = trackers.get(suf)
        if hit:
            out.append('%s: %s (tracker list)' % (hit[0], hit[1]))
            break
    return out


def explain_signature(sig, sid, notes):
    out = []
    note = notes.get('signatures', {}).get(str(sid))
    if note:
        out.append('Note: ' + note)
    for prefix, text in FAMILIES:
        if sig.startswith(prefix) or prefix in sig.split(' ')[:2]:
            out.append(text)
            break
    return out


SHORT = [  # (pattern, short name); \\1 is filled from the match
    (r'Poor Reputation IP', 'Poor Reputation IP'),
    (r'Spamhaus DROP Listed', 'Spamhaus Listed IP'),
    (r'Dshield Block Listed', 'DShield Listed IP'),
    (r'Known Compromised or Hostile Host', 'Known Compromised Host'),
    (r'Known (?:Malicious )?Tor (?:Exit|Relay)', 'Tor Network Node'),
    (r'DNS Query (?:for|to)(?: an?)? \*?(\.[a-z0-9-]+) (?:TLD|domain)', r'\1 Domain Lookup'),
    (r'^ThreatFox Unknown malware botnet C2', 'Malware Server'),
    (r'^ThreatFox (.+?) (?:botnet C2|payload delivery)', r'\1 Malware Server'),
    (r'^URLhaus', 'Malware Download Site'),
]
VENDOR = re.compile(r'^(?:ET|ETPRO|GPL|SURICATA|SSLBL|ThreatFox|URLhaus|Feodo)[ :]+', re.I)
FAMILY = re.compile(r'^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*) (?=\S)')
LEVELS = {1: 'High', 2: 'Medium'}


def short_signature(sig, limit=40):
    """The part of a signature name that matters, for notifications and tables."""
    for rx, text in SHORT:
        m = re.search(rx, sig, re.I)
        if m:
            out = m.expand(text)
            break
    else:
        out = VENDOR.sub('', sig)
        if out != sig:
            out = FAMILY.sub('', out)
        out = re.sub(r'\s*\([^)]*\)|\s+group \d+$|\s+M\d+$', '', out).strip(' -') or sig
    sure = re.search(r'confidence level: (\d+)%', sig)
    if len(out) > limit:
        out = out[:limit].rsplit(' ', 1)[0].rstrip(' -,') + '...'
    if sure:
        out += ' (%s%% sure)' % sure.group(1)
    return out


SURE = 75  # percent


def is_sure(e):
    """Whether an alert is severity 1 and its rule is sure: SURE percent or more where it gives a percentage, else 'High'."""
    if str(e.get('sev')) != '1':
        return False
    m = e.get('meta') or {}
    given = [re.sub(r'\D', '', str(x)) for x in m.get('confidence_level') or []] + re.findall(r'confidence level: (\d+)%', e.get('sig') or '')
    given = [int(x) for x in given if x]
    if given:
        return min(given) >= SURE
    return 'high' in [str(x).lower() for x in m.get('confidence') or []]


def level(severity):
    """Suricata severity 1 is the most serious."""
    try:
        return LEVELS.get(int(severity), 'Low')
    except (TypeError, ValueError):
        return 'Low'


def device_name(dev, leases, notes):
    """Your note, else the DHCP name, else a likely device type, else ''."""
    lease = leases.get(dev) or {}
    note = notes.get('devices', {}).get(lease.get('mac', ''))
    if note:
        return note
    if lease.get('name'):
        return lease['name']
    return 'likely ' + lease['hint'] if lease.get('hint') else ''


def is_random_mac(mac):
    """True for locally administered (randomized / private) MAC addresses."""
    try:
        return bool(int(mac.split(':')[0], 16) & 2)
    except (ValueError, AttributeError, IndexError):
        return False
