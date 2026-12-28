"""Writes the syslog-ng configuration from the add-on options.

TLS with client-certificate verification is always on. The certificates live in
the add-on's own config folder (/config/certs), never in the image.
"""
import ipaddress
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves the script folder out
from common import flatten

OPTIONS = os.environ.get('SSM_OPTIONS', '/data/options.json')
CERTS = os.environ.get('SSM_CERTS', '/config/certs')
OUT = os.environ.get('SSM_SYSLOG_CONF', '/etc/syslog-ng/syslog-ng.conf')
LOG_ROOT = os.environ.get('SSM_LOG_ROOT', '/share/syslog')
CERT_FILES = ('ca.crt', 'server.crt', 'server.key')


def sender_filter(senders):
    parts = []
    for s in senders:
        net = ipaddress.ip_network(s.strip(), strict=False)
        fn = 'netmask6' if net.version == 6 else 'netmask'
        parts.append('%s("%s")' % (fn, net.with_prefixlen))
    return ' or '.join(parts)


def render(opts):
    port = int(opts.get('listen_port', 6514))
    flt = sender_filter(opts.get('allowed_senders') or [])
    tls = ('tls(key-file("{c}/server.key") cert-file("{c}/server.crt") '
           'ca-file("{c}/ca.crt") peer-verify(required-trusted))').format(c=CERTS)
    lines = [
        '@version: 4.7',
        '@include "scl.conf"',
        'options { create-dirs(yes); dir-perm(0755); perm(0644); keep-hostname(yes); use-fqdn(yes); '
        'stats(freq(0)); flush-lines(0); log-msg-size(65536); };',
        'source s_tls { network(ip(0.0.0.0) port(%d) transport("tls") flags(syslog-protocol) '
        'max-connections(20) %s); };' % (port, tls),
        'destination d_sender { file("%s/$(sanitize ${HOST})/${YEAR}-${MONTH}-${DAY}/$(sanitize ${PROGRAM}).log" '
        'template("${ISODATE} ${HOST} ${PROGRAM}[${PID}]: ${MESSAGE}\\n")); };' % LOG_ROOT,
    ]
    if flt:
        lines.append('filter f_senders { %s; };' % flt)
        lines.append('log { source(s_tls); filter(f_senders); destination(d_sender); };')
    else:
        lines.append('log { source(s_tls); destination(d_sender); };')
    lines += [
        'source s_int { internal(); };',
        'destination d_int { file("%s/syslog-ng-internal.log"); };' % LOG_ROOT,
        'log { source(s_int); destination(d_int); };',
    ]
    return '\n'.join(lines) + '\n'


def main():
    with open(OPTIONS) as f:
        opts = flatten(json.load(f))
    missing = [n for n in CERT_FILES if not os.path.isfile(os.path.join(CERTS, n))]
    if missing:
        print('Missing TLS files in the add-on config folder (certs/): %s. '
              'Add the CA certificate, server certificate and server key, then restart.' % ', '.join(missing))
        return 1
    try:
        conf = render(opts)
    except ValueError as e:
        print('Invalid allowed_senders entry: %s' % e)
        return 1
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w') as f:
        f.write(conf)
    senders = opts.get('allowed_senders') or []
    print('syslog-ng: TLS on port %s, senders: %s' % (opts.get('listen_port', 6514),
                                                      ', '.join(senders) if senders else 'any with a trusted client certificate'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
