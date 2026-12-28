#!/usr/bin/env python3
"""Moves the settings of 1.2.6 and older into the sections of the Configuration tab, once.

The Supervisor keeps settings saved by an older version beside the new sections until they are
saved again, but leaves them out of /data/options.json. They are read from the Supervisor, saved
in their sections, and also written to /data/options.json for this start.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I leaves the script folder out
from common import OPTIONS, log, read_json, supervisor, write_json

TOP_LEVEL = ('detect_rules',)


def move(saved, sections):
    """New options, or None when there is nothing to move. sections is {section: {option: value}}."""
    old = {k: v for k, v in saved.items() if not isinstance(v, dict) and k not in TOP_LEVEL}
    if not old:
        return None
    where = {k: s for s, opts in sections.items() for k in opts}
    where['notify_service'] = 'notifications'  # optional, so not among the defaults
    out = {s: dict(opts, **(saved.get(s) if isinstance(saved.get(s), dict) else {})) for s, opts in sections.items()}
    for k, v in old.items():
        if k in where:
            out[where[k]][k] = v
    for k in TOP_LEVEL:
        out[k] = saved.get(k) or []
    return out


def main():
    for wait in (3, 10, 0):
        try:
            saved = supervisor('/addons/self/info')['data']['options']
            break
        except Exception as e:
            log('settings: could not ask the Supervisor (%s)' % e)
            if not wait:
                return
            time.sleep(wait)
    current = read_json(OPTIONS, {})
    new = move(saved, {k: v for k, v in current.items() if isinstance(v, dict)})
    if not new:
        return
    write_json(OPTIONS, new)
    try:
        supervisor('/addons/self/options', {'options': new}, 'POST')
        log('settings: those of the earlier version were moved into the new sections')
    except Exception as e:
        log('settings: could not save the moved settings (%s); used for now, tried again at the next start' % e)


if __name__ == '__main__':
    main()
