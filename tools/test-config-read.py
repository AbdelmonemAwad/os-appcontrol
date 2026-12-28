#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-appcontrol (https://github.com/AbdelmonemAwad/os-appcontrol). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""The readers of config.xml while OPNsense saves it.

OPNsense saves the file in place: Config::save() empties it, builds the new text and then writes it, so a
read in between finds nothing, or a text without its end. Each reader here is asked with a save under way -
the file emptied, a part of the text a moment later, all of it at last - and says what the whole file says.
One that stays without its end, and one that is not there, are answered as files that cannot be read:
by the defaults, with no interface, no table and no name, or said by the page.

    python3 tools/test-config-read.py"""
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'appcontrol')
sys.path.insert(0, SCRIPTS)
import gateways                                                          # noqa: E402
import status                                                            # noqa: E402
import tables                                                            # noqa: E402

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


def write(path, text):
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(text)


def patience(seconds):
    """How long a save is waited for: the seconds the scripts have, but for a file that never gets its end"""
    for module in (gateways, tables,):
        module.SAVE_WAIT = seconds


def saving(path, text):
    """A save as OPNsense makes it: the file emptied now, a part of the text later, then all of it."""
    def rest():
        for part in (text[:len(text) // 2], text):
            time.sleep(0.25)
            write(path, part)
    write(path, '')
    thread = threading.Thread(target=rest)
    thread.start()
    return thread


class Pf:
    """pfctl, with one table whose alias is there and one whose alias is not"""
    errors = []

    @staticmethod
    def run(args):
        return 0, '-pa----\tappcontrol_YouTube\n-pa----\tappcontrol_Gone\n' if args[-1] == 'Tables' else ''


CONFIG = (
    '<opnsense><interfaces><wan><if>igb0</if><enable>1</enable><ipaddr>dhcp</ipaddr></wan><lan><if>igb1</if>'
    '<enable>1</enable><descr>Office</descr><ipaddr>192.0.2.1</ipaddr></lan></interfaces><OPNsense><AppControl>'
    '<general><classify>1</classify><interfaces>lan</interfaces><blocked>YouTube</blocked></general></AppControl>'
    '<IDS><general><enabled>1</enabled></general></IDS><XGS><general><cut_in_hardware>0</cut_in_hardware></general>'
    '</XGS><Firewall><Alias><aliases><alias><enabled>1</enabled><name>appcontrol_YouTube</name><type>external</type>'
    '<description>Application Control: YouTube</description></alias></aliases></Alias></Firewall></OPNsense></opnsense>')

# (what reads it, how it is asked, what it answers for a file that cannot be read)
READERS = (
    ('tables.py settings(), what the classifier goes by', lambda: tuple(tables.settings(path)[name] for name in (
        'read', 'interfaces', 'blocked')), (False, [], [])),
    ('tables.py interfaces(), those watched', lambda: tables.interfaces([], path), []),
    ('tables.py present(), the tables that block', lambda: sorted(tables.present(path)), []),
    ('tables.py flush_gone(), the tables whose alias is gone', lambda: tables.flush_gone(Pf(), path), []),
    ('tables.py interface_devices()', lambda: tables.interface_devices(path), None),
    ('tables.py interface_names()', lambda: tables.interface_names(path), {}),
    ('gateways.py report()', lambda: gateways.report(path).get('error'), 'config.xml could not be read'),
    ('status.py ids()', lambda: status.ids(path, path)['enabled'], False),
    ('status.py hardware()', lambda: status.hardware(path, __file__)['cut_in_hardware'], True),
)


with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, 'config.xml')
    for name, ask, unread in READERS:
        write(path, CONFIG)
        whole = ask()
        check('%s: the file read' % name, whole != unread, True)
        save = saving(path, CONFIG)
        got = ask()
        save.join()
        check('%s: a save under way waited for' % name, got, whole)
        write(path, CONFIG[:-len('</opnsense>')])
        patience(0.4)
        began = time.monotonic()
        got = ask()
        check('%s: one that stays without its end cannot be read, and is waited for no longer' % name,
              (got, 0.4 <= time.monotonic() - began < 2), (unread, True))
        patience(5.0)
        os.remove(path)
        began = time.monotonic()
        got = ask()
        check('%s: one that is not there cannot be read, and is not waited for' % name,
              (got, time.monotonic() - began < 2), (unread, True))

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
