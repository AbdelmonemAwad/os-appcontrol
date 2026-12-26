#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-appcontrol (https://github.com/AbdelmonemAwad/os-appcontrol). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""Application Control's self-check: what is its own. The common part - when it runs, the contract read on this
firewall, the firewall hook's dry run, the safe mode, the record - is selfcheck_core.py, written here by
os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "block": the rules plugins.inc.d/appcontrol.inc registers - a quick block to each blocked
application's table - and cut.py's cut of the connections the classifier names as blocked. Both rest on the
names the classifier reads from the CSV of OPNsense's package ndpi: read wrongly, a server is put in the wrong
application's table, blocked for another's sake. Off, the hook registers no rule and
cut.py cuts nothing, a cut under way stopping there; what it dropped on the coprocessor before is handed back to
the host (cut.py release) by switch(). The classifier goes on naming the applications, where ndpiReader is there. The
table of a blocked one is filled by cut.py alone, so it takes no address meanwhile and empties as its addresses
expire. A connection opened meanwhile, or of an application chosen to be blocked meanwhile, is not cut later. The
lines a Block rule gives the Intrusion Detection stay and drop what they match: Suricata names it by itself.

Only what makes the blocks in place wrong, or dead, switches them off. What an Apply alone uses - OPNsense's alias
class, the action that reloads the filter - and what the tables of the categories alone go by is a warning: the
rules that are loaded go on blocking.

ITS CHECKS, beside the common ones (opnsense-block, rules-render):
  ndpi-csv        ndpiReader there while classifying is on, and a capture of one DNS question and its answer, made
                  here, given to it as the classifier gives it a window (ndpi.command()) and its CSV read as it
                  reads it (read_csv()): one row, named DNS, nothing unread - in both runs, with the guess and
                  without. With no room for its own files in /tmp it has no answer, and nothing is said of nDPI
and, warnings of no part, which switch nothing off:
  ndpi-catalogue  ndpiReader -a 1 and -H read as the classifier reads them (ndpi.parse_categories(), or
                  categories.json where -a 1 gives none, as apps.py has it; parse_protocols(),
                  protocols_problem(): TLS in Web, DNS in Network). Where nDPI has moved one of them, the
                  classifier fills no table of a category, and those of the applications as before
  classifier      while classifying is on, the classifier running, as OPNsense's services and the page see it
                  (status.running()); one not found looked for again for a minute, as an install restarts it
  own-commands    the programs its configd actions (actions_appcontrol.conf: the page's, and rc.d/appcontrol's
                  start and stop), the self-check's cron entry and hooks, and the classifier rc.d/appcontrol runs:
                  each there and executable, with the interpreter its #! line names there and executable - an
                  update that moves python3 or php leaves the classifier, and with it the blocks, not run

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import os
import re
import shutil
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

apps = core.own('apps')
cut = core.own('cut')
ndpi = core.own('ndpi')
status = core.own('status')

CONFIG = '/conf/config.xml'
MARKER = '# Application Control: '
# what own-commands reads the programs from: as installed
CRON = ('/usr/local/etc/cron.d/appcontrol-selfcheck',)
ACTIONS = os.path.join(core.ACTIONS, 'actions_appcontrol.conf')
ALSO = (('/usr/local/etc/rc.syshook.d/start/50-appcontrol-selfcheck', 'the self-check at boot'),
        ('/usr/local/etc/rc.syshook.d/update/50-appcontrol-selfcheck', 'the self-check after an update'),
        ('/usr/local/opnsense/scripts/appcontrol/classify.py', 'the classifier rc.d/appcontrol runs'))
SEARCH = ('/sbin', '/bin', '/usr/sbin', '/usr/bin', '/usr/local/sbin', '/usr/local/bin')
CRON_SPECIAL = ('@reboot', '@yearly', '@annually', '@monthly', '@weekly', '@daily', '@midnight', '@hourly',
                '@every_minute', '@every_second')
CRON_TIME = re.compile(r'^[0-9A-Za-z*/,-]+$')
CRON_ENV = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*\s*=')
WORK = '/tmp'
ROOM = 65536            # bytes of room ndpiReader's CSV of one connection is given: about a hundred times its size
HERE = os.path.dirname(os.path.abspath(__file__))
# what switch() runs beside configd's actions: cut.py release, which waits for another (cut.WAIT) and for the
# coprocessor (cut.RELEASE_DEADLINE)
HAND_BACK = [os.path.join(HERE, 'cut.py'), 'release']


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xffff)
    total += total >> 16
    return ~total & 0xffff


def frame(src, dst, sport, dport, payload):
    """An Ethernet frame of IPv4 and UDP, from documentation addresses."""
    udp = struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes(src), bytes(dst))
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return b'\x02\x00\x00\x00\x00\x02' + b'\x02\x00\x00\x00\x00\x01' + b'\x08\x00' + ip + udp


def dns_pcap(path):
    """A pcap of a DNS question for example.com and its answer, between 192.0.2.10 and 198.51.100.53."""
    question = b'\x07example\x03com\x00\x00\x01\x00\x01'
    query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + question
    answer = (b'\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00' + question +
              b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\xc0\x00\x02\x01')
    client, server = (192, 0, 2, 10), (198, 51, 100, 53)
    packets = [frame(client, server, 53000, 53, query), frame(server, client, 53, 53000, answer)]
    with open(path, 'wb') as handle:
        handle.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, packet in enumerate(packets):
            handle.write(struct.pack('<IIII', 1795000000, i * 1000, len(packet), len(packet)) + packet)


def classifying():
    return (core.config(CONFIG).findtext('OPNsense/AppControl/general/classify') or '1').strip() == '1'


def output(argv, timeout=60):
    """What ndpiReader prints, its errors after, as ndpi.run_text() has it for the classifier: Unlooked where it did
    not end, was ended or not started."""
    ran = core.look(argv, timeout=timeout)
    return (ran.stdout or '') + (ran.stderr or '')


@core.check('ndpi-catalogue', None)
def ndpi_catalogue():
    if not ndpi.installed():
        return ''
    categories = ndpi.parse_categories(output([ndpi.NDPIREADER, '-a', '1'])) or apps.committed()
    protocols = ndpi.parse_protocols(output([ndpi.NDPIREADER, '-H']), categories)
    wrong = ndpi.protocols_problem(protocols)
    return '%s: no server goes into a category table; the applications blocked are, as before' % wrong if wrong else ''


def no_room(folder):
    """'' where a file of ROOM bytes can be written in folder, else why not."""
    try:
        with open(os.path.join(folder, 'room'), 'wb') as handle:
            handle.write(b'\0' * ROOM)
        return ''
    except OSError as error:
        return '%s: %s' % (folder, error.strerror or error)


@core.check('ndpi-csv', 'block')
def ndpi_csv():
    if not ndpi.installed():
        return 'ndpiReader not there' if classifying() else ''
    work = None
    try:
        # files of the check's own: one that cannot be written says nothing of nDPI
        try:
            work = tempfile.mkdtemp(prefix='appcontrol-selfcheck-', dir=WORK)
            pcap = os.path.join(work, 'dns.pcap')
            dns_pcap(pcap)
        except OSError as error:
            raise core.Unlooked('%s: %s' % (WORK, error.strerror or error)) from error
        for guess in (True, False):
            csv = os.path.join(work, 'out-%s.csv' % guess)
            output(ndpi.command(pcap, csv, guess=guess), timeout=ndpi.TIMEOUT)
            if not ndpi.wrote_csv(csv):
                full = no_room(work)
                if full:
                    raise core.Unlooked(full)
                return 'ndpiReader%s wrote no CSV for a DNS question' % ('' if guess else ' -d')
            rows, bad = ndpi.read_csv(csv)
            names = [row['name'] for row in rows.values()]
            if bad or len(rows) != 1 or not any(ndpi.split_name(n)[0] == 'DNS' or n == 'DNS' for n in names):
                return 'a DNS question read from ndpiReader%s\'s CSV as %s, %d lines unread' % (
                    '' if guess else ' -d', names or 'nothing', bad)
        return ''
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)


@core.check('classifier', None)
def classifier():
    """While classifying is on, the classifier runs, as OPNsense's services and the page see it: the pid file
    names a live classify.py run (status.running()). An install restarts it, and daemon(8) starts it again
    within ten seconds when it stops, so one not found is looked for again every POLL seconds, SERVICE_WAIT
    at the most, as the services check looks for configd and cron."""
    if not classifying():
        return ''
    until = time.monotonic() + core.SERVICE_WAIT
    while status.running() is None:
        if time.monotonic() >= until:
            return ('the classifier is not running (%s names no live classify.py run): no connection is named and '
                    'no application\'s table filled until it runs again' % status.PIDFILE)
        time.sleep(core.POLL)
    return ''


def commands():
    """([(program, where it is named)], [cron lines cron would not read as a job]): the first word of every
    command the plugin's cron entries and configd actions run, and the programs of ALSO. A file that is not
    there gives none: own-files says so."""
    found, bad = [], []
    for path in CRON:
        try:
            with open(path, encoding='utf-8', errors='replace') as handle:
                lines = handle.read().splitlines()
        except OSError:
            continue
        for n, line in enumerate(lines, 1):
            text = line.strip()
            if not text or text.startswith('#') or CRON_ENV.match(text):
                continue
            special = text.startswith('@')
            fields = text.split(None, 2 if special else 6)
            if (len(fields) < (3 if special else 7) or (special and fields[0] not in CRON_SPECIAL) or
                    (not special and not all(CRON_TIME.match(f) for f in fields[:5]))):
                bad.append('%s line %d, not a job cron reads' % (path, n))
                continue
            found.append((fields[-1].split()[0], '%s line %d' % (path, n)))
    try:
        with open(ACTIONS, encoding='utf-8', errors='replace') as handle:
            for n, line in enumerate(handle, 1):
                words = line[len('command:'):].split() if line.startswith('command:') else []
                if words:
                    found.append((words[0], '%s line %d' % (ACTIONS, n)))
    except OSError:
        pass
    found.extend((path, why) for path, why in ALSO if os.path.exists(path))
    return found, bad


def runnable(program):
    """'' where a program runs as cron, configd and rc run it - there, executable, and the interpreter its #!
    line names there and executable - else why."""
    if not program.startswith('/'):
        program = next((os.path.join(d, program) for d in SEARCH if os.path.isfile(os.path.join(d, program))), program)
    if not os.path.isfile(program):
        return 'not there'
    if not os.access(program, os.X_OK):
        return 'not executable'
    try:
        with open(program, 'rb') as handle:
            first = handle.readline(512)
    except OSError as e:
        return 'not readable: %s' % (e.strerror or e)
    if not first.startswith(b'#!'):
        return ''
    words = first[2:].decode('utf-8', 'replace').split()
    if not words:
        return 'its #! line names no interpreter'
    interpreter = words[0]
    if os.path.basename(interpreter) == 'env' and len(words) > 1:
        interpreter = next((os.path.join(d, words[1]) for d in SEARCH if os.path.isfile(os.path.join(d, words[1]))),
                           words[1])
    if not os.path.isfile(interpreter):
        return 'its interpreter %s is not there' % interpreter
    if not os.access(interpreter, os.X_OK):
        return 'its interpreter %s is not executable' % interpreter
    return ''


@core.check('own-commands', None)
def own_commands():
    """Every program the plugin's cron entries, configd actions and hooks run, runnable (runnable())."""
    found, problems = commands()
    said = set()
    for program, where in found:
        if program in said:
            continue
        said.add(program)
        why = runnable(program)
        if why:
            problems.append('%s %s (%s)' % (program, why, where))
    return 'not runnable as cron, configd and the hooks run them: %s' % core.named(problems) if problems else ''


def in_use():
    """The blocks are in use while classifying is on and an application is blocked - in Blocked applications,
    or by a rule of the Rules tab switched on whose action is block."""
    root = core.config(CONFIG)
    general = root.find('OPNsense/AppControl/general')
    blocked = general is not None and bool((general.findtext('blocked') or '').strip())
    for rule in root.findall('OPNsense/AppControl/rules/rule'):
        if (rule.findtext('enabled') or '1').strip() == '1' and (rule.findtext('action') or 'block').strip() == 'block':
            blocked = True
    return {'block': classifying() and blocked}


def waiting():
    """Whether the classifier waits for what it did not find as it started - ndpiReader, its categories - and looks
    again only when it is told to (classify.py's serve()): it follows no interface then, and says why."""
    said = status.load(status.STATUS, {})
    return isinstance(said, dict) and bool(said.get('error')) and not said.get('interfaces')


def switch(part, now_off):
    """The filter reloaded: the hook reads the record. Off, what the coprocessor dropped for a block is handed back
    to the host. Back on, a classifier that waits (waiting()) is told to look again: with no nDPI named, nothing
    would be cut. Each step runs whatever became of the one before; those not done are said, and the kit does all of
    them again at the next hourly look."""
    if part != 'block':
        return
    todo = [lambda: core.configctl('filter', 'reload', 'skip_alias')]
    if now_off:
        todo.append(lambda: core.step(HAND_BACK, timeout=120, undone=core.answered))
    elif classifying() and waiting():
        todo.append(lambda: core.configctl('appcontrol', 'reload'))
    core.steps(*todo)


def residue(part):
    """A block rule still loaded, or a server the coprocessor dropped for one, which an os-xgs-npu is there to hand
    back."""
    return part == 'block' and (core.rules_debug_has(MARKER) or
                                bool(cut.entries()) and cut.hardware()[0] == 'ready')


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
