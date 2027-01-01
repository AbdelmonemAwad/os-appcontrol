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
"""Application Control's own self-check (src/opnsense/scripts/appcontrol/selfcheck.py) and what its safe mode
switches off, with stand-ins and no OPNsense; the common part is tools/test-selfcheck-core.py's.

  - the block rules and the dry run's samples as opnsense/core 26.7's own Firewall classes wrote them
    (tools/fixtures/selfcheck-rules-26.7.json) pass the common judgement, each matching its own table;
  - ndpi-catalogue on ndpiReader's -a 1 and -H as the package's nDPI writes them (tools/fixtures), on a table
    read wrongly, and with no category from -a 1, where categories.json stands in as the classifier has it;
  - ndpi-csv: the capture it makes is a pcap of a DNS question and its answer, with sound IPv4 checksums; a
    stand-in ndpiReader that reads it and writes its CSV as nDPI writes it (the header of tools/fixtures/
    lab-ntp.csv) passes, one that names it otherwise, writes no CSV or a row it cannot read fails; with no room
    for the check's own files in /tmp the part stays as it is, on or off;
  - in use while classifying with an application blocked; switch() - the filter reloaded, what the coprocessor
    dropped handed back as the blocks go off, one step failing stopping no other - and residue();
  - cut.py cuts nothing while the blocks are off;
  - status.py says whether the blocks are off, and whether this, or switching them on again, is not done yet; the page
    says each in its own words, on the Applications tab and on the Rules tab;
  - every block rule written commented out, as OPNsense writes a rule it cannot place (os-xgs-npu issue 1286):
    unplaced() names the direction, rules-render fails and the blocks go off; one among others written, an
    owner's, fails nothing;
  - classifier: a warning while classifying is on and the classifier is not running, after a minute's looks;
    nothing looked at while classifying is off;
  - own-commands: the programs the plugin's configd actions, the self-check's cron entry and hooks, and
    rc.d/appcontrol name are its own files, each with an interpreter OPNsense has; in a made-up tree one not
    there, not executable, or whose interpreter is gone fails, and so does a cron line that is not a job;
  - with PHP: the hook registers no rule while they are off, and keeps what it caught.

    python3 tools/test-selfcheck.py
"""
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'appcontrol'))
import cut                                                               # noqa: E402
import ndpi                                                              # noqa: E402
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402
import status                                                            # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='appcontrol-selfcheck-')
FIX = os.path.join(ROOT, 'tools', 'fixtures')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


with open(os.path.join(FIX, 'selfcheck-rules-26.7.json'), encoding='utf-8') as handle:
    RENDERED = json.load(handle)['rules']
bad = [(r['conf'].get('descr'), core.judge(r)) for r in RENDERED if core.judge(r)]
ok(not bad and len(RENDERED) == 6, 'the hook\'s 4 rules and the 2 samples, as core 26.7 writes them, pass the judgement %s' % bad[:2])
inverted = next(r for r in RENDERED if r['conf'].get('from_not'))
ok(any('"not"' in p for p in core.judge(dict(inverted, text=inverted['text'].replace('{!2001', '{2001')))),
   'a source\'s "not" dropped - a block of everyone else - fails')

# ---------------------------------------------------------------------------------- ndpi-catalogue
ndpi.installed = lambda reader=ndpi.NDPIREADER: True
texts = {'-a': open(os.path.join(FIX, 'ndpiReader-a1.txt'), encoding='utf-8').read(),
         '-H': open(os.path.join(FIX, 'ndpiReader-H.txt'), encoding='utf-8').read()}
real_look = core.look
core.look = lambda argv, timeout=60: subprocess.CompletedProcess(argv, 0, texts.get(argv[1], ''), '')
ok(('ndpi-catalogue', None) in [(cid, p) for cid, p, _f, _e in core.CHECKS],
   'ndpi-catalogue is a warning, of no part: no block goes by a category')
ok(selfcheck.ndpi_catalogue() == '', 'nDPI\'s categories and protocols as the package\'s ndpiReader prints them are read')
whole = texts['-a']
texts['-a'] = ''
ok(selfcheck.ndpi_catalogue() == '', 'no category from -a 1: categories.json, as the classifier has it, and passes')
texts['-a'] = whole
texts['-H'] = re.sub(r'(?m)^(\s*\d+\s+\d+\s+DNS\s.*?)\bNetwork\b', r'\1Cloud  ', texts['-H'])
got = selfcheck.ndpi_catalogue()
ok('DNS in Cloud, not Network' in got and 'as before' in got, 'DNS moved to another category: said, with what it costs (%s)' % got)
result = next(r for r in [core.results_of(cid, p, f, e) for cid, p, f, e in core.CHECKS if cid == 'ndpi-catalogue'])
ok(result['ok'] is False and core.decide({}, [result], 1795000000, '26.7')[:2] == ({}, []), 'and the application blocks stay on')
texts['-H'] = ''
ok('gave no protocol' in selfcheck.ndpi_catalogue(), 'no table: said')
core.look = real_look

# --------------------------------------------------------------------------------------- ndpi-csv
pcap = os.path.join(WORK, 'dns.pcap')
selfcheck.dns_pcap(pcap)
data = open(pcap, 'rb').read()
magic, major, minor, _z, _s, snap, link = struct.unpack('<IHHiIII', data[:24])
records, at = [], 24
while at < len(data):
    _sec, _usec, incl, orig = struct.unpack('<IIII', data[at:at + 16])
    records.append(data[at + 16:at + 16 + incl])
    at += 16 + incl
ok((magic, major, minor, link) == (0xa1b2c3d4, 2, 4, 1) and len(records) == 2, 'the capture is a pcap of two Ethernet frames')
ip = records[0][14:34]
ok(selfcheck.checksum(ip) == 0 and records[0][23] == 17 and struct.unpack('!H', records[0][36:38])[0] == 53,
   'the question: IPv4, its checksum sound, UDP to port 53')
ok(b'\x07example\x03com\x00' in records[0] and records[1][14 + 20 + 8 + 2] & 0x80, 'the question for example.com, and its answer')

header = open(os.path.join(FIX, 'lab-ntp.csv'), encoding='utf-8').readline()
cols = header[1:].rstrip('\n').split('|')
reader = os.path.join(WORK, 'ndpiReader')
with open(reader, 'w') as h:
    h.write('''#!%s
import struct, sys
args = sys.argv[1:]
pcap, csv = args[args.index('-i') + 1], args[args.index('-C') + 1]
data = open(pcap, 'rb').read()
assert struct.unpack('<I', data[:4])[0] == 0xa1b2c3d4
frame = data[40:40 + struct.unpack('<I', data[32:36])[0]]
src, dst = '.'.join(map(str, frame[26:30])), '.'.join(map(str, frame[30:34]))
sport, dport = struct.unpack('!HH', frame[34:38])
mode = open(sys.argv[0] + '.mode').read().strip()
if mode == 'none':
    sys.exit(1)
if mode == 'library':
    sys.exit('ld-elf.so.1: Shared object "libpcap.so.1" not found, required by "ndpiReader"')
if mode == 'killed':
    import os
    os.kill(os.getpid(), 9)
cols = %r
row = dict.fromkeys(cols, '0')
row.update(flow_id='1', protocol='17', src_ip=src, src_port=str(sport), dst_ip=dst, dst_port=str(dport),
           ndpi_proto={'dns': 'DNS', 'other': 'NTP', 'bad': ''}[mode], proto_by_ip='Unknown', server_name_sni='example.com',
           c_to_s_pkts='1', s_to_c_pkts='1')
open(csv, 'w').write('#' + '|'.join(cols) + chr(10) + '|'.join(row[c] for c in cols) + chr(10))
''' % (sys.executable, cols))
os.chmod(reader, os.stat(reader).st_mode | stat.S_IEXEC)
ndpi.NDPIREADER = reader
importlib_ndpi_command = ndpi.command
ndpi.command = lambda p, c, guess=True, reader=None: importlib_ndpi_command(p, c, guess, reader=ndpi.NDPIREADER)
selfcheck.WORK = WORK
for mode, want in (('dns', ''), ('other', 'NTP'), ('none', 'wrote no CSV'), ('bad', 'lines unread')):
    open(reader + '.mode', 'w').write(mode)
    got = selfcheck.ndpi_csv()
    ok((got == '') if not want else (want in got), 'ndpiReader %s: %s' % (mode, got or 'passes'))
ok(not [d for d in os.listdir(WORK) if d.startswith('appcontrol-selfcheck-')], 'its capture and CSVs are taken away')
# no room in /tmp for the check's own files, an ndpiReader that is not started or is ended: nothing said of nDPI,
# and the part left as it is
real_mkdtemp, real_room, real_pcap = selfcheck.tempfile.mkdtemp, selfcheck.no_room, selfcheck.dns_pcap


def full(*_args, **_kw):
    raise OSError(28, 'No space left on device')


def denied(*_args, **_kw):
    raise PermissionError(13, 'Permission denied')


def csv_result():
    return core.results_of('ndpi-csv', 'block', selfcheck.ndpi_csv)


got = []
for stand_in in (full, denied):
    selfcheck.tempfile.mkdtemp = stand_in
    got.append(csv_result())
    selfcheck.tempfile.mkdtemp = real_mkdtemp
    selfcheck.dns_pcap = stand_in
    got.append(csv_result())
    selfcheck.dns_pcap = real_pcap
open(reader + '.mode', 'w').write('none')
selfcheck.no_room = lambda folder: '%s: No space left on device' % folder
got.append(csv_result())
selfcheck.no_room = real_room
for mode in ('library', 'killed'):
    open(reader + '.mode', 'w').write(mode)
    got.append(csv_result())
open(reader + '.mode', 'w').write('none')
ok([r['ok'] for r in got] == [None] * 7 and all(word in r['reason'] for word, r in zip(
    ('No space', 'No space', 'Permission', 'Permission', 'No space', 'libpcap.so.1', 'signal 9'), got)),
   'no room for its folder, its capture or ndpiReader\'s CSV, or an ndpiReader not started or ended: no answer (%s)' % [r['reason'] for r in got])
ok(selfcheck.no_room(WORK) == '' and 'gone' in selfcheck.no_room(os.path.join(WORK, 'gone')), 'no_room(): a folder that takes a file, and one that does not')
os.remove(os.path.join(WORK, 'room'))
ok('wrote no CSV' in selfcheck.ndpi_csv(), 'with room, a reader that writes no CSV still fails')
real_installed, real_classifying = ndpi.installed, selfcheck.classifying
ndpi.installed = lambda reader=None: False
for on, want in ((True, 'ndpiReader not there'), (False, '')):
    selfcheck.classifying = lambda on=on: on
    ok(selfcheck.ndpi_csv() == want and selfcheck.ndpi_catalogue() == '',
       'no ndpiReader, classifying %s: %s' % ('on' if on else 'off', want or 'nothing to say'))
ndpi.installed, selfcheck.classifying = real_installed, real_classifying
ok(not [d for d in os.listdir(WORK) if d.startswith('appcontrol-selfcheck-')], 'and nothing of it is left')

# ----------------------------------- every block rule written commented out (os-xgs-npu issue 1286)


def unplaceable(rule, why='Unable to convert address, see from for details'):
    """A rule as OPNsense writes one it cannot place: its reason on a #debug: line, each line commented out."""
    lines = [line for line in rule['text'].splitlines() if line.strip() and not line.startswith('#')]
    return dict(rule, text='#debug:%s\n%s' % (why, ''.join('# %s\n' % line for line in lines)))


BLOCKS = [r for r in RENDERED if core.ACTION.get(str(r['conf'].get('type'))) == 'block']
WAYS = sorted({str(r['conf'].get('direction') or 'in') for r in BLOCKS})
ok(BLOCKS and core.unplaced(RENDERED) == [], 'the rules as core 26.7 writes them: each direction blocks (%s)' % ', '.join(WAYS))
got = core.unplaced([unplaceable(r) for r in RENDERED])
ok(len(got) == len(WAYS) and all('blocking nothing (Unable to convert address' in p for p in got) and
   all(any('"block %s"' % way in p for p in got) for way in WAYS),
   'every block rule written commented out fails, a direction at a time, with OPNsense\'s reason (%s)' % [p[:100] for p in got])
for way in WAYS:
    got = core.unplaced([unplaceable(r) if str(r['conf'].get('direction') or 'in') == way else r for r in RENDERED])
    ok(len(got) == 1 and got[0].startswith('every "block %s" rule written commented out' % way),
       'those of one direction alone (%s): that direction fails' % way)
ok(core.unplaced([unplaceable(BLOCKS[0])] + [r for r in RENDERED if r is not BLOCKS[0]]) == [],
   'one rule commented out among others of its direction written fails nothing')
core._probe = {'firewall': {'rules': [unplaceable(r) for r in RENDERED], 'nat': [], 'error': None, 'stopped': None}}
core.PLUGIN = selfcheck
result = core.rules_check()
ok(result['id'] == 'rules-render' and result['part'] == 'block' and not result['ok'] and 'commented out' in result['reason'],
   'rules-render fails on them, for block (%s)' % result['reason'][:120])
ok(core.decide({}, [result], 1795000000, '26.7')[:2] == ({'block': {'since': 1795000000, 'checks': ['rules-render'], 'opnsense': '26.7'}}, ['block']),
   'and block goes off for it')
core._probe = {'firewall': {'rules': RENDERED, 'nat': [], 'error': None, 'stopped': None}}
ok(core.rules_check()['ok'], 'written as core 26.7 writes them, rules-render passes')
core._probe = None

# ------------------------------------------------------------------------- in use, switch, residue
config = os.path.join(WORK, 'config.xml')
selfcheck.CONFIG = config
for general, rules, want in (('<classify>1</classify><blocked>YouTube</blocked>', '', True),
                             ('<classify>1</classify>', '<rule><action>block</action></rule>', True),
                             ('<classify>1</classify>', '<rule><action>alert</action></rule>', False),
                             ('<classify>0</classify><blocked>YouTube</blocked>', '', False)):
    with open(config, 'w') as h:
        h.write('<opnsense><OPNsense><AppControl><general>%s</general><rules>%s</rules></AppControl></OPNsense></opnsense>'
                % (general, rules))
    ok(selfcheck.in_use() == {'block': want}, 'in use: %s %s -> %s' % (general, rules, want))
with open(config, 'w') as h:
    h.write('<opnsense><OPNsense><AppControl><general><classify>1</classify></general></AppControl></OPNsense></opnsense>')
ran = []
WAIT = ['configctl', '-w', str(core.CONFIGD_WAIT)]
answers = {'configctl filter': 'OK', 'configctl appcontrol': 'OK', 'cut.py release': '{"released": 2, "kept": 0, "errors": []}'}
core.TRY_AGAIN = 0
status.STATUS = os.path.join(WORK, 'status.json')


def runs(argv, timeout=60, **kw):
    argv = [os.path.basename(argv[0])] + argv[1:]
    ran.append(argv)
    said = answers['%s %s' % (argv[0], argv[3] if argv[:3] == WAIT else argv[1])]
    if isinstance(said, Exception):
        raise said
    return subprocess.CompletedProcess(argv, 0, said, '')


def switched(now_off):
    """'' where the switch was done, else what it says was not; what it ran is in ran."""
    del ran[:]
    try:
        selfcheck.switch('block', now_off)
        return ''
    except RuntimeError as error:
        return str(error)


core.run = runs
RELOAD = WAIT + ['filter', 'reload', 'skip_alias']
OFF = [RELOAD, ['cut.py', 'release']]
ok(switched(True) == '' and ran == OFF,
   'switch() off: the filter reloaded, the coprocessor\'s drops handed back; the Suricata lines are not touched')
ok(open(selfcheck.HAND_BACK[0], encoding='utf-8').readline() == '#!/usr/local/bin/python3\n',
   'the program is the plugin\'s own, with the first line that has the package make it executable')
ok(switched(False) == '' and ran == [RELOAD], 'switch() on: the filter reloaded')
for left, want in (({'error': {'message': 'nDPI is not installed'}, 'interfaces': []}, True),
                   ({'error': {'message': 'a window'}, 'interfaces': [{'key': 'lan'}]}, False),
                   ({'error': None, 'interfaces': []}, False), ('not an object', False)):
    with open(status.STATUS, 'w') as h:
        json.dump(left, h)
    ok(switched(False) == '' and ran == [RELOAD] + [WAIT + ['appcontrol', 'reload']] * want,
       'switch() on, the classifier\'s last word %s: %s' % (left, 'told to look again' if want else 'left alone'))
with open(status.STATUS, 'w') as h:
    json.dump({'error': {'message': 'nDPI is not installed'}, 'interfaces': []}, h)
ok(switched(True) == '' and ran == OFF, 'switch() off: the classifier left alone')
os.unlink(status.STATUS)
answers['configctl filter'] = subprocess.TimeoutExpired('configctl', 120)
said = switched(True)
ok(ran == OFF and 'filter reload skip_alias' in said, 'the filter\'s reload stuck: the rest still run, and it is said (%s)' % said[:90])
answers['configctl filter'] = 'Error (1)'
said = switched(True)
ok(ran == [RELOAD] * core.TRIES + OFF[1:] and 'Error (1)' in said, 'the filter\'s reload failed, configctl ending with status 0: '
   'tried again, the rest still run, and it is said (%s)' % said[:90])
answers['configctl filter'] = 'OK'
answers['cut.py release'] = '{"released": "unknown", "kept": 2, "errors": ["handing back did not end"]}'
said = switched(True)
ok('handing back did not end' in said and len(ran) == 1 + core.TRIES,
   'what cut.py says it could not do: tried again, then said (%s)' % said[:160])
core.run = lambda argv, timeout=60, **kw: ran.append(argv)
held = []
cut.entries = lambda path=None: held
cut.hardware = lambda path=None: (found_hw, None)
for loaded, dropped, found_hw, want in ((True, [], 'absent', True), (False, [], 'ready', False), (False, [{'server': 'x'}], 'ready', True),
                                        (False, [{'server': 'x'}], 'old', False), (False, [{'server': 'x'}], 'absent', False)):
    core.rules_debug_has = lambda marker, path=None, loaded=loaded: loaded and marker == '# Application Control: '
    held[:] = dropped
    ok(selfcheck.residue('block') is want, 'residue: a rule loaded %s, %d server(s) dropped in hardware, hwdrop %s -> %s'
       % (loaded, len(dropped), found_hw, want))

# -------------------------------------------------------------------------------------- classifier
ok(('classifier', None) in [(cid, p) for cid, p, _f, _e in core.CHECKS], 'classifier is a warning, of no part')
saved = (status.running, selfcheck.time.sleep, core.SERVICE_WAIT)
slept = []
selfcheck.time.sleep = slept.append
answers = []
status.running = lambda pidfile=status.PIDFILE, runs='classify.py run': answers.pop(0) if answers else None
for general, given, want in (('<classify>1</classify>', [4242], ''), ('<classify>1</classify>', [None, None, 4242], ''),
                             ('<classify>0</classify>', [], '')):
    with open(config, 'w') as h:
        h.write('<opnsense><OPNsense><AppControl><general>%s</general></AppControl></OPNsense></opnsense>' % general)
    answers[:] = list(given)
    del slept[:]
    ok(selfcheck.classifier() == want, 'classifier: %s, the pid file %s: passes' % (general, given))
ok(slept == [], '... nothing looked at while classifying is off')
with open(config, 'w') as h:
    h.write('<opnsense><OPNsense><AppControl><general><classify>1</classify></general></AppControl></OPNsense></opnsense>')
answers[:] = [None, None, 4242]
selfcheck.classifier()
ok(slept == [core.POLL, core.POLL], 'one not found looked for again every POLL seconds, until it is (%s)' % slept)
core.SERVICE_WAIT = 0
answers[:] = []
got = selfcheck.classifier()
ok('the classifier is not running' in got and status.PIDFILE in got, 'not running after SERVICE_WAIT: said (%s)' % got)
status.running, selfcheck.time.sleep, core.SERVICE_WAIT = saved

# ---------------------------------------------------------------------------------------- cut.py
record = os.path.join(WORK, 'selfcheck.json')
with open(record, 'w') as h:
    json.dump({'off': {'block': {'since': 1}}}, h)
os.environ['SELFCHECK_RECORD'] = record
called = []
cut.cut = lambda found, policy=None: called.append(found) or {'cut': 2}
cut.load = lambda path, default: [{'x': 1}]
printed = []
cut.print = lambda *a, **k: printed.append(a[0])
cut.main(['cut.py', 'cut', 'found.json'])
ok(called == [] and json.loads(printed[-1])['cut'] == 0, 'cut.py cuts nothing while the blocks are off')
os.environ['SELFCHECK_RECORD'] = ''
cut.main(['cut.py', 'cut', 'found.json'])
ok(called and json.loads(printed[-1])['cut'] == 2, 'back on, it cuts')
# as pfctl -sr prints them on OPNsense 26.7.11
PF = ('block drop in quick inet from any to <appcontrol_BitTorrent> label "aa9b41d7a7e3e4a1c9a0f8f0a1b2c3d4"\n',
      'pass in quick on igb1 inet from any to <appcontrol_cat_Media> flags S/SA keep state label "0f"\n')
sr = os.path.join(WORK, 'pfctl')
real_pfctl = cut.PFCTL
cut.PFCTL = sr
with open(sr, 'w') as h:
    h.write('#!/bin/sh\necho "$*" >> %s.asked\ncat %s.rules || exit 1\n' % (sr, sr))
os.chmod(sr, 0o755)
for given, rules, want in (({'off': {'block': {}}, 'due': {'block': 1}}, PF[0], True), ({'off': {}, 'due': {'block': 1}}, PF[1], True),
                           ({'off': {}, 'due': {'block': 1}}, None, True), ({'off': {}, 'due': {'block': 1}}, PF[1] + PF[0], False),
                           ({'off': {}, 'due': {}}, None, False)):
    with open(record, 'w') as h:
        json.dump(given, h)
    if os.path.exists(sr + '.rules'):
        os.remove(sr + '.rules')
    if rules:
        with open(sr + '.rules', 'w') as h:
            h.write(rules)
    os.environ['SELFCHECK_RECORD'] = record
    cut._loaded = False
    called.clear()
    cut.main(['cut.py', 'cut', 'found.json'])
    ok((called == []) is want, 'cut.py, %s, pf\'s rules %r: %s' % (given, (rules or 'not read')[:60], 'nothing cut' if want else 'it cuts'))
with open(sr + '.asked') as h:
    ok(h.read().split() == ['-sr'] * 3, 'pf is asked for its rules only while the switch is due')
with open(record, 'w') as h:
    json.dump({'off': {}, 'due': {'block': 1}}, h)
with open(sr + '.rules', 'w') as h:
    h.write(PF[0])
open(sr + '.asked', 'w').close()
held = [cut.held() for _ in range(5)]
with open(sr + '.asked') as h:
    ok(held == [False] * 5 and h.read().split() == ['-sr'], 'and once in a run, however many connections it cuts')
with open(record, 'w') as h:
    json.dump({'off': {'block': {}}, 'due': {'block': 1}}, h)
ok(cut.held() is True, 'switched off again in the middle of a run: held, whatever was loaded')
cut.PFCTL, cut._loaded = real_pfctl, False
os.environ['SELFCHECK_RECORD'] = ''
del cut.print

# ------------------------------------------------------------------------------ what the page is told
with open(config, 'w') as h:
    h.write('<opnsense><OPNsense><AppControl><general><classify>1</classify></general></AppControl></OPNsense></opnsense>')
os.environ['SELFCHECK_RECORD'] = told_of = os.path.join(WORK, 'told.json')
for given, want in (({'off': {}}, [False, False]), ({'off': {'block': {'since': 1}}}, [True, False]),
                    ({'off': {'block': {'since': 1}}, 'due': {'block': 1}}, [False, True]), ({'off': {}, 'due': {'block': 1}}, [False, True])):
    with open(told_of, 'w') as h:
        json.dump(given, h)
    got = [[told['off'], told['late']] for told in (status.report(config=config)['blocking'], status.rules(config=config))]
    ok(got == [want, want], 'status.py, %s: off, not done yet %s' % (given, got))
os.environ['SELFCHECK_RECORD'] = ''

# ------------------------------------------------------------------------------------ own-commands
ok(('own-commands', None) in [(cid, p) for cid, p, _f, _e in core.CHECKS], 'own-commands is a warning, of no part')
SAVED = (selfcheck.CRON, selfcheck.ACTIONS, selfcheck.ALSO)


def src(path):
    """/usr/local/X as src/X."""
    return os.path.join(ROOT, 'src', path[len('/usr/local/'):])


# the plugin's own files: every program they name is one of its files, with a #! line of an interpreter
# OPNsense has
selfcheck.CRON = tuple(src(p) for p in SAVED[0])
selfcheck.ACTIONS = src(SAVED[1])
selfcheck.ALSO = tuple((src(p), why) for p, why in SAVED[2])
found, bad = selfcheck.commands()
ok(not bad and found, 'its cron lines are jobs cron reads, and they and its configd actions name programs (%d)' % len(found))
for program in sorted({p for p, _where in found}):
    here = src(program) if program.startswith('/usr/local/') else program
    with open(here, 'rb') as handle:
        first = handle.readline()
    ok(first.split()[0] in (b'#!/usr/local/bin/python3', b'#!/usr/local/bin/php', b'#!/bin/sh'),
       '%s is a file of the plugin\'s, run by %s' % (program if program.startswith('/usr/local/') else
                                                       os.path.relpath(program, ROOT), first.decode().strip()))
# a made-up tree: what passes and what fails
T = tempfile.mkdtemp(prefix='own-commands-')


def made(name, text, mode):
    full = os.path.join(T, name)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'w', encoding='utf-8', newline='') as handle:
        handle.write(text)
    os.chmod(full, mode)
    return full


PY = made('bin/python3', '#!/bin/sh\n', 0o755)
GOOD = made('scripts/good.py', '#!%s\nprint()\n' % PY, 0o755)
CRONFILE = made('cron.d/x', '# a comment\nSHELL=/bin/sh\n* * * * * root %s > /dev/null 2>&1\n@hourly root %s --x\n' % (GOOD, GOOD), 0o644)
ACTIONSFILE = made('actions_x.conf', '[a]\ncommand:%s\nparameters:\ntype:script_output\n' % GOOD, 0o644)
HOOK = made('hook', '#!/bin/sh\nexit 0\n', 0o755)
selfcheck.CRON, selfcheck.ACTIONS, selfcheck.ALSO = (CRONFILE, os.path.join(T, 'cron.d', 'gone')), ACTIONSFILE, ((HOOK, 'a hook'),)
ok(selfcheck.own_commands() == '', 'all there and executable, their interpreters too: passes')
made('scripts/good.py', '#!%s\nprint()\n' % PY, 0o644)
ok('good.py not executable' in selfcheck.own_commands(), 'a program not executable fails, named (%s)' % selfcheck.own_commands())
made('scripts/good.py', '#!%s\nprint()\n' % os.path.join(T, 'gone', 'python3'), 0o755)
ok('its interpreter %s is not there' % os.path.join(T, 'gone', 'python3') in selfcheck.own_commands(),
   'a program whose interpreter is gone fails (an update that moved python3)')
made('scripts/good.py', '#!/usr/bin/env %s\nprint()\n' % os.path.basename(PY), 0o755)
selfcheck.SEARCH = (os.path.dirname(PY),)
ok(selfcheck.own_commands() == '', '#!/usr/bin/env: the interpreter looked for where cron\'s and configd\'s PATH has it')
os.remove(GOOD)
ok('good.py not there' in selfcheck.own_commands(), 'a program not there fails')
made('scripts/good.py', '#!%s\nprint()\n' % PY, 0o755)
made('cron.d/x', '* * * * root %s\n@often root %s\n' % (GOOD, GOOD), 0o644)
said = selfcheck.own_commands()
ok('line 1, not a job cron reads' in said and 'line 2, not a job cron reads' in said, 'a cron line cron would not read as a job fails (%s)' % said)
os.chmod(HOOK, 0o644)
made('cron.d/x', '', 0o644)
ok('hook not executable (a hook)' in selfcheck.own_commands(), 'a hook not executable fails')
selfcheck.CRON, selfcheck.ACTIONS, selfcheck.ALSO = SAVED
shutil.rmtree(T, ignore_errors=True)

# ------------------------------------------------------------------------- PHP: the hook in safe mode
PHP = shutil.which('php')
if PHP is None:
    ok(True, 'no php here: the hook is not run')
else:
    harness = os.path.join(WORK, 'hook.php')
    with open(harness, 'w') as h:
        h.write(r'''<?php
namespace OPNsense\Firewall {
  class Plugin { public $n = 0; public $refuse = false;
    public function registerFilterRule($p, $c) { if ($this->refuse) { throw new \Exception('refused'); } $this->n++; } }
  class Alias { public $aliases; public function __construct() {
    $this->aliases = (object)['alias' => new class { public function iterateItems() {
      yield 'u' => (object)['name' => 'appcontrol_youtube', 'description' => 'Application Control: YouTube', 'enabled' => '1', 'type' => 'external']; } }]; } }
}
namespace {
define('APPCONTROL_SELFCHECK_RECORD', $argv[2]);
$config = ['OPNsense' => ['AppControl' => ['general' => ['classify' => '1', 'blocked' => 'YouTube']]]];
require $argv[1];
$fw = new OPNsense\Firewall\Plugin();
$fw->refuse = ($argv[3] ?? '') === 'refuse';
appcontrol_firewall($fw);
echo json_encode([$fw->n, $GLOBALS['appcontrol_selfcheck_error'] ?? null]);
}
''')
    hook = os.path.join(ROOT, 'src', 'etc', 'inc', 'plugins.inc.d', 'appcontrol.inc')

    def hook_run(rec, *extra):
        out = subprocess.run([PHP, harness, hook, rec] + list(extra), capture_output=True, text=True)
        try:
            return json.loads(out.stdout)
        except ValueError:
            return out.stdout + out.stderr

    ok(hook_run(record) == [0, None], 'the hook registers no rule while the blocks are off')
    ok(hook_run('') == [2, None], 'with the record not read it registers its rules, both families')
    ok(hook_run('', 'refuse') == [0, 'refused'], 'a rule refused stops neither the hook nor the reload: kept for the dry run')

# ------------------------------------------------------------------------------- the page itself
VIEW = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'AppControl', 'index.volt')
JQUERY = r"""
/* in place of jQuery and of OPNsense's own: what is said of an element, by its selector */
const said = {}, asks = {};
const element = function (name) {
    const it = {name: name, words: '', parts: []};
    const answers = {
        text: function (v) { if (v === undefined) { return it.words; } it.words = String(v); said[name] = Object.assign(said[name] || {}, {text: it.words}); return me; },
        html: function (v) { it.words = String(v); return me; },
        append: function (part) { it.parts.push(part); said[name] = Object.assign(said[name] || {}, {parts: it.parts}); return me; },
        empty: function () { it.parts = []; return me; },
        toggle: function (v) { said[name] = Object.assign(said[name] || {}, {shown: v}); return me; },
        show: function () { return answers.toggle(true); },
        ready: function (f) { f(); return me; },
        toJSON: function () { return it.words || it.parts.map(function (p) { return p.toJSON(); }).join(' | '); }
    };
    const me = new Proxy(function () {}, {get: function (_t, key) { return answers[key] || function () { return me; }; }});
    return me;
};
const known = {};
const $ = function (what) {
    if (typeof what !== 'string') { return element('?'); }
    if (what.charAt(0) === '<') { return element('new'); }
    known[what] = known[what] || element(what);
    return known[what];
};
$.each = function (list, f) { Object.keys(list).forEach(function (k) { f(k, list[k]); }); };
const document = {}, window = {location: {hash: ''}}, history = {};
const ajaxGet = function (url, _d, f) { asks[url] = f; }, ajaxCall = function () {}, saveFormToEndpoint = function () {};
const mapDataToFormUI = function () { return $('form'); };
"""


def drawn(url, answer):
    """What the page writes, by selector, once `url` has answered so: its own script, the Volt expressions replaced."""
    with open(VIEW, encoding='utf-8') as h:
        script = h.read().split('<script>', 1)[1].split('</script>', 1)[0]
    script = re.sub(r"\{\{ lang\._\('((?:[^'\\]|\\.)*)'\) \}\}", lambda m: m.group(1).replace('"', '\\"'), script)
    script = re.sub(r'\{\{.*?\}\}', 'volt', script)
    script = JQUERY + script + '\nasks[%s](%s);\nprocess.stdout.write(JSON.stringify(said));\n' % (json.dumps(url), json.dumps(answer))
    out = subprocess.run([shutil.which('node') or 'node', '-'], input=script, capture_output=True, text=True, timeout=60)
    if out.returncode:
        return {'error': out.stderr.strip()[-600:]}
    return json.loads(out.stdout)


OFF, LATE = 'switched off by the self-check: ', 'not yet switched off, or on again, by the self-check: '
if not shutil.which('node'):
    # on a CI runner a skip would pass with nothing looked at
    ok(not os.environ.get('CI'), 'node(1) is not here: the page is not looked at')
else:
    STATUS = {'classify': True, 'installed': True, 'running': True, 'since': 1, 'totals': {}, 'apps': [], 'categories': [],
              'unknown': 0, 'tables': {}, 'blocking': {'apps': ['YouTube'], 'pending': [], 'rules': 1, 'cut': 0, 'packets': 0,
                                                       'hardware': {'too_old': False, 'cut_in_hardware': True}}}
    IDS = {'ids': {'enabled': True, 'running': True, 'mode': 'ips', 'names': ['WAN'], 'interfaces': ['wan'], 'internal': ['lan']}, 'gone': 0}
    BOX = 'id="ac-blocks-off" class="alert alert-warning"'
    with open(VIEW, encoding='utf-8') as h:
        ok(h.read().split('id="maintabs"', 1)[0].count(BOX) == 1, 'the box is a warning, above the tabs')
    for off, late, want in ((False, False, ''), (True, False, 'Application blocks: ' + OFF), (False, True, 'Application blocks: ' + LATE)):
        got = drawn('/api/appcontrol/service/status', dict(STATUS, blocking=dict(STATUS['blocking'], off=off, late=late)))
        box, line = got.get('#ac-blocks-off', got), got.get('#ac-blocking', got)
        ok(box.get('shown') is bool(want) and (not want or box.get('text', '').startswith(want)),
           'the page, off %s, not done yet %s, its box: %s' % (off, late, box))
        # each fact of the line stands between two marks (apart() in the page)
        ok(line.get('text', '').startswith('\u2068Blocked: ') is (not want) and got.get('#ac-hw-on', {}).get('shown') is (not want)
           and got.get('#ac-blocking-line', {}).get('shown') is (not want), '... and the line of what is blocked: %s' % line)
        said = drawn('/api/appcontrol/service/rules', dict(IDS, off=off, late=late))
        said = said.get('#ac-ids', said)
        ok(said.get('text', '?').startswith('Intrusion Detection runs in IPS mode') and said.get('shown') is True,
           '... and its Rules tab, what Suricata drops of its own said whatever is off: %s' % said)
    # what waits for Apply is said meanwhile too, and with nothing chosen to be blocked there is no box
    got = drawn('/api/appcontrol/service/status', dict(STATUS, blocking=dict(STATUS['blocking'], off=True, late=False, pending=['TikTok'])))
    ok(got.get('#ac-blocking', {}).get('text') == 'Chosen to be blocked, not applied yet: TikTok.' and got['#ac-blocks-off']['shown'] is True,
       'off, with a choice not applied yet: %s' % got.get('#ac-blocking', got))
    got = drawn('/api/appcontrol/service/status', dict(STATUS, blocking=dict(STATUS['blocking'], off=True, late=False, apps=[], rules=0)))
    ok(got.get('#ac-blocks-off', got).get('shown') is False, 'off, and nothing chosen to be blocked: %s' % got.get('#ac-blocks-off', got))

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
