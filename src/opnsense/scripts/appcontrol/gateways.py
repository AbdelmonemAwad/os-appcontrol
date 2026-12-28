#!/usr/local/bin/python3
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-appcontrol (https://github.com/AbdelmonemAwad/os-appcontrol). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
"""The owner's rules that send a connection by a gateway and name one of this plugin's tables -
OPNsense's own policy routing: what each rule says, whether pf holds it with its
gateway now, the connections it holds, and whether a connection in hardware keeps the rule's gateway.

The plugin writes no rule for it: a rule with a gateway is OPNsense's own (Firewall: Rules, its
Gateway field), and the plugin's tables are aliases a rule names like any other. What is read:

- config.xml, with ElementTree: the rules of Firewall: Rules (OPNsense/Firewall/Filter/rules/rule)
  and the older ones of the filter section, which OPNsense 26.7 still loads
  (filter_core_rules_user()) and moves to Firewall: Rules through its migration page; the gateways,
  for their family; this plugin's aliases, named PREFIX and described DESCRIPTION; and the
  interfaces and interface groups, for their names and for the rules' order.
- pf's rules as loaded, `pfctl -v -s rules`: a rule of Firewall: Rules carries its uuid as its label
  (FilterRuleField::serialize()), so its lines are found by it - with route-to when OPNsense knew
  its gateway - with the connections it holds now (States) and its counts since the rules were last
  loaded. An older rule's label is OPNsense's hash of its whole entry (Util::calcRuleHash()), not
  made again here: such a rule is judged by config.xml alone.
- sysctl, the os-xgs-npu drivers' counts since os-xgs-npu #1184 (dev.octep.0.dp.flow_rt and
  flow_rt_kept on the XGS 3300, dev.npuep.0.flow.rt and rt_kept on the XGS 136): the connections
  made in hardware with the next hop of a rule - route-to or reply-to, of any rule, not these alone -
  and the times one was left to the host, an attempt each. A driver loaded without them takes a
  connection in hardware by the main route, whatever its rule's gateway. The nodes are read here
  directly, read only: a driver that renamed them would read as one without them.

What a rule cannot do is OPNsense's own word (26.7): a block or a reject rule loses its gateway
(FilterRule::parseFilterRules()); a rule whose family is not its gateway's is loaded switched off. A
rule for IPv4 and IPv6 at once is first made one rule of each family (Rule::reader()), and then the
half whose family is not its gateway's is loaded switched off: only the gateway's family goes by it,
and the other goes on to the rules below. The family is checked only for a gateway in the firewall's
list of gateways: one switched off, or one without an address, is not there (Plugin::setGateways()),
and its rule is loaded without route-to whatever its family - pf's rules say so.

A rule in force can still send nothing by its gateway: pf's first rule that matches decides, and a pass
rule pf holds before it may take its connections first - the rule that passes the interface's network to
any, above it (lab of 2026-11-22 and 2026-11-29 on the XGS 136: the connections went by the main route
under the default LAN rule while the page said in force). So a rule of Firewall: Rules in force is said to
be shadowed by the first pass rule of Firewall: Rules that pf holds before it, quick, and that takes every
connection it would: on each of its interfaces - every interface when it names none - in its direction or
any, of its family or both, any protocol, no port nor other condition, to any, and from any or from the
network of the one interface the rule is on. The order is pf's own, read by the rules' labels. A rule
narrower than that is not looked into, nor an older rule of the filter section (its label is not made
again here) nor OPNsense's own rules: what is said is only what certainly takes the connections first.

The rules are listed in pf's order, the first that matches deciding: OPNsense gives each a priority
(FilterRuleField::getPriority(), filter_core_rules_user()) - a rule on several interfaces, or on all
but one, before a rule on an interface group, by the group's sequence, before a rule on one
interface - and at the same priority the rules of Firewall: Rules, by their sequence, come before
the older ones (plugins_firewall() runs first). A rule of Firewall: Rules on no interface config.xml
holds is not loaded, and is listed last. An interface is named as OPNsense's pages name it
(convert_friendly_interface_to_friendly_descr()): its description, else its key in capitals.

This file is the same in os-useridentity and os-appcontrol but for the three names below.

    gateways.py            print {rules, counts, pf, hardware} as JSON; read only, exits 0 whatever
                           it could not read
    gateways.py hardware   print {hardware} alone, from sysctl - the line under the grid, which needs
                           neither config.xml nor pf's rules
"""

import json
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

# The plugin's own: its aliases, and the side of a rule its tables belong on.
PREFIX = 'appcontrol_'
DESCRIPTION = 'Application Control: '
SIDE = 'destination'       # the tables hold servers: a rule names them as where its connections go

CONFIG = '/conf/config.xml'
SAVE_WAIT = 5.0         # seconds a save of config.xml under way is waited for, at most
SAVE_LOOK = 0.1         # and between two looks at it meanwhile
PFCTL = '/sbin/pfctl'
SYSCTL = '/sbin/sysctl'
DRIVERS = (
    # driver, its node, the count of connections made with a rule's next hop, of the times one was left to the host
    ('octep', 'dev.octep.0.dp.', 'flow_rt', 'flow_rt_kept'),
    ('npuep', 'dev.npuep.0.flow.', 'rt', 'rt_kept'),
)
# read for each driver: hw_to_pf says the driver is loaded (os-xgs-npu's count_to_pf), the others its counts
NAMES = tuple(node + name for _, node, rt, kept in DRIVERS for name in ('hw_to_pf', rt, kept))
LABEL = re.compile(r'\blabel "([^"]*)"')
# a rule of Firewall: Rules with one of these is narrower than the interface, family and addresses say: such an
# earlier rule is not taken to pass every connection a rule with a gateway would (shadowing())
NARROWING = ('source_port', 'destination_port', 'tagged', 'sched', 'os', 'prio', 'tos', 'tcpflags1', 'tcpflags2')
ROUTE = re.compile(r'\broute-to\b')
COUNTS = re.compile(r'\bPackets:\s*(\d+)\s+Bytes:\s*(\d+)\s+States:\s*(\d+)')
UUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
FAMILIES = ('inet', 'inet6')
# pf's place for a rule (FilterRuleField::getPriority()): several interfaces, a group, one, none known
FLOATING, GROUP, ONE, NOT_LOADED = 200000, 300000, 400000, 600000
# interfaces OPNsense names by itself, before config.xml's (convert_friendly_interface_to_friendly_descr())
NAMED = {'l2tp': 'L2TP', 'pptp': 'PPTP', 'pppoe': 'PPPoE', 'openvpn': 'OpenVPN', 'enc0': 'IPsec', 'ipsec': 'IPsec',
         'IPsec': 'IPsec'}


def _text(node, tag, default=''):
    found = node.find(tag) if node is not None else None
    if found is None:
        return default
    return (found.text or '').strip()


def _items(text):
    return [part.strip() for part in (text or '').split(',') if part.strip()]


def ours(root):
    """{name: switched on} of this plugin's aliases in Firewall: Aliases."""
    out = {}
    for alias in root.findall('OPNsense/Firewall/Alias/aliases/alias'):
        name = _text(alias, 'name')
        if name.startswith(PREFIX) and _text(alias, 'description').startswith(DESCRIPTION):
            out[name] = _text(alias, 'enabled', '1') == '1'
    return out


def gateways(root):
    """{name: {'family', 'off', 'kind'}} of System: Gateways - each gateway (OPNsense/Gateways, and the
    older gateways section), and each group (gateways/gateway_group), whose family is its first known
    member's: its tiers in item, item2 to item5, names separated by commas as OPNsense 26.7 saves them,
    or one name|tier|address an item as before. A gateway made by an interface itself (WAN_DHCP, for
    one) is not in config.xml until edited: not known here."""
    out = {}
    for node in root.findall('OPNsense/Gateways/gateway_item') + root.findall('gateways/gateway_item'):
        name = _text(node, 'name')
        if name and name not in out:
            out[name] = {'family': _text(node, 'ipprotocol'), 'off': _text(node, 'disabled', '0') == '1',
                         'kind': 'gateway'}
    for node in root.findall('gateways/gateway_group'):
        name = _text(node, 'name')
        members = [part.split('|')[0].strip() for tag in ('item', 'item2', 'item3', 'item4', 'item5')
                   for item in node.findall(tag) for part in (item.text or '').split(',')]
        family = next((out[m]['family'] for m in members if m in out and out[m]['family']), '')
        if name and name not in out:
            out[name] = {'family': family, 'off': False, 'kind': 'group'}
    return out


def _sequence(node):
    text = _text(node, 'sequence')
    return int(text) if text.isdigit() else 0


def interfaces(root):
    """{'names': {key: as OPNsense names it}, 'groups': {keys of groups}, 'sequence': {group: its
    sequence}} - config.xml's interfaces, an interface group among them with its type group, and
    Firewall: Groups (ifgroups/ifgroupentry)."""
    names, groups = {}, set()
    section = root.find('interfaces')
    for node in (list(section) if section is not None else []):
        names[node.tag] = _text(node, 'descr') or node.tag.upper()
        if _text(node, 'type') == 'group':
            groups.add(node.tag)
    sequence = {}
    for node in root.findall('ifgroups/ifgroupentry'):
        name = _text(node, 'ifname')
        if name:
            sequence[name] = _sequence(node)
    return {'names': names, 'groups': groups, 'sequence': sequence}


def priority(rule, where):
    """pf's place for a rule: FilterRuleField::getPriority() for one of Firewall: Rules, the place
    filter_core_rules_user() gives an older one."""
    faces = rule['interfaces']
    if rule['store'] == 'rules':
        if faces and not any(face in where['names'] for face in faces):
            return NOT_LOADED
        if len(faces) != 1 or rule['interface_not']:
            return FLOATING
        if faces[0] in where['groups']:
            return GROUP + where['sequence'].get(faces[0], 0)
        return ONE
    if rule['floating']:
        return FLOATING
    if len(faces) == 1 and faces[0] in where['sequence']:
        return GROUP + where['sequence'][faces[0]]
    return ONE


def named_interface(key, where):
    return NAMED.get(key) or where['names'].get(key) or key


def new_rules(root):
    """Firewall: Rules' rules that have a gateway, by their sequence."""
    out = []
    nodes = sorted(root.findall('OPNsense/Firewall/Filter/rules/rule'), key=_sequence)
    for node in nodes:
        gateway = _text(node, 'gateway')
        if not gateway:
            continue
        out.append({
            'store': 'rules', 'id': node.get('uuid') or '', 'enabled': _text(node, 'enabled', '1') == '1',
            'action': _text(node, 'action', 'pass') or 'pass', 'interfaces': _items(_text(node, 'interface')),
            'interface_not': _text(node, 'interfacenot', '0') == '1', 'floating': False,
            'direction': _text(node, 'direction', 'in') or 'in', 'family': _text(node, 'ipprotocol', 'inet') or 'inet',
            'source': _items(_text(node, 'source_net')) or ['any'], 'source_not': _text(node, 'source_not', '0') == '1',
            'destination': _items(_text(node, 'destination_net')) or ['any'],
            'destination_not': _text(node, 'destination_not', '0') == '1',
            'gateway': gateway, 'description': _text(node, 'description'),
        })
    return out


def _legacy_side(node):
    if node is None:
        return ['any'], False
    address = _text(node, 'address')
    network = _text(node, 'network')
    items = [address] if address else ([network] if network else ['any'])
    return items, node.find('not') is not None


def old_rules(root):
    """The filter section's older rules that have a gateway, in their place. One is switched off when
    its disabled holds anything but 0, as OPNsense's rule parser takes it."""
    out = []
    for index, node in enumerate(root.findall('filter/rule')):
        gateway = _text(node, 'gateway')
        if not gateway:
            continue
        source, source_not = _legacy_side(node.find('source'))
        destination, destination_not = _legacy_side(node.find('destination'))
        out.append({
            'store': 'filter', 'id': str(index), 'enabled': _text(node, 'disabled') in ('', '0'),
            'action': _text(node, 'type', 'pass') or 'pass', 'interfaces': _items(_text(node, 'interface')),
            'interface_not': False, 'floating': node.find('floating') is not None,
            'direction': _text(node, 'direction', 'in') or 'in', 'family': _text(node, 'ipprotocol', 'inet') or 'inet',
            'source': source, 'source_not': source_not, 'destination': destination,
            'destination_not': destination_not, 'gateway': gateway, 'description': _text(node, 'descr'),
        })
    return out


def named(rule, mine):
    """The plugin's tables a rule names: [{'name', 'side', 'inverted', 'enabled'}]."""
    out = []
    for side in ('source', 'destination'):
        for item in rule[side]:
            if item in mine:
                out.append({'name': item, 'side': side, 'inverted': rule[side + '_not'], 'enabled': mine[item]})
    return out


def judge(rule, tables, known):
    """(state or None, problems) from config.xml alone; None leaves the state to pf's rules."""
    problems = []
    if any(t['side'] != SIDE for t in tables):
        problems.append('side')
    gateway = known.get(rule['gateway'])
    if gateway and gateway['off']:
        problems.append('gateway_off')
    if not rule['enabled']:
        return 'off', problems
    if rule['action'] != 'pass':
        return 'not_pass', problems
    if rule['family'] not in FAMILIES:
        # made one rule of each family first: the half of the gateway's family is loaded with it, the
        # other switched off - whether the first is in force is pf's to say
        problems.append('one_family')
    elif gateway and not gateway['off'] and gateway['family'] in FAMILIES and gateway['family'] != rule['family']:
        # a gateway switched off is not in the firewall's list: no family checked, pf says no route
        return 'family', problems
    if not any(t['enabled'] for t in tables):
        return 'table_off', problems
    return None, problems


def loaded(text):
    """{label: {'lines', 'route', 'states', 'packets', 'bytes', 'first', 'pass', 'quick'}} of pfctl -v -s rules:
    each rule line, then its counters on the line after it; 'first' the place of its first line among pf's rule
    lines, and whether that line passes and is quick."""
    out = {}
    entry = None
    place = 0
    for line in (text or '').splitlines():
        if line and not line[0].isspace():
            found = LABEL.search(line)
            entry = None
            place += 1
            if found:
                words = line.split()
                if words and words[0].startswith('@'):
                    words = words[1:]
                entry = out.get(found.group(1))
                if entry is None:
                    entry = out[found.group(1)] = {'lines': 0, 'route': False, 'states': 0, 'packets': 0, 'bytes': 0,
                                                   'first': place, 'pass': words[:1] == ['pass'], 'quick': 'quick' in words}
                entry['lines'] += 1
                entry['route'] = entry['route'] or bool(ROUTE.search(line))
            continue
        counted = COUNTS.search(line)
        if counted and entry is not None:
            entry['packets'] += int(counted.group(1))
            entry['bytes'] += int(counted.group(2))
            entry['states'] += int(counted.group(3))
            entry = None
    return out


def pass_rules(root):
    """The rules of Firewall: Rules that pass and are switched on, each with what it matches: those that could take
    a rule with a gateway's connections first (shadowing())."""
    out = []
    for node in root.findall('OPNsense/Firewall/Filter/rules/rule'):
        if _text(node, 'enabled', '1') != '1' or (_text(node, 'action', 'pass') or 'pass') != 'pass':
            continue
        out.append({
            'id': node.get('uuid') or '', 'description': _text(node, 'description'),
            'interfaces': _items(_text(node, 'interface')), 'interface_not': _text(node, 'interfacenot', '0') == '1',
            'direction': _text(node, 'direction', 'in') or 'in', 'family': _text(node, 'ipprotocol', 'inet') or 'inet',
            'protocol': (_text(node, 'protocol', 'any') or 'any').lower(),
            'source': _items(_text(node, 'source_net')) or ['any'], 'source_not': _text(node, 'source_not', '0') == '1',
            'destination': _items(_text(node, 'destination_net')) or ['any'],
            'destination_not': _text(node, 'destination_not', '0') == '1',
            'narrowed': any(_text(node, tag) for tag in NARROWING),
        })
    return out


def takes_all(earlier, rule, family):
    """Whether a pass rule matches every connection the rule with a gateway would: on each of the rule's
    interfaces - on every interface when it names none, on every one but those it names when inverted - in the
    rule's direction or any, of the rule's family (that of its gateway, for one of both) or both, any protocol and
    no port nor other condition (NARROWING), to any, and from any or from the network of the one interface the
    rule is on (its key as Firewall: Rules saves it: the devices that come in there)."""
    if earlier['narrowed'] or earlier['protocol'] != 'any' or earlier['direction'] not in (rule['direction'], 'any'):
        return False
    if earlier['family'] != 'inet46' and earlier['family'] != family:
        return False
    faces = set(rule['interfaces'])
    if earlier['interfaces']:
        if rule['interface_not'] or not faces:
            return False
        named = set(earlier['interfaces'])
        if (faces & named) if earlier['interface_not'] else (faces - named):
            return False
    one = rule['interfaces'] if len(rule['interfaces']) == 1 and not rule['interface_not'] else []
    if earlier['source_not'] or earlier['source'] not in (['any'], one):
        return False
    return not earlier['destination_not'] and earlier['destination'] == ['any']


def shadowing(rule, earlier, pf, known):
    """The first pass rule of Firewall: Rules that pf holds before this one, quick, and that takes every
    connection it would (takes_all()) - those connections go that rule's way, not by this gateway - or None."""
    mine = pf.get(rule['id'])
    if mine is None:
        return None
    family = rule['family'] if rule['family'] in FAMILIES else (known.get(rule['gateway']) or {}).get('family')
    best = None
    for other in earlier:
        found = pf.get(other['id'])
        if other['id'] == rule['id'] or found is None or not (found['pass'] and found['quick']):
            continue
        if found['first'] < mine['first'] and takes_all(other, rule, family):
            if best is None or found['first'] < pf[best['id']]['first']:
                best = other
    return best


def hardware(text):
    """{'driver', 'follows', 'rt', 'kept'} from sysctl's "name: value" lines: no driver - pf alone; a driver
    with the counts - a connection in hardware keeps its rule's gateway; one without - it does not."""
    values = {}
    for line in (text or '').splitlines():
        name, _, value = line.partition(':')
        if name.strip() in NAMES and value.strip().isdigit():
            values[name.strip()] = int(value.strip())
    for driver, node, rt, kept in DRIVERS:
        if any(name.startswith(node) for name in values):
            follows = node + rt in values
            return {'driver': driver, 'follows': follows, 'rt': values.get(node + rt), 'kept': values.get(node + kept)}
    return {'driver': None, 'follows': None, 'rt': None, 'kept': None}


def href(rule):
    if rule['store'] == 'rules' and UUID.match(rule['id']):
        return '/ui/firewall/filter#' + rule['id']
    return '/ui/firewall/migration'


def config_root(path=CONFIG):
    """config.xml's root element. OPNsense saves the file in place: Config::save() empties it, builds the new text
    and only then writes it, so a read that meets a save finds nothing in it, or a text without its end. It is
    looked at again until it is whole, SAVE_WAIT seconds at most; one that stays broken is an error, as it is to
    ET.parse(), and one that is not there is one at once. It is read in one piece: a save between two would
    spoil what began whole. OPNsense's lock is not waited for: a page's action holds it over a whole file."""
    give_up = time.monotonic() + SAVE_WAIT
    while True:
        try:
            with open(path, 'rb') as handle:
                text = handle.read()
            return ET.fromstring(text)
        except ET.ParseError:
            if time.monotonic() >= give_up:
                raise
        time.sleep(SAVE_LOOK)


def report(config=CONFIG, rules_text=None, sysctl_text=None):
    """What the page shows. rules_text is pfctl -v -s rules' output, None when it could not be read."""
    out = {'rules': [], 'counts': {'rules': 0, 'in_force': 0, 'attention': 0}, 'pf': rules_text is not None,
           'hardware': hardware(sysctl_text)}
    try:
        root = config_root(config)
    except (OSError, ET.ParseError):
        out['error'] = 'config.xml could not be read'
        return out
    mine = ours(root)
    known = gateways(root)
    where = interfaces(root)
    pf = loaded(rules_text) if rules_text is not None else None
    passing = pass_rules(root)
    # pf's order: by priority, then Firewall: Rules' before the older ones; sorted() keeps each store's own order
    for rule in sorted(new_rules(root) + old_rules(root), key=lambda r: (priority(r, where), r['store'] != 'rules')):
        tables = named(rule, mine)
        if not tables:
            continue
        state, problems = judge(rule, tables, known)
        found = (pf or {}).get(rule['id']) if rule['store'] == 'rules' else None
        if state is None:
            if rule['store'] != 'rules':
                state = 'older'
            elif pf is None:
                state = 'unknown'
            elif found is None:
                state = 'not_loaded'
            else:
                state = 'in_force' if found['route'] else 'no_route'
        before = shadowing(rule, passing, pf, known) if state == 'in_force' else None
        if before is not None:
            problems.append('shadowed')
        gateway = known.get(rule['gateway']) or {}
        out['rules'].append({
            'store': rule['store'], 'id': rule['id'], 'description': rule['description'],
            'interfaces': rule['interfaces'], 'interface_names': [named_interface(i, where) for i in rule['interfaces']],
            'direction': rule['direction'], 'family': rule['family'],
            'gateway': rule['gateway'], 'gateway_kind': gateway.get('kind', ''), 'tables': tables,
            'state': state, 'problems': problems, 'href': href(rule),
            'states': found['states'] if found else None, 'packets': found['packets'] if found else None,
            'bytes': found['bytes'] if found else None,
            'shadowed_by': {'id': before['id'], 'description': before['description'],
                            'href': href({'store': 'rules', 'id': before['id']})} if before else None,
        })
    rows = out['rules']
    out['counts'] = {'rules': len(rows), 'in_force': sum(1 for r in rows if r['state'] == 'in_force'),
                     'attention': sum(1 for r in rows if r['state'] not in ('in_force', 'off') or r['problems'])}
    return out


def read_rules(pfctl=PFCTL):
    try:
        done = subprocess.run([pfctl, '-v', '-s', 'rules'], capture_output=True, text=True, errors='replace',
                              timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def read_sysctl(sysctl=SYSCTL):
    """sysctl -i: a name this kernel does not have is left out, not an error."""
    try:
        return subprocess.run([sysctl, '-i'] + list(NAMES), capture_output=True, text=True, errors='replace',
                              timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def main(argv):
    try:
        if argv[1:] == ['hardware']:
            print(json.dumps({'hardware': hardware(read_sysctl())}))
        else:
            print(json.dumps(report(rules_text=read_rules(), sysctl_text=read_sysctl())))
    except Exception as error:                                           # noqa: BLE001
        print(json.dumps({'error': 'the rules with a gateway could not be read: %r' % error}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
