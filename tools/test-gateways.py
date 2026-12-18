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
"""The rules with a gateway that name this plugin's tables (src/opnsense/scripts/<plugin>/gateways.py),
away from a firewall: config.xml written here, pfctl -v -s rules and sysctl's lines as FreeBSD writes
them, and stand-in pfctl and sysctl programs. The same test is in os-useridentity and os-appcontrol; it
builds its tables from the module's own PREFIX, DESCRIPTION and SIDE.

What is checked: a rule of Firewall: Rules found by its uuid in pf's rules - in force with route-to,
loaded without it, not loaded, pf not read - and its connections and counts summed over its lines; a
rule switched off, a block rule, one for IPv4 and IPv6 - its gateway's half in force, the other family
said - a gateway or a group of the other family, one switched off whose family is not checked, a
table switched off, a table on the wrong side, a gateway switched off, an inverted source, a table
among other items; rules that are not this plugin's matter - no gateway, no table of its own, an
owner's alias of the same prefix; the older rules of the filter section, judged by config.xml alone,
and how OPNsense reads their disabled; pf's order - several interfaces, all but one, an interface
group by its sequence, one interface, an interface config.xml does not hold, and the older rules
after those of Firewall: Rules at each - and the interfaces named as OPNsense's pages name them; the
counts; a rule in force shadowed by an earlier pass rule pf holds before it - the default LAN rule and
broader ones said and linked, the first in pf of two, narrower ones, later ones, one without quick,
switched off or a block rule not - and a rule not in force not looked at; the drivers' counts of a rule's
gateway
in hardware, a driver without them and none; the programs' answers and failures; and the script run
whole, printing JSON and exiting 0 with nothing to read, and asked for the hardware alone.

    python3 tools/test-gateways.py
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = glob.glob(os.path.join(ROOT, 'src', 'opnsense', 'scripts', '*', 'gateways.py'))[0]
sys.path.insert(0, os.path.dirname(SCRIPT))
import gateways  # noqa: E402

checks = failures = 0


def check(what, got, want):
    global checks, failures
    checks += 1
    if got == want:
        print('ok   ' + what)
    else:
        failures += 1
        print('FAIL %s\n     got  %r\n     want %r' % (what, got, want))


P, D, SIDE = gateways.PREFIX, gateways.DESCRIPTION, gateways.SIDE
OTHER = 'destination' if SIDE == 'source' else 'source'
T1, T2, TOFF, OWNER = P + 'one', P + 'two', P + 'off', P + 'owner'
U = ['11111111-1111-4111-8111-11111111111%d' % n for n in range(10)]
TMP = tempfile.mkdtemp(prefix='gw-test-')


def alias(name, description, enabled='1'):
    return ('<alias uuid="a-%s"><enabled>%s</enabled><name>%s</name><type>external</type>'
            '<description>%s</description></alias>' % (name, enabled, name, description))


ALIASES = (alias(T1, D + 'one') + alias(T2, D + 'two') + alias(TOFF, D + 'off', '0') + alias(OWNER, 'the owner\'s own'))
GATEWAYS = ('<OPNsense><Gateways><gateway_item uuid="g1"><disabled>0</disabled><name>WAN2_GW</name><interface>opt1</interface>'
            '<ipprotocol>inet</ipprotocol></gateway_item><gateway_item uuid="g2"><disabled>0</disabled><name>WAN6_GW</name>'
            '<ipprotocol>inet6</ipprotocol></gateway_item><gateway_item uuid="g3"><disabled>1</disabled><name>OFF_GW</name>'
            '<ipprotocol>inet</ipprotocol></gateway_item></Gateways></OPNsense>')
OLD_GATEWAYS = ('<gateways><gateway_item><name>OLD_GW</name><ipprotocol>inet</ipprotocol></gateway_item>'
                '<gateway_group><name>GROUP6</name><item>WAN6_GW|1|address</item></gateway_group>'
                '<gateway_group><name>GROUP4</name><item>NONE|1|address</item><item>WAN2_GW|2|address</item></gateway_group>'
                '<gateway_group><name>GROUP_NEW</name><item>NONE,OTHER</item><item2>WAN6_GW</item2><trigger>down</trigger>'
                '</gateway_group></gateways>')


def rule(uuid, table=T1, side=SIDE, gateway='WAN2_GW', sequence='10', **fields):
    values = {'enabled': '1', 'action': 'pass', 'interface': 'lan', 'direction': 'in', 'ipprotocol': 'inet',
              'source_net': 'any', 'source_not': '0', 'destination_net': 'any', 'destination_not': '0',
              'gateway': gateway, 'description': 'rule ' + uuid[-1], 'sequence': sequence}
    if table:
        values[side + '_net'] = table
    values.update(fields)
    return '<rule uuid="%s">%s</rule>' % (uuid, ''.join('<%s>%s</%s>' % (k, v, k) for k, v in values.items()))


# the interfaces: one described, one not, two interface groups as OPNsense 26.7 keeps them - in interfaces with
# their type, and in Firewall: Groups with their sequence
INTERFACES = ('<interfaces><lan><if>em1</if><descr>LAN</descr></lan><opt3><if>em3</if><descr>GUEST</descr></opt3>'
              '<opt4><if>em4</if></opt4><Staff><type>group</type><virtual>1</virtual><descr>Staff</descr></Staff>'
              '<Guests><type>group</type><virtual>1</virtual></Guests></interfaces>'
              '<ifgroups><ifgroupentry uuid="i1"><ifname>Staff</ifname><members>lan</members><sequence>5</sequence>'
              '</ifgroupentry><ifgroupentry uuid="i2"><ifname>Guests</ifname><members>opt3</members><sequence>2</sequence>'
              '</ifgroupentry></ifgroups>')


def write(rules='', legacy='', aliases=ALIASES):
    path = os.path.join(TMP, 'config.xml')
    with open(path, 'w') as handle:
        handle.write('<?xml version="1.0"?><opnsense>%s%s<OPNsense><Firewall><Alias><aliases>%s</aliases></Alias>'
                     '<Filter><rules>%s</rules></Filter></Firewall></OPNsense>%s<filter>%s</filter></opnsense>'
                     % (INTERFACES, OLD_GATEWAYS, aliases, rules, GATEWAYS, legacy))
    return path


def pf_line(uuid, route=True, counts=(10, 1000, 2)):
    head = 'pass in quick on em1 %sinet from <%s:3> to any flags S/SA keep state label "%s"\n' % (
        'route-to (em2 198.51.100.1) ' if route else '', T1, uuid)
    return head + ('  [ Evaluations: 5         Packets: %d        Bytes: %d        States: %d     ]\n'
                   '  [ Inserted: uid 0 pid 77 State Creations: 9     ]\n' % counts)


def run(rules='', legacy='', pf='', sysctl='', aliases=ALIASES):
    return gateways.report(write(rules, legacy, aliases), pf, sysctl)


def only(result):
    return result['rules'][0] if len(result['rules']) == 1 else result['rules']


try:
    # in force: found by its uuid, with route-to; its two lines summed (two interfaces, or IPv4 and IPv6)
    pf = (pf_line(U[0]) + 'scrub on em0 all fragment reassemble\n'
          '  [ Evaluations: 1         Packets: 99        Bytes: 99        States: 99    ]\n'
          + '@7 ' + pf_line(U[0], counts=(5, 500, 1)))
    got = only(run(rule(U[0]), pf=pf))
    check('in force: a rule of Firewall: Rules found in pf by its uuid, with route-to', got['state'], 'in_force')
    check('in force: its connections and counts summed over its lines, "@N" before a line read as -vv writes it, '
          'a rule without a label between them not counted',
          (got['states'], got['packets'], got['bytes']), (3, 15, 1500))
    check('in force: what the page is given of it', {k: got[k] for k in ('store', 'id', 'description', 'interfaces',
          'interface_names', 'direction', 'family', 'gateway', 'gateway_kind', 'problems', 'href')},
          {'store': 'rules', 'id': U[0], 'description': 'rule 0', 'interfaces': ['lan'], 'interface_names': ['LAN'],
           'direction': 'in',
           'family': 'inet', 'gateway': 'WAN2_GW', 'gateway_kind': 'gateway', 'problems': [],
           'href': '/ui/firewall/filter#' + U[0]})
    check('in force: the table it names, on its own side', got['tables'],
          [{'name': T1, 'side': SIDE, 'inverted': False, 'enabled': True}])
    check('loaded without route-to: OPNsense did not know its gateway',
          only(run(rule(U[0]), pf=pf_line(U[0], route=False)))['state'], 'no_route')
    got = only(run(rule(U[0]), pf=pf_line(U[1])))
    check('not in pf: not loaded, and no counts', (got['state'], got['states'], got['packets']), ('not_loaded', None, None))
    got = run(rule(U[0]), pf=None)
    check('pf\'s rules not read: unknown, and said', (got['rules'][0]['state'], got['pf']), ('unknown', False))
    check('pf read: said', run(rule(U[0]), pf='')['pf'], True)

    # what config.xml alone says
    check('switched off', only(run(rule(U[0], enabled='0'), pf=pf_line(U[0])))['state'], 'off')
    check('a block rule: OPNsense drops its gateway', only(run(rule(U[0], action='block'), pf=pf))['state'], 'not_pass')
    check('a reject rule: the same', only(run(rule(U[0], action='reject'), pf=pf))['state'], 'not_pass')
    # IPv4 and IPv6 in one rule: OPNsense makes one rule of each family and loads the IPv6 half switched off,
    # so pf holds its IPv4 line alone, with route-to (OPNsense 26.7's FilterRule, run on such a rule)
    got = only(run(rule(U[0], ipprotocol='inet46'), pf=pf_line(U[0])))
    check('IPv4 and IPv6 in one rule: its gateway\'s half in force, the other family said',
          (got['state'], got['problems'], got['family']), ('in_force', ['one_family'], 'inet46'))
    got = only(run(rule(U[0], ipprotocol='inet46', gateway='WAN_DHCP'), pf=pf_line(U[0], route=False)))
    check('IPv4 and IPv6 in one rule, a gateway of no family known here: pf says, the other family said',
          (got['state'], got['problems']), ('no_route', ['one_family']))
    got = only(run(rule(U[0], ipprotocol='inet46', action='block'), pf=pf))
    check('IPv4 and IPv6 in a block rule: no gateway at all, nothing more said', (got['state'], got['problems']),
          ('not_pass', []))
    check('an IPv6 gateway on an IPv4 rule: switched off by OPNsense',
          only(run(rule(U[0], gateway='WAN6_GW'), pf=pf))['state'], 'family')
    check('an IPv4 gateway on an IPv6 rule: the same',
          only(run(rule(U[0], ipprotocol='inet6'), pf=pf))['state'], 'family')
    got = only(run(rule(U[0], gateway='GROUP6'), pf=pf))
    check('a group: its family its first known member\'s, and its kind', (got['state'], got['gateway_kind']),
          ('family', 'group'))
    got = only(run(rule(U[0], gateway='GROUP4'), pf=pf))
    check('a group whose first member is not known: the next one\'s family', (got['state'], got['gateway_kind']),
          ('in_force', 'group'))
    got = only(run(rule(U[0], gateway='GROUP_NEW'), pf=pf))
    check('a group as OPNsense 26.7 saves it - tiers in item and item2, names separated by commas: the family of its second tier '
          'family', (got['state'], got['gateway_kind']), ('family', 'group'))
    got = only(run(rule(U[0], gateway='OLD_GW'), pf=pf))
    check('a gateway of the older gateways section: known', (got['state'], got['gateway_kind']), ('in_force', 'gateway'))
    got = only(run(rule(U[0], gateway='WAN_DHCP'), pf=pf))
    check('a gateway config.xml does not hold (an interface\'s own): no family judged, pf says',
          (got['state'], got['gateway_kind']), ('in_force', ''))
    got = only(run(rule(U[0], table=TOFF), pf=pf))
    check('its only table switched off', (got['state'], got['tables'][0]['enabled']), ('table_off', False))
    got = only(run(rule(U[0], gateway='OFF_GW'), pf=pf_line(U[0], route=False)))
    check('its gateway switched off: said, and pf has it without route-to', (got['state'], got['problems']),
          ('no_route', ['gateway_off']))
    got = only(run(rule(U[0], gateway='OFF_GW', ipprotocol='inet6'), pf=pf_line(U[0], route=False)))
    check('its gateway switched off and of the other family: not in the firewall\'s list, so no family checked - '
          'loaded without route-to', (got['state'], got['problems']), ('no_route', ['gateway_off']))
    got = only(run(rule(U[0], side=OTHER), pf=pf))
    check('a table on the other side: said beside its state', (got['state'], got['problems'], got['tables'][0]['side']),
          ('in_force', ['side'], OTHER))
    got = only(run(rule(U[0], **{SIDE + '_not': '1'}), pf=pf))
    check('an inverted table: every one but', got['tables'][0]['inverted'], True)
    got = only(run(rule(U[0], table='lan,%s,%s' % (T1, TOFF)), pf=pf))
    check('a table among other items, a second switched off: the rule is judged by those on',
          ([t['name'] for t in got['tables']], got['state']), ([T1, TOFF], 'in_force'))

    # not this plugin's matter
    rules = (rule(U[1], gateway='') + rule(U[2], table='lan') + rule(U[3], table=OWNER) +
             rule(U[4], table=P + 'unknown'))
    check('no gateway, no table of its own, an owner\'s alias of its prefix, an alias not there: none shown',
          run(rules, pf=pf)['rules'], [])

    # the older rules of the filter section
    legacy = ('<rule><type>pass</type><interface>lan</interface><source><any/></source><destination><any/></destination>'
              '<descr>no gateway</descr></rule>'
              '<rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><gateway>WAN2_GW</gateway>'
              '<%s><not/><address>%s</address></%s><%s><any/></%s><descr>older</descr></rule>'
              '<rule><disabled>1</disabled><type>pass</type><gateway>WAN2_GW</gateway><%s><address>%s</address></%s>'
              '<descr>older off</descr></rule>'
              '<rule><disabled>0</disabled><type>block</type><gateway>WAN2_GW</gateway><%s><address>%s</address></%s>'
              '<descr>older block</descr></rule>'
              '<rule><disabled/><type>pass</type><gateway>WAN2_GW</gateway><%s><network>lan</network></%s>'
              '<descr>older, a network</descr></rule>') % (SIDE, T1, SIDE, OTHER, OTHER, SIDE, T1, SIDE, SIDE, T1, SIDE,
                                                            SIDE, SIDE)
    got = run('', legacy, pf=pf)['rules']
    check('older rules: those with a gateway and a table of the plugin\'s, by their place among all',
          [(r['id'], r['description'], r['state']) for r in got],
          [('1', 'older', 'older'), ('2', 'older off', 'off'), ('3', 'older block', 'not_pass')])
    check('an older rule: inverted by <not/>, edited through the migration page, no counts',
          (got[0]['tables'][0]['inverted'], got[0]['href'], got[0]['states'], got[0]['store']),
          (True, '/ui/firewall/migration', None, 'filter'))

    # order and counts
    got = run(rule(U[5], sequence='20') + rule(U[6], sequence='10', enabled='0') + rule(U[7], sequence='5', side=OTHER),
              legacy, pf=pf_line(U[5]) + pf_line(U[7]))
    check('one interface each: Firewall: Rules\' by their sequence, then the older ones', [r['id'] for r in got['rules']],
          [U[7], U[6], U[5], '1', '2', '3'])
    check('the counts: rules, in force, those to look at (a problem, or a state but in force or off)',
          got['counts'], {'rules': 6, 'in_force': 2, 'attention': 3})
    # pf's order (FilterRuleField::getPriority(), filter_core_rules_user()), whatever the sequence
    older = ''.join('<rule><type>pass</type>%s<interface>%s</interface><gateway>WAN2_GW</gateway>'
                    '<%s><address>%s</address></%s><descr>%s</descr></rule>' % (floating, face, SIDE, T1, SIDE, what)
                    for floating, face, what in (('<floating>yes</floating>', 'lan,opt3', 'older floating'),
                                                 ('', 'Staff', 'older group'), ('', 'opt4', 'older one')))
    got = run(rule(U[1], sequence='1', interface='opt4') + rule(U[2], sequence='50', interface='lan,opt3') +
              rule(U[3], sequence='7', interface='Staff') + rule(U[4], sequence='3', interface='Guests') +
              rule(U[5], sequence='2', interfacenot='1') + rule(U[6], sequence='0', interface='nothere'), older, pf='')
    check('pf\'s order: several interfaces or all but one, then a group by its sequence, then one interface, '
          'the older ones after those of Firewall: Rules at each, an interface not there last',
          [r['id'] for r in got['rules']], [U[5], U[2], '0', U[4], U[3], '1', U[1], '2', U[6]])
    check('the interfaces as OPNsense names them: a description, a key in capitals, a group, one not there',
          [r['interface_names'] for r in got['rules']][1:], [['LAN', 'GUEST'], ['LAN', 'GUEST'], ['GUESTS'], ['Staff'],
                                                            ['Staff'], ['OPT4'], ['OPT4'], ['nothere']])
    check('the interfaces as OPNsense names them by itself', gateways.named_interface('openvpn', {'names': {}}),
          'OpenVPN')
    check('nothing named: no rules, counts 0', run('', pf='')['counts'], {'rules': 0, 'in_force': 0, 'attention': 0})

    # shadowed: an earlier pass rule takes the connections first (the default LAN rule above it, XGS 136, 2026-11-29)
    D, E = U[8], U[9]

    def passing(uuid, sequence='1', **fields):
        """A pass rule of Firewall: Rules with no gateway and no table of the plugin's: the LAN's network to any."""
        values = {'source_net': 'lan', 'description': 'Default allow LAN to any'}
        values.update(fields)
        return rule(uuid, table=None, gateway='', sequence=sequence, **values)

    def pass_line(uuid, head='pass in quick on em1 inet from 192.0.2.0/24 to any flags S/SA keep state'):
        return '%s label "%s"\n  [ Evaluations: 9         Packets: 9        Bytes: 9        States: 1     ]\n' % (head, uuid)

    def shadow(earlier='', pf=None, gw=None):
        got = only(run(passing(D, **(earlier if isinstance(earlier, dict) else {})) + (gw or rule(U[0])),
                       pf=pass_line(D) + pf_line(U[0]) if pf is None else pf))
        return got['state'], got['problems'], (got['shadowed_by'] or {}).get('id')

    got = run(passing(D) + rule(U[0]), pf=pass_line(D) + pf_line(U[0]))
    check('shadowed: the default LAN rule before it in pf - in force still, the earlier rule said and linked, counted '
          'to look at', (only(got)['state'], only(got)['problems'], only(got)['shadowed_by'], got['counts']),
          ('in_force', ['shadowed'], {'id': D, 'description': 'Default allow LAN to any', 'href': '/ui/firewall/filter#' + D},
           {'rules': 1, 'in_force': 1, 'attention': 1}))
    check('not shadowed: in force with nothing before it, shadowed_by none', (only(run(rule(U[0]), pf=pf_line(U[0])))[
        'problems'], only(run(rule(U[0]), pf=pf_line(U[0])))['shadowed_by']), ([], None))
    check('not shadowed: the same rule after it in pf, whatever their sequence',
          shadow(pf=pf_line(U[0]) + pass_line(D)), ('in_force', [], None))
    check('shadowed: from any, to any, on every interface, of both families, in either direction',
          [shadow(e)[2] for e in ({'source_net': 'any'}, {'interface': ''}, {'interface': 'lan,opt3'},
                                  {'interface': 'opt3', 'interfacenot': '1'}, {'ipprotocol': 'inet46'},
                                  {'direction': 'any'})], [D] * 6)
    check('not shadowed: an earlier rule narrower than it - a port, a protocol, a tag, another network, another '
          'interface or all but its own, the other family, the other direction, a destination, an inversion',
          [shadow(e)[2] for e in ({'destination_port': '443'}, {'protocol': 'TCP'}, {'tagged': 'x'},
                                  {'source_net': 'opt3'}, {'interface': 'opt3'}, {'interface': 'lan', 'interfacenot': '1'},
                                  {'ipprotocol': 'inet6'}, {'direction': 'out'}, {'destination_net': 'opt3'},
                                  {'destination_not': '1'}, {'source_not': '1'})], [None] * 11)
    check('not shadowed: an earlier rule switched off, a block rule, one pf holds without quick, one pf does not hold',
          [shadow({'enabled': '0'})[2], shadow({'action': 'block'})[2],
           shadow(pf=pass_line(D, 'pass in on em1 inet from 192.0.2.0/24 to any keep state') + pf_line(U[0]))[2],
           shadow(pf=pf_line(U[0]))[2]], [None] * 4)
    check('not shadowed: on two interfaces, the earlier rule from one of their networks or on one of them',
          [shadow(e, gw=rule(U[0], interface='lan,opt3'))[2] for e in ({}, {'source_net': 'any'})], [None, None])
    check('a rule for IPv4 and IPv6 by an IPv4 gateway: shadowed by an earlier IPv4 rule',
          shadow(gw=rule(U[0], ipprotocol='inet46')), ('in_force', ['one_family', 'shadowed'], D))
    check('a rule not in force: not looked at for shadowing', shadow(pf=pass_line(D) + pf_line(U[0], route=False)),
          ('no_route', [], None))
    got = only(run(passing(D, sequence='5') + passing(E, sequence='2', source_net='any', description='any') + rule(U[0]),
                   pf=pass_line(E) + pass_line(D) + pf_line(U[0])))
    check('two earlier rules that take its connections: the first in pf said', got['shadowed_by']['id'], E)

    # the drivers
    check('no driver: pf alone', gateways.hardware(''), {'driver': None, 'follows': None, 'rt': None, 'kept': None})
    check('the XGS 3300\'s driver with the counts: a rule\'s gateway kept in hardware',
          gateways.hardware('dev.octep.0.dp.hw_to_pf: 1\ndev.octep.0.dp.flow_rt: 42\ndev.octep.0.dp.flow_rt_kept: 3\n'),
          {'driver': 'octep', 'follows': True, 'rt': 42, 'kept': 3})
    check('the XGS 3300\'s driver without them: not kept', gateways.hardware('dev.octep.0.dp.hw_to_pf: 0\n'),
          {'driver': 'octep', 'follows': False, 'rt': None, 'kept': None})
    check('the XGS 136\'s driver with the counts',
          gateways.hardware('dev.npuep.0.flow.hw_to_pf: 1\ndev.npuep.0.flow.rt: 7\ndev.npuep.0.flow.rt_kept: 0\n'),
          {'driver': 'npuep', 'follows': True, 'rt': 7, 'kept': 0})
    check('lines not asked for, and values not counts, left out',
          gateways.hardware('dev.octep.0.dp.other: 5\nkern.ostype: FreeBSD\ndev.npuep.0.flow.rt: x\n'),
          {'driver': None, 'follows': None, 'rt': None, 'kept': None})
    check('the hardware line in the report', run('', sysctl='dev.npuep.0.flow.hw_to_pf: 1\n')['hardware']['follows'],
          False)

    # the programs
    def program(name, body):
        path = os.path.join(TMP, name)
        with open(path, 'w') as handle:
            handle.write('#!/bin/sh\n' + body + '\n')
        os.chmod(path, 0o755)
        return path

    check('pfctl asked -v -s rules, its output taken', gateways.read_rules(program('pfctl', 'echo "$@"')), '-v -s rules\n')
    check('pfctl failing: not read', gateways.read_rules(program('pfctl-bad', 'echo no; exit 1')), None)
    check('pfctl not there: not read', gateways.read_rules(os.path.join(TMP, 'none')), None)
    check('sysctl asked -i and the six names', gateways.read_sysctl(program('sysctl', 'echo "$@"')).split(),
          ['-i'] + list(gateways.NAMES))
    check('sysctl not there: nothing', gateways.read_sysctl(os.path.join(TMP, 'none')), '')

    # config.xml not there; the script run whole
    got = gateways.report(os.path.join(TMP, 'none.xml'), None, '')
    check('config.xml not read: said, nothing shown', (got['rules'], got.get('error')), ([], 'config.xml could not be read'))
    done = subprocess.run([sys.executable, '-B', SCRIPT], capture_output=True, text=True, timeout=60)
    answer = json.loads(done.stdout) if done.stdout.strip().startswith('{') else None
    check('the script run whole: JSON, exit 0', (done.returncode, isinstance(answer, dict) and 'rules' in answer), (0, True))
    done = subprocess.run([sys.executable, '-B', SCRIPT, ''], capture_output=True, text=True, timeout=60)
    answer = json.loads(done.stdout) if done.stdout.strip().startswith('{') else None
    check('the script given an empty parameter, as configd gives one when asked for none: the whole report',
          (done.returncode, isinstance(answer, dict) and 'rules' in answer), (0, True))
    done = subprocess.run([sys.executable, '-B', SCRIPT, 'hardware'], capture_output=True, text=True, timeout=60)
    answer = json.loads(done.stdout) if done.stdout.strip().startswith('{') else None
    check('the script asked for the hardware alone: that, without the rules, exit 0',
          (done.returncode, sorted(answer) if isinstance(answer, dict) else answer), (0, ['hardware']))
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
