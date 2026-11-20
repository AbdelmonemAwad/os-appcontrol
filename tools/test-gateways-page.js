#!/usr/bin/env node
// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
/*
 * The page's script for the rules with a gateway (views/OPNsense/AppControl/index.volt, between GW-BEGIN
 * and GW-END - os-useridentity's own block, tested there with its whole page), run under node with
 * stand-ins for what it reaches: jQuery as far as it uses it, UIBootgrid, and the page's own count() and
 * plain(). Each lang._() is its English text, as the page shows it without a catalogue.
 *
 * What is checked: the grid asked of its own search; each state and problem in its words, one not known
 * as pf not read; the tables inverted and switched off; the rule linked to its own page; a group said;
 * the counts; and the line under the grid - a driver that keeps a rule's gateway in hardware with its
 * counts, one that does not warned, none silent.
 *
 *   node tools/test-gateways-page.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const VOLT = path.join(path.dirname(__dirname), 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'AppControl',
    'index.volt');

let failures = 0;
let checks = 0;

function check(name, got, want) {
    checks++;
    const ok = JSON.stringify(got) === JSON.stringify(want);
    if (!ok) {
        failures++;
    }
    console.log((ok ? 'ok   ' : 'FAIL ') + name + (ok ? '' : ' - got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want)));
}

function block() {
    const text = fs.readFileSync(VOLT, 'utf8');
    const begin = text.indexOf('/* GW-BEGIN */');
    const end = text.indexOf('/* GW-END */');
    if (begin < 0 || end < begin) {
        throw new Error('no GW-BEGIN ... GW-END block in index.volt');
    }
    return text.slice(begin, end).replace(/\{\{ lang\._\('((?:[^'\\]|\\.)*)'\) \}\}/g, function (all, said) {
        return said.replace(/\\(.)/g, '$1');
    });
}

class El {
    constructor() {
        this.classes = [];
        this.said = '';
        this.shown = null;
        this.grid = null;
    }

    addClass(name) { if (!this.classes.includes(name)) { this.classes.push(name); } return this; }
    removeClass(name) { this.classes = this.classes.filter((n) => n !== name); return this; }
    text(value) { if (value === undefined) { return this.said; } this.said = String(value); return this; }
    html(value) { this.said = String(value).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'); return this; }
    show() { this.shown = true; return this; }
    hide() { this.shown = false; return this; }
    UIBootgrid(options) { this.grid = options; return this; }
}

function run() {
    const found = {};
    function $(what) {
        if (typeof what === 'string' && what.startsWith('<')) {
            return new El();
        }
        if (!found[what]) {
            found[what] = new El();
        }
        return found[what];
    }
    $.each = (items, handler) => (items || []).forEach((value, i) => handler(i, value));
    $.map = (items, handler) => (items || []).map((value, i) => handler(value, i));
    const sandbox = {
        $: $,
        count: (n) => (n === null || n === undefined || n === '' ? '-' : Number(n).toLocaleString()),
        plain: (value) => new El().html(value === null || value === undefined ? '' : String(value)).text(),
        out: {}
    };
    vm.createContext(sandbox);
    vm.runInContext(block() + '\nout.gwHardware = gwHardware;', sandbox);
    return { found: found, gwHardware: sandbox.out.gwHardware };
}

const page = run();
const grid = page.found['#grid-gateways'].grid;
check('the grid: its own search', grid.search, '/api/appcontrol/service/search_gateways');
const f = grid.options.formatters;
check('in force, and a table on the wrong side said beside it', f.gwState({}, { state: 'in_force', problems: ['side'] }),
    '<span class="text-success">in force</span><br/><span class="text-warning">the table holds servers and is the ' +
    'source: there it matches connections from them, not to them</span>');
check('a state or a problem not known: as pf not read, and left out', f.gwState({}, { state: 'new', problems: ['new'] }),
    '<span class="text-muted">pf\'s rules could not be read</span>');
check('each state its words',
    ['no_route', 'not_loaded', 'off', 'not_pass', 'family', 'table_off', 'older'].map((s) =>
        f.gwState({}, { state: s, problems: [] }).replace(/<[^>]*>/g, '')),
    ['loaded without its gateway: its connections take the main route',
        'not in pf: not applied yet, or its gateway is down and Firewall: Settings: Advanced skips the rules of a gateway down',
        'switched off', 'a block or reject rule: OPNsense sends nothing by a gateway on it',
        'a gateway of the other family: OPNsense loads the rule switched off', 'the table it names is switched off',
        'an older rule, not checked against pf: the migration page moves it to Firewall: Rules']);
check('a gateway switched off', f.gwState({}, { state: 'no_route', problems: ['gateway_off'] }).split('<br/>')[1],
    '<span class="text-warning">its gateway is switched off in System: Gateways</span>');
check('IPv4 and IPv6 in one rule, in force by the family of its gateway alone',
    f.gwState({}, { state: 'in_force', problems: ['one_family'] }).split('<br/>'),
    ['<span class="text-success">in force</span>', '<span class="text-warning">IPv4 and IPv6 in one rule: only the family of its gateway goes by the gateway; OPNsense loads the other half switched off, and that family goes on to the rules below</span>']);
check('the tables, inverted and switched off',
    f.gwTables({}, { tables: [{ name: 'appcontrol_YouTube', inverted: true, enabled: true },
        { name: 'appcontrol_cat_Video', enabled: false }] }),
    '<code>!appcontrol_YouTube</code> <code>appcontrol_cat_Video</code> <span class="text-muted">switched off</span>');
check('the rule linked to its own page, named Rule when it has no description',
    [f.gwRule({}, { href: '/ui/firewall/filter#x', description: 'Video by WAN2' }),
        f.gwRule({}, { href: '/ui/firewall/migration', description: '' })],
    ['<a href="/ui/firewall/filter#x">Video by WAN2</a>', '<a href="/ui/firewall/migration">Rule</a>']);
check('a group said', [f.gwGateway({}, { gateway: 'WAN2_GW', gateway_kind: '' }),
    f.gwGateway({}, { gateway: 'MULTI', gateway_kind: 'group' })], ['WAN2_GW', 'MULTI <span class="text-muted">Group</span>']);
check('the connections, none read', [f.gwNumber({ id: 'states' }, { states: 1234 }), f.gwNumber({ id: 'states' }, {})],
    [(1234).toLocaleString(), '-']);
page.gwHardware({ hardware: { driver: null } });
const line = page.found['#ac-gw-hw'];
check('no os-xgs-npu driver: no line', line.shown, false);
page.gwHardware({ hardware: { driver: 'octep', follows: true, rt: 5, kept: 0 } });
check('a driver that keeps the gateway of a rule in hardware: said, with its counts',
    [line.shown, line.said, line.classes.includes('text-warning')],
    [true, 'In hardware a connection keeps the gateway of its rule: 5 connections made with the next hop of a rule (route-to or reply-to, any rule) since the driver was loaded · 0 times one was left to the host',
        false]);
page.gwHardware({ hardware: { driver: 'npuep', follows: false } });
check('a driver that does not: warned', [line.shown, line.classes.includes('text-warning'),
    line.said], [true, true,
    'The driver loaded takes a connection in hardware by the main route, whatever the gateway of its rule: these rules need an os-xgs-npu whose driver keeps the gateway of a rule in hardware (#1184).']);
page.gwHardware({ error: 'No answer could be read.' });
check('no answer: no line', line.shown, false);

console.log(failures ? failures + ' of ' + checks + ' checks failed' : checks + ' checks passed');
process.exit(failures ? 1 : 0);
