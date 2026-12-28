#!/usr/bin/env node
// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
// Origin: os-appcontrol (https://github.com/AbdelmonemAwad/os-appcontrol). These lines bind every
// copy of this file and every work made from it or from any part of it, whole or in excerpt: a
// port, a translation into any human or programming language, a rewording, a restructuring or a
// rewrite, and anything an automated system - a machine-learning model, a code or text generator -
// produces with this file or any part of it as its input. Each such work keeps these lines and the
// BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
// rewording these lines, or presenting such a work without them, infringes the author's copyright.
/*
 * The page's script for the rules with a gateway (views/OPNsense/AppControl/index.volt, between GW-BEGIN
 * and GW-END - os-useridentity's own block, tested there with its whole page), run under node with
 * stand-ins for what it reaches: jQuery as far as it uses it, UIBootgrid, and the page's own count() and
 * plain(). Each lang._() is its English text, as the page shows it without a catalogue.
 *
 * What is checked: the grid asked of its own search; each state and problem in its words, one not known
 * as pf not read; a rule shadowed by an earlier one, that rule linked; the tables inverted and switched off; the rule linked to its own page; a group said;
 * the counts; and the line under the grid - a driver that keeps a rule's gateway in hardware with its
 * counts, one that does not warned, none silent.
 *
 * And the page's empty lines (between EMPTY-BEGIN and EMPTY-END): the three grids the status call counts
 * say why they are empty - classifying off, nDPI missing, the classifier stopped, then what fills each -
 * and say nothing once they hold a row; the rules of the Rules tab and the rules with a gateway decide
 * from each load of their own grid: none, a search that found none, a row added, the last deleted, a
 * call that failed. The template: one full help switch per tab, each help block hidden until it is on,
 * and the columns the grids show by default.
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

function block(name) {
    const text = fs.readFileSync(VOLT, 'utf8');
    const begin = text.indexOf('/* ' + name + '-BEGIN */');
    const end = text.indexOf('/* ' + name + '-END */');
    if (begin < 0 || end < begin) {
        throw new Error('no ' + name + '-BEGIN ... ' + name + '-END block in index.volt');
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
    toggle(on) { this.shown = !!on; return this; }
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
    vm.runInContext(block('EMPTY') + block('GW') + '\nout.gwHardware = gwHardware; out.empty_lines = empty_lines;', sandbox);
    return { found: found, gwHardware: sandbox.out.gwHardware, empty_lines: sandbox.out.empty_lines };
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
        f.gwState({}, { state: s, problems: [] }).split(/<[^>]*>/).join('')),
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
check('shadowed: said, the earlier rule linked after it - named Rule when it has no description - and nothing to link, no link',
    [f.gwState({}, { state: 'in_force', problems: ['shadowed'],
        shadowed_by: { href: '/ui/firewall/filter#d', description: 'Default allow LAN to any' } }).split('<br/>')[1],
    f.gwState({}, { state: 'in_force', problems: ['shadowed'], shadowed_by: { href: '/ui/firewall/filter#d', description: '' } })
        .split('<br/>')[1].replace(/^.*\(/, '('),
    f.gwState({}, { state: 'in_force', problems: ['shadowed'], shadowed_by: null }).split('<br/>')[1]],
    ['<span class="text-warning">an earlier rule passes these connections first, so they go its way and not by this gateway: ' +
        'move this rule above it (<a href="/ui/firewall/filter#d">Default allow LAN to any</a>)</span>',
    '(<a href="/ui/firewall/filter#d">Rule</a>)</span>',
    '<span class="text-warning">an earlier rule passes these connections first, so they go its way and not by this gateway: ' +
        'move this rule above it</span>']);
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

/* the grids the status call counts: why each is empty, the classifier's state first */
const LINES = ['#ac-apps-empty', '#ac-categories-empty', '#ac-unknown-empty'];
function lines(data) {
    page.empty_lines(data);
    return LINES.map((id) => (page.found[id].shown ? page.found[id].said : null));
}
const running = { classify: true, installed: true, running: true };
check('rows everywhere: no empty line', lines(Object.assign({ apps: [{}], categories: [{}], unknown: 3 }, running)),
    [null, null, null]);
check('classifying off: said where each is empty, and where to turn it on',
    lines({ classify: false, apps: [{}], categories: [], unknown: 0 }),
    [null, 'Classifying is off: turn on Classify connections in Settings.',
        'Classifying is off: turn on Classify connections in Settings.']);
check('nDPI missing', lines({ classify: true, installed: false, apps: [], categories: [{}], unknown: 1 }),
    ['nDPI is not installed: package ndpi is needed.', null, null]);
check('the classifier stopped', lines({ classify: true, installed: true, running: false }),
    Array(3).fill('The classifier is not running: Apply in Settings starts it again.'));
check('running, nothing yet: what fills each', lines(Object.assign({ apps: [], categories: [], unknown: 0 }, running)),
    ['No application named yet: one is listed once nDPI names a connection to it.',
        'No category table yet: Apply in Settings makes one for each nDPI category.',
        'Nothing listed yet: a connection nDPI does not name, guesses or names by protocol alone is listed as it is seen.']);

/* the grids the page edits, or the status call does not count: from each load of their own */
function by_grid(id, target) {
    const options = page.found[id].grid.options;
    const load = (phrase, response) => {
        options.requestHandler({ searchPhrase: phrase });
        options.responseHandler(response);
        const line = page.found[target];
        return line.shown ? line.said : null;
    };
    return [load('', { rows: [] }), load('youtube', { rows: [] }), load('', { rows: [{}] }), load('', { rows: [] }),
        load('', { status: 'failed' })];
}
check('Rules with a gateway: none, a search, a row, none again, a failed call', by_grid('#grid-gateways', '#ac-gateways-empty'),
    ['No rule of Firewall: Rules sends an application or a category by a gateway yet.', null, null,
        'No rule of Firewall: Rules sends an application or a category by a gateway yet.', null]);

/* the Rules tab's grid is outside the blocks: its options as the template writes them */
const volt = fs.readFileSync(VOLT, 'utf8');
check('Rules: its empty line from its own grid',
    volt.includes("options: Object.assign(empty_by_grid('#ac-rules-empty', \"{{ lang._('No rule yet: add one with the + button, then Apply.') }}\"), {"),
    true);
/* a status that cannot be read: the three lines hidden before draw() returns, none left from an earlier one */
const drawn = volt.slice(volt.indexOf('function draw(data) {'));
check('a status that cannot be read: the status-driven empty lines hidden first',
    drawn.indexOf("$('#ac-apps-empty, #ac-categories-empty, #ac-unknown-empty').hide();") >= 0 &&
        drawn.indexOf("$('#ac-apps-empty, #ac-categories-empty, #ac-unknown-empty').hide();") <
        drawn.indexOf("Status could not be read."),
    true);
check('each empty line has its place beside its grid',
    ['ac-apps-empty', 'ac-categories-empty', 'ac-gateways-empty', 'ac-rules-empty', 'ac-unknown-empty'].map((id) =>
        volt.includes('<div id="' + id + '" class="text-muted ac-note" style="display: none;"></div>')),
    [true, true, true, true, true]);

/* the template: a full help switch on each tab but Settings (base_form has its own), the help blocks
   hidden until it is on, and the columns shown by default */
check('one full help switch per tab', volt.match(/id="show_all_help_[a-z]+"/g),
    ['id="show_all_help_applications"', 'id="show_all_help_rules"', 'id="show_all_help_unknown"']);
check('every help block hidden until full help is on',
    (volt.match(/<[a-z]+ [^>]*data-for="help_for_[a-z]+"[^>]*>/g) || []).map((tag) => / class="hidden[ "]/.test(tag)),
    Array(7).fill(true));
function shown(grid) {
    const table = volt.slice(volt.indexOf('<table id="' + grid + '"'));
    const head = table.slice(0, table.indexOf('</thead>'));
    return (head.match(/<th [^>]*>/g) || []).filter((th) => !/data-visible="false"/.test(th))
        .map((th) => th.match(/data-column-id="([^"]+)"/)[1]);
}
check('Applications: six columns shown', shown('grid-apps'), ['name', 'category', 'named', 'last', 'table', 'blocked']);
check('Unknown: six columns shown', shown('grid-unknown'), ['kind', 'server', 'port', 'server_name', 'connections', 'last']);
check('Rules with a gateway: six columns shown', shown('grid-gateways'),
    ['description', 'interfaces', 'names', 'gateway', 'state', 'states']);

console.log(failures ? failures + ' of ' + checks + ' checks failed' : checks + ' checks passed');
process.exit(failures ? 1 : 0);
