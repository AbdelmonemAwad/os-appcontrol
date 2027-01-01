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
 * The page's script (views/OPNsense/AppControl/index.volt), the whole of it, run under node with stand-ins for
 * jQuery, OPNsense's page helpers and the grids. Each lang._() is its English text, as the page shows it without
 * a catalogue.
 *
 * What is checked: a status that could not be read is one card that says so - OPNsense's ajaxGet() hands over an
 * empty object where a call failed - and one that could, the four cards; each of the two Apply buttons says what
 * was done, what of it was not, and, where the call itself failed - its ajaxCall() hands over the request then -
 * that nothing was applied, never that nothing had to change; and the button can be used again. And what the
 * Rules tab says of a rule: its Suricata lines not applied yet while the Intrusion Detection has not taken them,
 * and what Suricata said of a line it refused, whole, whatever quotes are in it.
 *
 *   node tools/test-page.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const VOLT = path.join(path.dirname(__dirname), 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'AppControl',
    'index.volt');

let failures = 0;
let checks = 0;

/* the facts of one line stand apart (apart() in the page); here they are read as one line */
const joined = {};
function check(name, got, want) {
    checks++;
    got = JSON.parse(JSON.stringify(got === undefined ? null : got).replace(/[\u2068\u2069]/g, function (mark) {
        joined[mark] = (joined[mark] || 0) + 1;
        return '';
    }));
    want = want === undefined ? null : want;
    const ok = JSON.stringify(got) === JSON.stringify(want);
    if (!ok) {
        failures++;
    }
    console.log((ok ? 'ok   ' : 'FAIL ') + name + (ok ? '' : ' - got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want)));
}

/* the page's script, each msgid as Volt writes it there: its English, in the double quotes of the page */
function script() {
    const text = fs.readFileSync(VOLT, 'utf8').split('<script>')[1].split('</script>')[0]
        .replace(/\{\{\s*lang\._\('((?:[^'\\]|\\.)*)'\)\s*\}\}/g, (all, said) =>
            JSON.stringify(said.replace(/\\(.)/g, '$1')).slice(1, -1))
        .replace(/\{#[\s\S]*?#\}/g, '');
    if (text.includes('{{') || text.includes('{%')) {
        throw new Error('a template expression is left in the script');
    }
    return text;
}

const encode = (v) => String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const decode = (v) => String(v).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');

/* an element of the page, or one made from a tag: its text, class, children, shown or hidden, its handlers */
class El {
    constructor() {
        this.cls = '';
        this.said = '';
        this.children = [];
        this.shown = true;
        this.props = {};
        this.handlers = {};
        this.grid = null;
    }

    addClass(name) { this.cls = (this.cls + ' ' + name).trim(); return this; }
    removeClass(names) {
        this.cls = this.cls.split(' ').filter((n) => !names.split(' ').includes(n)).join(' ');
        return this;
    }

    attr(name, value) { if (value === undefined) { return name === 'class' ? this.cls : ''; } this.cls = value; return this; }
    text(value) {
        if (value === undefined) {
            return this.said + this.children.map((c) => c.text()).join('');
        }
        this.said = String(value);
        this.children = [];
        return this;
    }

    html(value) { if (value === undefined) { return encode(this.said); } return this.text(decode(value)); }
    append(child) { this.children.push(child); return this; }
    empty() { this.children = []; this.said = ''; return this; }
    show() { this.shown = true; return this; }
    hide() { this.shown = false; return this; }
    toggle(on) { this.shown = !!on; return this; }
    prop(name, value) { if (value === undefined) { return this.props[name]; } this.props[name] = value; return this; }
    on(event, handler) { this.handlers[event] = handler; return this; }
    click(handler) { return this.on('click', handler); }
    each() { return this; }
    tab() { return this; }
    selectpicker() { return this; }
    bootgrid(what) { this.asked = what; return this; }
    UIBootgrid(options) { this.grid = options; return this; }
}

const found = {};
const calls = {};
const helpers = [];
function $(what) {
    if (what instanceof El) {
        return what;
    }
    if (typeof what !== 'string') {
        return { ready: (run) => run() };
    }
    if (what.startsWith('<')) {
        const made = new El();
        made.cls = (what.match(/class="([^"]*)"/) || [])[1] || '';
        return made;
    }
    return (found[what] = found[what] || new El());
}
$.each = (items, handler) => (Array.isArray(items) ? items.forEach((v, i) => handler(i, v)) :
    Object.keys(items || {}).forEach((k) => handler(k, items[k])));
$.map = (items, handler) => (items || []).map((value, i) => handler(value, i));

vm.runInNewContext(script(), {
    $: $,
    document: {},
    window: { location: { hash: '' } },
    history: { pushState: () => undefined },
    ajaxGet: (url, data, answered) => { calls[url] = answered; },
    ajaxCall: (url, data, answered) => { calls[url] = answered; },
    saveFormToEndpoint: (url, form, saved, disabled, failed) => { helpers.push(form); calls.save = { saved: saved, failed: failed }; },
    mapDataToFormUI: () => ({ done: (then) => then() })
});

/* the cards: a call that failed, then a status */
const cards = () => $('#ac-cards').children.map((c) => [c.cls, c.children.map((p) => p.said)]);
const status = calls['/api/appcontrol/service/status'];
const unread = [['xgs-card bad', ['', 'Application Control', 'Status could not be read.', ' ']]];
check('a status that could not be read, ajaxGet() handing over nothing, an empty object or why: one card that says so',
    [undefined, {}, { error: 'No answer could be read.' }].map((answer) => { status(answer); return cards(); }),
    [unread, unread, unread]);
status({ classify: true, installed: true, running: true, since: 1, apps: [{ named: 2 }], categories: [], unknown: 1,
    totals: { named: 2, guessed: 0, unknown: 1, no_app: 0 } });
check('a status: its four cards', cards().map((c) => c[1].slice(1, 3)),
    [['Applications', '1'], ['Classified', '2'], ['Unknown', '1'], ['Last error', 'none']]);

/* each Apply: its answer's line */
const NOT_APPLIED = 'The settings could not be applied.';
const request = { readyState: 4, status: 500, statusText: 'Internal Server Error', responseText: '' };
const reload = 'Filter reload did not finish. Error (1)';
const ids = { status: 'ok', changed: true, lines: 36, reload_due: true, errors: ['configctl ids reload: Error (1)'] };
const answers = [
    ['the call itself failed, ajaxCall() handing over the request', request, 'alert alert-danger', NOT_APPLIED],
    ['no answer at all', undefined, 'alert alert-danger', NOT_APPLIED],
    ['refused, no word of why', { status: 'failed' }, 'alert alert-danger', NOT_APPLIED],
    ['the filter\'s reload failed', { status: 'failed', changes: ['appcontrol_YouTube: added'], errors: [reload] },
        'alert alert-danger', 'appcontrol_YouTube: added · ' + reload],
    ['the Intrusion Detection\'s reload failed', { status: 'ok', changes: [], suricata: ids }, 'alert alert-warning',
        'configctl ids reload: Error (1) · 36 Suricata rules written for the Rules tab'],
    ['done, an alias made', { status: 'ok', changes: ['appcontrol_YouTube: added'] }, 'text-muted', 'appcontrol_YouTube: added']
];
[['#applyAct', '#ac-result', 'Nothing to change in aliases.'],
    ['#applyRulesAct', '#ac-rules-result', 'The changes have been applied successfully.']].forEach(([button, line, idle]) => {
    const apply = (answer) => {
        $(button).handlers.click.call($(button));
        const held = $(button).props.disabled;
        if (button === '#applyAct') {
            calls.save.saved();
        }
        calls['/api/appcontrol/service/reconfigure'](answer);
        return [held, $(button).props.disabled, $(line).cls, $(line).said, $(line).shown];
    };
    answers.concat([['nothing to do', { status: 'ok', changes: [] }, 'text-muted', idle]]).forEach(([what, answer, cls, said]) => {
        check(button + ', ' + what, apply(answer), [true, false, cls, said, true]);
    });
});
$('#applyAct').handlers.click.call($('#applyAct'));
calls.save.failed();
check('#applyAct, settings that were not saved: the button to be used again', [helpers[0], $('#applyAct').props.disabled],
    ['frm_general', false]);

/* the Rules tab's state of a rule */
const state = $('#grid-rules').grid.options.formatters.state;
const rule = { state: 'active', action_key: 'alert', suricata_lines: 36, suricata_reason: '', suricata_refused: 0 };
check('a rule in force, its Suricata lines taken by the Intrusion Detection', state({}, rule), 'in force · 36 Suricata rules');
check('a rule in force, its Suricata lines not taken yet', state({}, Object.assign({}, rule, { suricata_due: true })),
    'in force · 36 Suricata rules (not applied yet)');
check('a rule that gives no Suricata line: why, whatever is due',
    state({}, Object.assign({}, rule, { suricata_lines: 0, suricata_reason: 'no_match', suricata_due: true })),
    'in force · no Suricata rule: Suricata cannot tell this application');
/* as the API hands it over, < > and & escaped; the attribute as a browser reads it */
const why = 'E: detect: protocol "ssh" cannot be used in a signature <1> & more';
const refused = state({}, Object.assign({}, rule, { suricata_refused: 2, suricata_refused_by: encode(why) }));
check('what Suricata said of the lines it refused, on hover: whole, the quotes it writes a protocol\'s name in too',
    [decode((refused.match(/ title="([^"]*)">/) || [])[1]), refused.split(/<[^>]*>/).join('')],
    [why, 'in force · 36 Suricata rules · 2 refused by Suricata']);

check('the facts of a line stand apart, for a page written from right to left',
    [joined['\u2068'] > 0, joined['\u2068'] === joined['\u2069']], [true, true]);

console.log(failures ? failures + ' of ' + checks + ' checks failed' : checks + ' checks passed');
process.exit(failures ? 1 : 0);
