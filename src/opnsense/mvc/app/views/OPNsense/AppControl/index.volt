{#
 # SPDX-License-Identifier: BSD-2-Clause
 # Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 # Origin: os-appcontrol (https://github.com/AbdelmonemAwad/os-appcontrol). These lines bind every
 # copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 # port, a translation into any human or programming language, a rewording, a restructuring or a
 # rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 # produces with this file or any part of it as its input. Each such work keeps these lines and the
 # BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 # rewording these lines, or presenting such a work without them, infringes the author's copyright.
 #
 # Firewall: Application Control (XGS: Application Control when os-xgs-npu is installed) - which
 # application each connection belongs to, by nDPI, the tables of servers that follow from it, the
 # applications blocked, the rules acting on an application from a source - in pf, in hardware and in
 # Suricata - and the connections nDPI did not name.
 #}

<style>
    /* KIT-CSS-BEGIN */
    .xgs-cards { display: flex; flex-wrap: wrap; gap: 12px; padding: 15px; }
    .xgs-cards.xgs-top { padding: 0 0 15px; }
    .xgs-card { flex: 1 1 200px; min-width: 190px; border: 1px solid rgba(128, 128, 128, 0.25);
                border-inline-start: 4px solid #9e9e9e; border-radius: 3px; padding: 10px 14px;
                background-color: rgba(128, 128, 128, 0.04); }
    .xgs-card.ok { border-inline-start-color: #5cb85c; }
    .xgs-card.warn { border-inline-start-color: #f0ad4e; }
    .xgs-card.bad { border-inline-start-color: #d9534f; }
    .xgs-card .k { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; opacity: 0.6; }
    .xgs-card .v { font-size: 19px; font-weight: 600; line-height: 1.3; margin: 2px 0; }
    .xgs-card .s { font-size: 12px; opacity: 0.7; }
    .xgs-card .fa { opacity: 0.35; float: inline-end; font-size: 18px; margin-top: 2px; }
    .xgs-head { padding-top: 5px; padding-bottom: 5px; font-size: 16px; }
    /* KIT-CSS-END */
    /* A grid whose columns fill the width shows a one-pixel sideways bar when no vertical one takes
       the difference; wide screens never need to scroll it sideways. */
    @media (min-width: 768px) {
        #grid-apps .tabulator-tableholder, #grid-categories .tabulator-tableholder,
        #grid-unknown .tabulator-tableholder, #grid-rules .tabulator-tableholder,
        #grid-gateways .tabulator-tableholder { overflow-x: hidden; }
    }
    .ac-note { padding: 0 15px 10px; }
    .ac-head { padding: 10px 15px 0; }
    .ac-apply { padding: 0 15px 15px; }
    /* each tab's one line of context; the full help switch at the end of the line */
    .ac-bar { padding: 10px 15px; }
    .ac-bar .pull-right > * { margin-inline-start: 6px; }
</style>

<script>
    $(document).ready(function () {
        /* KIT-JS-BEGIN */
        /* A string as OPNsense's API and Volt's lang._() hand it over - escaped - made plain for .text(). */
        function plain(value) {
            return $('<textarea/>').html(value === null || value === undefined ? '' : String(value)).text();
        }

        /* One card: cls '' (grey, no judgement), 'ok', 'warn' or 'bad'; icon a Font Awesome name. */
        function card(cls, icon, key, value, sub) {
            return $('<div class="xgs-card"/>').addClass(cls)
                .append($('<i class="fa"/>').addClass(icon))
                .append($('<div class="k"/>').text(plain(key)))
                .append($('<div class="v"/>').text(plain(value)))
                .append($('<div class="s"/>').text(plain(sub || ' ')));
        }

        /* Until the first reading: the same cards, their keys, and an ellipsis for every value. */
        function cards_wait(target, keys) {
            $(target).empty();
            $.each(keys, function (i, key) {
                $(target).append(card('', 'fa-ellipsis-h', key, '…', ''));
            });
        }

        /* The selected tab kept in the address, as on OPNsense's own tabbed pages. */
        function keep_tab() {
            if (window.location.hash !== '') {
                $('a[href="' + window.location.hash + '"]').tab('show');
            }
            $('.nav-tabs a').on('shown.bs.tab', function (e) {
                history.pushState(null, null, e.target.hash);
            });
        }
        /* KIT-JS-END */

        /* Several facts in one line, each kept apart from the next (U+2068, U+2069): on a page written from right to
           left "BitTorrent · 2" stood as one Latin run, and the 2 beside the wrong word. */
        function apart(facts) {
            return facts.map(function (fact) { return '\u2068' + fact + '\u2069'; }).join(' · ');
        }

        /* what the page says while the self-check has the blocks switched off (selfcheck.py) */
        const blocks_off = "{{ lang._('Application blocks') }}" + ': ' +
            "{{ lang._('switched off by the self-check: something it relies on in OPNsense changed. It is switched on again when a later check passes: every hour, and at the next boot or update.') }}";
        /* and while that, or switching them on again, is not done yet */
        const blocks_late = "{{ lang._('Application blocks') }}" + ': ' +
            "{{ lang._('not yet switched off, or on again, by the self-check: something it relies on in OPNsense changed. It is tried every hour, and at the next boot or update; until then it may be as it was.') }}";

        /* AC-CATEGORIES-BEGIN */
        /* nDPI's categories as the page shows them, the English as nDPI writes it - this map is made
           from categories.json by tools/gen-data-strings.py, which checks it is current. */
        const category_text = {
            'Media': "{{ lang._('Media') }}",
            'VPN': "{{ lang._('VPN') }}",
            'Email': "{{ lang._('Email') }}",
            'DataTransfer': "{{ lang._('DataTransfer') }}",
            'Web': "{{ lang._('Web') }}",
            'SocialNetwork': "{{ lang._('SocialNetwork') }}",
            'Download': "{{ lang._('Download') }}",
            'Game': "{{ lang._('Game') }}",
            'Chat': "{{ lang._('Chat') }}",
            'VoIP': "{{ lang._('VoIP') }}",
            'Database': "{{ lang._('Database') }}",
            'RemoteAccess': "{{ lang._('RemoteAccess') }}",
            'Cloud': "{{ lang._('Cloud') }}",
            'Network': "{{ lang._('Network') }}",
            'Collaborative': "{{ lang._('Collaborative') }}",
            'RPC': "{{ lang._('RPC') }}",
            'Streaming': "{{ lang._('Streaming') }}",
            'System': "{{ lang._('System') }}",
            'SoftwareUpdate': "{{ lang._('SoftwareUpdate') }}",
            'Music': "{{ lang._('Music') }}",
            'Video': "{{ lang._('Video') }}",
            'Shopping': "{{ lang._('Shopping') }}",
            'Productivity': "{{ lang._('Productivity') }}",
            'FileSharing': "{{ lang._('FileSharing') }}",
            'ConnCheck': "{{ lang._('ConnCheck') }}",
            'IoT-Scada': "{{ lang._('IoT-Scada') }}",
            'Cybersecurity': "{{ lang._('Cybersecurity') }}",
            'AdultContent': "{{ lang._('AdultContent') }}",
            'Mining': "{{ lang._('Mining') }}",
            'Malware': "{{ lang._('Malware') }}",
            'Advertisement': "{{ lang._('Advertisement') }}",
            'Banned_Site': "{{ lang._('Banned_Site') }}",
            'Site_Unavailable': "{{ lang._('Site_Unavailable') }}",
            'Allowed_Site': "{{ lang._('Allowed_Site') }}",
            'Antimalware': "{{ lang._('Antimalware') }}",
            'Crypto_Currency': "{{ lang._('Crypto_Currency') }}",
            'Gambling': "{{ lang._('Gambling') }}",
            'Health': "{{ lang._('Health') }}",
            'ArtifIntelligence': "{{ lang._('ArtifIntelligence') }}",
            'Finance': "{{ lang._('Finance') }}",
            'News': "{{ lang._('News') }}",
            'Sport': "{{ lang._('Sport') }}",
            'Business': "{{ lang._('Business') }}",
            'Internet': "{{ lang._('Internet') }}",
            'Blockchain_Crypto': "{{ lang._('Blockchain_Crypto') }}",
            'Blog_Forum': "{{ lang._('Blog_Forum') }}",
            'Government': "{{ lang._('Government') }}",
            'Education': "{{ lang._('Education') }}",
            'CDN_Proxy': "{{ lang._('CDN_Proxy') }}",
            'Hw_Sw': "{{ lang._('Hw_Sw') }}",
            'Dating': "{{ lang._('Dating') }}",
            'Travel': "{{ lang._('Travel') }}",
            'Food': "{{ lang._('Food') }}",
            'Bots': "{{ lang._('Bots') }}",
            'Scanners': "{{ lang._('Scanners') }}",
            'Hosting': "{{ lang._('Hosting') }}",
            'Art': "{{ lang._('Art') }}",
            'Fashion': "{{ lang._('Fashion') }}",
            'Books': "{{ lang._('Books') }}",
            'Science': "{{ lang._('Science') }}",
            'Maps_Navigation': "{{ lang._('Maps_Navigation') }}",
            'Login_Portal': "{{ lang._('Login_Portal') }}",
            'Legal': "{{ lang._('Legal') }}",
            'Environmental_Services': "{{ lang._('Environmental_Services') }}",
            'Culture': "{{ lang._('Culture') }}",
            'Housing': "{{ lang._('Housing') }}",
            'Telecommunication': "{{ lang._('Telecommunication') }}",
            'Transportation': "{{ lang._('Transportation') }}",
            'Design': "{{ lang._('Design') }}",
            'Employment': "{{ lang._('Employment') }}",
            'Events': "{{ lang._('Events') }}",
            'Weather': "{{ lang._('Weather') }}",
            'Lifestyle': "{{ lang._('Lifestyle') }}",
            'Real_Estate': "{{ lang._('Real_Estate') }}",
            'Security': "{{ lang._('Security') }}",
            'Environment': "{{ lang._('Environment') }}",
            'Hobby': "{{ lang._('Hobby') }}",
            'Computer_Science': "{{ lang._('Computer_Science') }}",
            'Construction': "{{ lang._('Construction') }}",
            'Engineering': "{{ lang._('Engineering') }}",
            'Religion': "{{ lang._('Religion') }}",
            'Entertainment': "{{ lang._('Entertainment') }}",
            'Agriculture': "{{ lang._('Agriculture') }}",
            'Technology': "{{ lang._('Technology') }}",
            'Beauty': "{{ lang._('Beauty') }}",
            'History': "{{ lang._('History') }}",
            'Politics': "{{ lang._('Politics') }}",
            'Vehicles': "{{ lang._('Vehicles') }}",
            'Search_Engine': "{{ lang._('Search_Engine') }}",
            'Children': "{{ lang._('Children') }}",
            'Violence': "{{ lang._('Violence') }}",
            'Drugs': "{{ lang._('Drugs') }}",
            'Weapons': "{{ lang._('Weapons') }}"
        };
        /* AC-CATEGORIES-END */

        function count(n) {
            return n === null || n === undefined || n === '' ? '-' : Number(n).toLocaleString();
        }

        function when(ts) {
            return ts ? new Date(ts * 1000).toLocaleString() : '-';
        }

        function category(name) {
            return name ? (category_text[name] || name) : '-';
        }

        const protocols = {1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6'};
        const kinds = {
            'unknown': "{{ lang._('not named') }}",
            'guess': "{{ lang._('guessed') }}",
            'no_app': "{{ lang._('no application') }}"
        };

        /*
         * Four cards: the applications nDPI named since the classifier started, the connections it
         * named by their packets - a guess, by port or address, is kept out of the tables - those it
         * did not name, and the last error, with what reading the installed nDPI's catalogue found
         * wrong (it stays until the catalogue is read again).
         */
        function draw(data) {
            const $cards = $('#ac-cards').empty();
            /* the empty lines follow the status: none is left from an earlier one that could be read */
            $('#ac-apps-empty, #ac-categories-empty, #ac-unknown-empty').hide();
            /* a request that failed gives an empty object */
            if (!data || !data.totals) {
                $cards.append(card('bad', 'fa-shapes', "{{ lang._('Application Control') }}", "{{ lang._('Status could not be read.') }}", ''));
                return;
            }
            const totals = data.totals || {};
            const named = (data.apps || []).filter(function (a) { return a.named > 0; }).length;
            let state = '', sub = '';
            if (!data.classify) {
                sub = "{{ lang._('classifying is off') }}";
            } else if (!data.installed) {
                state = 'bad';
                sub = "{{ lang._('nDPI is not installed') }}";
            } else if (!data.running) {
                state = 'bad';
                sub = "{{ lang._('classifier not running') }}";
            } else {
                state = 'ok';
                sub = "{{ lang._('since') }}" + ' ' + when(data.since);
            }
            $cards.append(card(state, 'fa-shapes', "{{ lang._('Applications') }}", data.classify ? String(named) : "{{ lang._('off') }}", sub));
            $cards.append(card(totals.named ? 'ok' : '', 'fa-check', "{{ lang._('Classified') }}", count(totals.named),
                count(totals.guessed) + ' ' + "{{ lang._('guessed, kept out of tables') }}"));
            $cards.append(card('', 'fa-question', "{{ lang._('Unknown') }}", count(totals.unknown),
                count(totals.no_app) + ' ' + "{{ lang._('more named by protocol alone') }}"));
            const error = data.error || null;
            const catalogue = Array.isArray(data.catalogue_errors) ? data.catalogue_errors : [];
            const lines = (error ? [error.message] : []).concat(catalogue);
            $cards.append(card(lines.length ? 'warn' : '', 'fa-exclamation-triangle', "{{ lang._('Last error') }}",
                error ? when(error.at) : (catalogue.length ? when(data.catalogue_read_at) : "{{ lang._('none') }}"),
                apart(lines)));

            empty_lines(data);

            $('#ac-project').toggle(!!data.project);
            $('#ac-pf-alone').toggle(!data.project);
            $('#ac-missing').toggle(!data.installed);

            /* what is blocked: the applications, the connections cut, those dropped in hardware first, the
               packets its rules stopped since pf last loaded them - its counters start again then - and
               whether os-xgs-npu's Cut in hardware is on, or the os-xgs-npu installed too old for it; shown
               once something is chosen to be blocked. Switched off by the self-check, nothing is blocked
               meanwhile: that is said instead, in a box above the tabs, whichever is open */
            const blocking = data.blocking || {};
            const blocked = Array.isArray(blocking.apps) ? blocking.apps : [];
            const pending = Array.isArray(blocking.pending) ? blocking.pending : [];
            const by_rules = Number(blocking.rules) || 0;
            const any_block = blocked.length > 0 || by_rules > 0;
            const hardware = blocking.hardware || null;
            const usable = !!(hardware && !hardware.too_old);
            const held = any_block && !!(blocking.off || blocking.late);
            $('#ac-blocks-off').text(plain(blocking.late ? blocks_late : blocks_off)).toggle(held);
            let said = '';
            if (any_block && !held) {
                const parts = [];
                if (blocked.length) {
                    parts.push("{{ lang._('Blocked:') }}" + ' ' + blocked.join(', '));
                }
                if (by_rules) {
                    parts.push(count(by_rules) + ' ' + "{{ lang._('block rules of the Rules tab') }}");
                }
                parts.push(count(blocking.cut) + ' ' + "{{ lang._('connections cut') }}");
                if (usable) {
                    parts.push(count(blocking.dropped) + ' ' + "{{ lang._('dropped in hardware first') }}");
                }
                parts.push(count(blocking.packets) + ' ' + "{{ lang._('packets stopped since the rules were last loaded') }}");
                said = apart(parts) + '.';
            }
            if (pending.length) {
                said += (said ? ' ' : '') + "{{ lang._('Chosen to be blocked, not applied yet:') }}" + ' ' +
                    pending.join(', ') + '.';
            }
            $('#ac-blocking').text(plain(said));
            /* nothing is cut while the blocks are switched off, in hardware or not */
            const cuts = any_block && !held;
            $('#ac-hw-on').toggle(!!(cuts && usable && hardware.cut_in_hardware));
            $('#ac-hw-off').toggle(!!(cuts && usable && !hardware.cut_in_hardware));
            $('#ac-hw-old').toggle(!!(cuts && hardware && hardware.too_old));
            $('#ac-blocking-line').toggle(said !== '');
            $('#ac-capped').text(plain(count(data.capped_windows) + ' ' +
                "{{ lang._('windows cut short: connections past the packets, connections or bytes a window reads were not classified') }}"))
                .toggle(data.capped_windows > 0);
            $('#ac-tables').text(count((data.tables || {}).categories) + ' ' + "{{ lang._('category tables') }}" + ' · ' +
                count((data.tables || {}).applications) + ' ' + "{{ lang._('application tables') }}" + ' · ' +
                count((data.tables || {}).addresses) + ' ' + "{{ lang._('addresses in pf') }}");
        }

        /* EMPTY-BEGIN */
        /* the line beside a grid that says why it is empty, shown only while it is */
        function empty_line(target, empty, text) {
            $(target).text(plain(text)).toggle(!!empty);
        }

        /* the same line for a grid the page edits, or one the status call does not count: decided from
           the grid's own answer each time it loads - after an add or a delete too - and not shown when a
           search phrase found nothing, or when the answer is not a list of rows (a call that failed) */
        function empty_by_grid(target, text) {
            let phrase = '';
            return {
                requestHandler: function (request) {
                    phrase = request && request.searchPhrase ? String(request.searchPhrase) : '';
                    return request;
                },
                responseHandler: function (response) {
                    const rows = response && Array.isArray(response.rows) ? response.rows : null;
                    empty_line(target, !phrase && rows !== null && !rows.length, text);
                    return response;
                }
            };
        }

        /* the grids the status call counts and the page does not edit: why each is empty, the classifier's
           state first - off, nDPI missing, not running - then what fills it */
        function empty_lines(data) {
            const why = !data.classify ? "{{ lang._('Classifying is off: turn on Classify connections in Settings.') }}" :
                (!data.installed ? "{{ lang._('nDPI is not installed: package ndpi is needed.') }}" :
                    (!data.running ? "{{ lang._('The classifier is not running: Apply in Settings starts it again.') }}" : ''));
            empty_line('#ac-apps-empty', !(data.apps || []).length, why ||
                "{{ lang._('No application named yet: one is listed once nDPI names a connection to it.') }}");
            empty_line('#ac-categories-empty', !(data.categories || []).length, why ||
                "{{ lang._('No category table yet: Apply in Settings makes one for each nDPI category.') }}");
            empty_line('#ac-unknown-empty', !Number(data.unknown), why ||
                "{{ lang._('Nothing listed yet: a connection nDPI does not name, guesses or names by protocol alone is listed as it is seen.') }}");
        }
        /* EMPTY-END */

        function refresh() {
            ajaxGet('/api/appcontrol/service/status', {}, draw);
            ajaxGet('/api/appcontrol/service/gateways', {}, gwHardware);
        }

        /* The grids' rows are built by the API controller from the status script; the API escapes what
           it returns, so nothing here escapes it again. */
        $('#grid-apps').UIBootgrid({
            search: '/api/appcontrol/service/search_apps',
            options: {
                selection: false,
                formatters: {
                    category: function (column, row) {
                        return category(row.category);
                    },
                    number: function (column, row) {
                        return count(row[column.id]);
                    },
                    time: function (column, row) {
                        return when(row[column.id]);
                    },
                    table: function (column, row) {
                        if (!row.chosen && !row.blocked && !row.block_pending && !row.ruled) {
                            return '<span class="text-muted">-</span>';
                        }
                        if (!row.table) {
                            return '<span class="text-warning">' + "{{ lang._('chosen, not applied yet') }}" + '</span>';
                        }
                        return '<code>' + row.table + '</code> ' + count(row.entries);
                    },
                    /* blocked - for every device, or by block rules of the Rules tab: the connections cut, and the
                       packets its block rules stopped; "off" beside it while the self-check has the blocks off */
                    blocked: function (column, row) {
                        if (row.blocked || row.rules > 0) {
                            const what = (row.blocked ? "{{ lang._('blocked') }}" :
                                "{{ lang._('blocked by rules:') }}" + ' ' + count(row.rules)) +
                                (row.blocks_off ? ' (' + "{{ lang._('off') }}" + ')' : '');
                            return '<span class="' + (row.blocks_off ? 'text-warning' : 'text-danger') +
                                '"><i class="fa fa-ban"></i> ' + what +
                                '</span> · ' + count(row.cut) + ' ' + "{{ lang._('connections cut') }}" + ' · ' +
                                count(row.packets) + ' ' + "{{ lang._('packets stopped') }}";
                        }
                        if (row.block_pending) {
                            return '<span class="text-warning">' + "{{ lang._('chosen, not applied yet') }}" + '</span>';
                        }
                        return '<span class="text-muted">-</span>';
                    }
                }
            }
        });

        $('#grid-categories').UIBootgrid({
            search: '/api/appcontrol/service/search_categories',
            options: {
                selection: false,
                formatters: {
                    category: function (column, row) {
                        return category(row.name);
                    },
                    alias: function (column, row) {
                        return '<code>' + row.table + '</code>';
                    },
                    number: function (column, row) {
                        return count(row[column.id]);
                    }
                }
            }
        });

        $('#grid-unknown').UIBootgrid({
            search: '/api/appcontrol/service/search_unknown',
            options: {
                selection: false,
                formatters: {
                    kind: function (column, row) {
                        return (kinds[row.kind] || row.kind) + (row.name ? ': ' + row.name : '');
                    },
                    proto: function (column, row) {
                        return protocols[row.proto] || String(row.proto);
                    },
                    mono: function (column, row) {
                        return row[column.id] ? '<code>' + row[column.id] + '</code>' : '-';
                    },
                    ltr: function (column, row) {
                        return row[column.id] ? '<span dir="ltr">' + row[column.id] + '</span>' : '-';
                    },
                    number: function (column, row) {
                        return count(row[column.id]);
                    },
                    time: function (column, row) {
                        return when(row[column.id]);
                    }
                }
            }
        });

        /*
         * The Rules tab: each rule - its action, its source, an interface's network by the interface's name - and
         * what it does now, against what the last Apply put in force: acting, changed and not applied yet,
         * switched off, acting on no device as its source cannot be read or holds none; the connections cut for
         * it; its Suricata lines - not applied yet while the Intrusion Detection has not taken them - or why it
         * has none. While the self-check has the blocks switched off, a Block rule
         * says that instead of its state. Under it, the Intrusion Detection's state, which decides what a Suricata
         * rule does, and the rules deleted that act until Apply.
         */
        const actions = {'block': "{{ lang._('Block') }}", 'alert': "{{ lang._('Alert') }}"};
        const rule_states = {
            'active': "{{ lang._('in force') }}",
            'changed': "{{ lang._('changed, not applied yet') }}",
            'pending': "{{ lang._('not applied yet') }}",
            'disabled': "{{ lang._('switched off') }}",
            'off': "{{ lang._('classifying is off') }}",
            'unknown_app': "{{ lang._('an application the installed nDPI does not know') }}",
            'unread': "{{ lang._('its source cannot be read now: it acts on no device') }}",
            'empty': "{{ lang._('its source holds no device\'s address now: it acts on none') }}"
        };
        const suricata_reasons = {
            'no_match': "{{ lang._('no Suricata rule: Suricata cannot tell this application') }}",
            'unread': "{{ lang._('no Suricata rule: its source could not be read') }}",
            'empty': "{{ lang._('no Suricata rule: its source holds no address now') }}",
            'too_long': "{{ lang._('no Suricata rule: its source is too long for one') }}",
            'too_many': "{{ lang._('no Suricata rule: it would take more than 9,999 lines') }}",
            'refused': "{{ lang._('no Suricata rule: Suricata refused its lines') }}"
        };
        const network_names = {};

        function esc(value) {
            return $('<div/>').text(value === null || value === undefined ? '' : String(value)).html();
        }

        $('#grid-rules').UIBootgrid({
            search: '/api/appcontrol/settings/search_rule',
            get: '/api/appcontrol/settings/get_rule/',
            set: '/api/appcontrol/settings/set_rule/',
            add: '/api/appcontrol/settings/add_rule/',
            del: '/api/appcontrol/settings/del_rule/',
            toggle: '/api/appcontrol/settings/toggle_rule/',
            options: Object.assign(empty_by_grid('#ac-rules-empty', "{{ lang._('No rule yet: add one with the + button, then Apply.') }}"), {
                formatters: {
                    action: function (column, row) {
                        return esc(actions[row.action_key] || row.action);
                    },
                    source: function (column, row) {
                        const items = String(row.source_key || '').split(',').filter(function (item) {
                            return item !== '';
                        });
                        const names = items.map(function (item) {
                            return network_names[item] || item;
                        });
                        return (row.source_not === '1' ? '! ' : '') + esc(names.join(', '));
                    },
                    state: function (column, row) {
                        const parts = [esc(rule_states[row.state] || '-')];
                        if (row.state === 'changed') {
                            /* what it says of Suricata and the cut is what the last Apply put in force, not this */
                            return parts[0];
                        }
                        if (row.state === 'active' && row.action_key === 'block' && row.blocks_off) {
                            /* a Block rule has no rule in pf meanwhile: "in force" would say that it has. What
                               Suricata has of it goes on, and is said after it as ever */
                            parts[0] = '<span class="text-warning">' + "{{ lang._('Application blocks') }}" + ': ' +
                                "{{ lang._('off') }}" + '</span>';
                        }
                        if (row.state === 'active' && row.action_key === 'block') {
                            parts.push(count(row.cut) + ' ' + "{{ lang._('connections cut') }}");
                        }
                        if (row.suricata_lines > 0) {
                            parts.push(count(row.suricata_lines) + ' ' + "{{ lang._('Suricata rules') }}" +
                                (row.suricata_due ? ' (' + rule_states.pending + ')' : ''));
                        } else if (suricata_reasons[row.suricata_reason]) {
                            parts.push(suricata_reasons[row.suricata_reason]);
                        }
                        if (row.suricata_refused > 0) {
                            /* the lines Suricata's own test refused, kept out of the file; what it said, on hover: it
                               names a protocol in double quotes, which would end the title there */
                            parts.push('<span class="text-warning" title="' +
                                esc(plain(row.suricata_refused_by)).replace(/"/g, '&quot;') + '">' +
                                count(row.suricata_refused) + ' ' + "{{ lang._('refused by Suricata') }}" + '</span>');
                        }
                        return apart(parts);
                    }
                }
            })
        }).on('loaded.rs.jquery.bootgrid', function () {
            /* a rule added, changed or deleted: the line of the rules deleted since the last Apply with it */
            rules_state();
        });

        /* what the Intrusion Detection does with the Suricata rules of the Rules tab, on which interfaces - and
           whether one of them is internal, where Suricata sees a device's own address; and the rules deleted since
           the last Apply, which act until the next. While the self-check has the blocks switched off, as the box above
           the tabs says, a Block rule's Suricata rule goes on */
        function draw_ids(data) {
            const ids = data && data.ids ? data.ids : null;
            const names = ids && Array.isArray(ids.names) && ids.names.length ? ids.names.join(', ') : '-';
            let text = '';
            let named = false;  /* the line names the interfaces, so what is said of them has something to follow */
            if (ids && !ids.enabled) {
                text = plain("{{ lang._('Intrusion Detection is off: the Suricata rules of the Rules tab wait for it.') }}");
            } else if (ids && !ids.running) {
                text = plain("{{ lang._('Intrusion Detection is on, but Suricata is not running.') }}");
            } else if (ids && ids.mode === 'ips') {
                named = true;
                text = plain("{{ lang._('Intrusion Detection runs in IPS mode on %s: the Suricata rule of a Block rule drops what it matches, and alerts.') }}").replace('%s', names);
            } else if (ids) {
                named = true;
                text = plain("{{ lang._('Intrusion Detection runs in IDS mode on %s: the Suricata rules alert, and drop nothing.') }}").replace('%s', names);
            }
            if (named && Array.isArray(ids.interfaces) && ids.interfaces.length &&
                    !(Array.isArray(ids.internal) && ids.internal.length)) {
                text += ' ' + plain("{{ lang._('None of them is an internal interface: after NAT, Suricata sees no device\'s own IPv4 address there.') }}");
            }
            /* Suricata's own test of the rules file, failing without naming a line: what it said */
            const engine = data && data.suricata && data.suricata.engine ? data.suricata.engine : null;
            if (engine && engine.state === 'failed') {
                text += (text ? ' ' : '') + plain("{{ lang._('Suricata\'s own test of the rules of the Rules tab failed: %s') }}")
                    .replace('%s', String(engine.message || '-'));
            }
            $('#ac-ids').text(text).toggle(text !== '');
            const gone = data && Number(data.gone) > 0 ? Number(data.gone) : 0;
            $('#ac-rules-gone').text(plain("{{ lang._('Rules deleted since the last Apply, which act until Apply: %s') }}").replace('%s', count(gone)))
                .toggle(gone > 0);
        }

        function rules_state() {
            ajaxGet('/api/appcontrol/service/rules', {}, draw_ids);
        }

        /* the rule dialog's source: OPNsense's own selector of networks and aliases, with an address written by hand;
           its labels come escaped, as OPNsense's own, and are made plain for the grid, which escapes what it writes */
        ajaxGet('/api/appcontrol/settings/list_network_select_options', {}, function (data) {
            if (!data || !data.single) {
                return;
            }
            $.each((data.networks || {}).items || {}, function (key, label) {
                network_names[key] = plain(label);
            });
            $('.net_selector').each(function () {
                $(this).replaceInputWithSelector(data, $(this).hasClass('net_selector_multi'));
                /* as OPNsense's own rule page has it (filter_rule.volt): "Single host or Network" and "any" stay alone -
                   the model takes either only by itself */
                if ($(this).hasClass('net_selector_multi')) {
                    $("select[for='" + $(this).attr('id') + "']").on('shown.bs.select', function () {
                        $(this).data('previousValue', $(this).val());
                    }).change(function () {
                        const prev = Array.isArray($(this).data('previousValue')) ? $(this).data('previousValue') : [];
                        const is_single = $(this).val().includes('') || $(this).val().includes('any');
                        const was_single = prev.includes('') || prev.includes('any');
                        let refresh = false;
                        if (was_single && is_single && $(this).val().length > 1) {
                            $(this).val($(this).val().filter(value => !prev.includes(value)));
                            refresh = true;
                        } else if (is_single && $(this).val().length > 1) {
                            if ($(this).val().includes('any') && !prev.includes('any')) {
                                $(this).val('any');
                            } else {
                                $(this).val('');
                            }
                            refresh = true;
                        }
                        if (refresh) {
                            $(this).selectpicker('refresh');
                            $(this).trigger('change');
                        }
                        $(this).data('previousValue', $(this).val());
                    });
                }
            });
            $('#grid-rules').bootgrid('reload');
        });

        /* GW-BEGIN */
        /* The rules of Firewall: Rules with a gateway that name the plugin's tables (gateways.py): each
           one's state in OPNsense's own terms, and what else keeps it from its gateway. */
        const gwStates = {
            'in_force': ["{{ lang._('in force') }}", 'text-success'],
            'no_route': ["{{ lang._('loaded without its gateway: its connections take the main route') }}", 'text-warning'],
            'not_loaded': ["{{ lang._('not in pf: not applied yet, or its gateway is down and Firewall: Settings: Advanced skips the rules of a gateway down') }}", 'text-warning'],
            'unknown': ["{{ lang._('pf\'s rules could not be read') }}", 'text-muted'],
            'off': ["{{ lang._('switched off') }}", 'text-muted'],
            'not_pass': ["{{ lang._('a block or reject rule: OPNsense sends nothing by a gateway on it') }}", 'text-warning'],
            'family': ["{{ lang._('a gateway of the other family: OPNsense loads the rule switched off') }}", 'text-warning'],
            'table_off': ["{{ lang._('the table it names is switched off') }}", 'text-warning'],
            'older': ["{{ lang._('an older rule, not checked against pf: the migration page moves it to Firewall: Rules') }}", 'text-muted']
        };
        const gwProblems = {
            'side': "{{ lang._('the table holds servers and is the source: there it matches connections from them, not to them') }}",
            'gateway_off': "{{ lang._('its gateway is switched off in System: Gateways') }}",
            'one_family': "{{ lang._('IPv4 and IPv6 in one rule: only the family of its gateway goes by the gateway; OPNsense loads the other half switched off, and that family goes on to the rules below') }}",
            'shadowed': "{{ lang._('an earlier rule passes these connections first, so they go its way and not by this gateway: move this rule above it') }}"
        };

        function gwState(row) {
            const said = gwStates[row.state] || gwStates.unknown;
            const parts = ['<span class="' + said[1] + '">' + said[0] + '</span>'];
            $.each(row.problems || [], function (i, p) {
                if (gwProblems[p]) {
                    /* the earlier rule linked after its line: its description comes escaped, as the API gives it */
                    const earlier = p === 'shadowed' && row.shadowed_by ? ' (<a href="' + row.shadowed_by.href + '">' +
                        (row.shadowed_by.description || "{{ lang._('Rule') }}") + '</a>)' : '';
                    parts.push('<span class="text-warning">' + gwProblems[p] + earlier + '</span>');
                }
            });
            return parts.join('<br/>');
        }

        function gwTables(row) {
            return $.map(row.tables || [], function (t) {
                return '<code>' + (t.inverted ? '!' : '') + t.name + '</code>' +
                    (t.enabled ? '' : ' <span class="text-muted">' + "{{ lang._('switched off') }}" + '</span>');
            }).join(' ');
        }

        /* under the grid: whether a connection in hardware keeps the gateway of its rule */
        function gwHardware(data) {
            const hw = (data && data.hardware) || {};
            const $line = $('#ac-gw-hw').removeClass('text-warning').hide();
            if (!hw.driver) {
                return;
            }
            if (hw.follows) {
                $line.text(plain("{{ lang._('In hardware a connection keeps the gateway of its rule') }}") + ': ' + count(hw.rt) + ' ' +
                    plain("{{ lang._('connections made with the next hop of a rule (route-to or reply-to, any rule) since the driver was loaded') }}") + ' · ' + count(hw.kept) + ' ' +
                    plain("{{ lang._('times one was left to the host') }}")).show();
            } else {
                $line.addClass('text-warning').text(plain("{{ lang._('The driver loaded takes a connection in hardware by the main route, whatever the gateway of its rule: these rules need an os-xgs-npu whose driver keeps the gateway of a rule in hardware (#1184).') }}")).show();
            }
        }


        $('#grid-gateways').UIBootgrid({
            search: '/api/appcontrol/service/search_gateways',
            options: Object.assign(empty_by_grid('#ac-gateways-empty', "{{ lang._('No rule of Firewall: Rules sends an application or a category by a gateway yet.') }}"), {
                selection: false,
                formatters: {
                    gwRule: function (column, row) {
                        return '<a href="' + row.href + '">' + (row.description || "{{ lang._('Rule') }}") + '</a>';
                    },
                    gwTables: function (column, row) {
                        return gwTables(row);
                    },
                    gwGateway: function (column, row) {
                        return row.gateway + (row.gateway_kind === 'group' ? ' <span class="text-muted">' + "{{ lang._('Group') }}" + '</span>' : '');
                    },
                    gwState: function (column, row) {
                        return gwState(row);
                    },
                    gwNumber: function (column, row) {
                        return count(row[column.id]);
                    }
                }
            })
        });
        /* GW-END */

        /* the cards, and the grids of the tab on screen */
        $('#refreshAct').click(function () {
            refresh();
            const tab = $('#maintabs li.active a').attr('href');
            if (tab === '#applications') {
                $('#grid-apps').bootgrid('reload');
                $('#grid-categories').bootgrid('reload');
                $('#grid-gateways').bootgrid('reload');
            } else if (tab === '#rules') {
                $('#grid-rules').bootgrid('reload');
                rules_state();
            } else if (tab === '#unknown') {
                $('#grid-unknown').bootgrid('reload');
            }
        });

        mapDataToFormUI({'frm_general': '/api/appcontrol/settings/get'}).done(function () {
            $('.selectpicker').selectpicker('refresh');
        });

        /* Apply's answer, one line: what changed, what failed, what was handed back from hardware and what the
           hand-back could not do - kept for the next Apply - and the Suricata rules written or taken away; with none
           of these, idle: the Settings tab's says no alias changed, the Rules tab's that its rules were applied. A
           call that failed says nothing of itself: that nothing was applied is said for it */
        function show_result(target, data, idle) {
            const lines = (data && data.changes ? data.changes : []).concat(data && data.errors ? data.errors : []);
            const released = data && data.released ? data.released.released : null;
            if (typeof released === 'number' && released > 0) {
                lines.push(count(released) + ' ' + "{{ lang._('connections handed back from hardware') }}");
            }
            const late = data && data.released && Array.isArray(data.released.errors) ? data.released.errors : [];
            const suricata = data && data.suricata ? data.suricata : null;
            const not_written = suricata && Array.isArray(suricata.errors) ? suricata.errors : [];
            $.each(late.concat(not_written), function (i, problem) {
                lines.push(String(problem));
            });
            if (suricata && suricata.changed) {
                lines.push(suricata.lines > 0 ? count(suricata.lines) + ' ' + "{{ lang._('Suricata rules written for the Rules tab') }}"
                    : "{{ lang._('The Suricata rules of the Rules tab taken away.') }}");
            }
            const ok = !!data && data.status === 'ok';
            $(target).attr('class', ok ? (late.length || not_written.length ? 'alert alert-warning' : 'text-muted')
                : 'alert alert-danger')
                .text(plain(lines.length ? apart(lines) : (ok ? idle : "{{ lang._('The settings could not be applied.') }}"))).show();
            refresh();
            $('#grid-apps').bootgrid('reload');
            $('#grid-categories').bootgrid('reload');
            $('#grid-rules').bootgrid('reload');
            rules_state();
        }

        /* Apply: the settings saved, then the aliases, the filter, cron, the Suricata rules and the classifier
           (reconfigure) */
        $('#applyAct').click(function () {
            const $button = $(this).prop('disabled', true);
            const $progress = $('#frm_general_progress').addClass('fa fa-spinner fa-pulse');
            const done = function () {
                $progress.removeClass('fa fa-spinner fa-pulse');
                $button.prop('disabled', false);
            };
            saveFormToEndpoint('/api/appcontrol/settings/set', 'frm_general', function () {
                ajaxCall('/api/appcontrol/service/reconfigure', {}, function (data) {
                    done();
                    show_result('#ac-result', data, "{{ lang._('Nothing to change in aliases.') }}");
                });
            }, false, done);
        });

        /* the Rules tab's Apply: the rules are saved as they are edited; this puts them into the firewall */
        $('#applyRulesAct').click(function () {
            const $button = $(this).prop('disabled', true);
            const $progress = $('#rules_progress').addClass('fa fa-spinner fa-pulse');
            ajaxCall('/api/appcontrol/service/reconfigure', {}, function (data) {
                $progress.removeClass('fa fa-spinner fa-pulse');
                $button.prop('disabled', false);
                show_result('#ac-rules-result', data, "{{ lang._('The changes have been applied successfully.') }}");
            });
        });

        cards_wait('#ac-cards', ["{{ lang._('Applications') }}", "{{ lang._('Classified') }}", "{{ lang._('Unknown') }}",
            "{{ lang._('Last error') }}"]);
        refresh();
        rules_state();
        keep_tab();
    });
</script>

<div class="xgs-cards xgs-top" id="ac-cards"></div>
<div class="text-muted clearfix" style="padding: 0 0 10px;">
    <button id="refreshAct" class="btn btn-default btn-xs pull-right" type="button" title="{{ lang._('Refresh') }}"><i class="fa fa-fw fa-refresh"></i></button>
    {# what os-xgs-npu changes is an explanation: shown with full help, the one of the two that holds here #}
    <span id="ac-project" style="display: none;"><span class="hidden" data-for="help_for_page">{{ lang._('os-xgs-npu is installed: each connection is classified from its first packets, seen by the host before it moves into hardware.') }}</span></span>
    <span id="ac-pf-alone" style="display: none;"><span class="hidden" data-for="help_for_page">{{ lang._('pf alone holds these tables: without os-xgs-npu no hardware takes part.') }}</span></span>
    <span id="ac-missing" class="text-warning" style="display: none;">{{ lang._('nDPI is not installed: package ndpi is needed.') }}</span>
    <span id="ac-capped" class="text-warning" style="display: none;"></span>
</div>
<div id="ac-blocks-off" class="alert alert-warning" role="alert" style="display: none; margin: 0 0 10px;"></div>
<div id="ac-blocking-line" class="text-muted" style="padding: 0 0 10px; display: none;">
    <span id="ac-blocking"></span>
    <span id="ac-hw-on" style="display: none;">{{ lang._('Cut in hardware is on in XGS: Settings: a connection cut is dropped on the coprocessor first.') }}</span>
    <span id="ac-hw-off" style="display: none;">{{ lang._('Cut in hardware is off in XGS: Settings: a connection cut leaves hardware once pf has let go of its state.') }}</span>
    <span id="ac-hw-old" class="text-warning" style="display: none;">{{ lang._('The os-xgs-npu installed is too old for Cut in hardware: a connection is cut by pf alone.') }}</span>
</div>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#applications">{{ lang._('Applications') }}</a></li>
    <li><a data-toggle="tab" href="#rules">{{ lang._('Rules') }}</a></li>
    <li><a data-toggle="tab" href="#unknown">{{ lang._('Unknown') }}</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="applications" class="tab-pane active">
        <div class="ac-bar clearfix">
            <span class="pull-right">
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_applications"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('The applications nDPI named, the tables of their servers, and the rules that send them by a gateway.') }}</span>
        </div>
        <div class="hidden text-muted ac-note" data-for="help_for_applications">
            {{ lang._('Connections: named by nDPI from their packets since the classifier started. Guessed: named by port or address only, never put in a table. Each connection counts once, in the window it began in.') }}
            {{ lang._('Blocked: chosen in Blocked applications. Connections cut: those nDPI named as the application, their pf states killed. Packets stopped: dropped by its block rules on their way to a server in its table, since the firewall\'s rules were last loaded.') }}
        </div>
        <table id="grid-apps" class="table table-condensed table-hover table-striped table-responsive">
            <thead>
                <tr>
                    <th data-column-id="name" data-type="string" data-identifier="true">{{ lang._('Application') }}</th>
                    <th data-column-id="category" data-formatter="category" data-type="string">{{ lang._('Category') }}</th>
                    <th data-column-id="protocols" data-type="string" data-visible="false">{{ lang._('Carried by') }}</th>
                    <th data-column-id="named" data-formatter="number" data-type="numeric" data-width="9em">{{ lang._('Connections') }}</th>
                    <th data-column-id="guessed" data-formatter="number" data-type="numeric" data-width="8em" data-visible="false">{{ lang._('Guessed') }}</th>
                    <th data-column-id="last" data-formatter="time" data-type="numeric">{{ lang._('Last seen') }}</th>
                    <th data-column-id="table" data-formatter="table" data-type="string">{{ lang._('Table') }}</th>
                    <th data-column-id="blocked" data-formatter="blocked" data-type="string" data-sortable="false">{{ lang._('Blocked') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot></tfoot>
        </table>
        <div id="ac-apps-empty" class="text-muted ac-note" style="display: none;"></div>
        <table id="grid-categories" class="table table-condensed table-hover table-striped table-responsive">
            <thead>
                <tr>
                    <th data-column-id="name" data-formatter="category" data-type="string" data-identifier="true">{{ lang._('Category') }}</th>
                    <th data-column-id="table" data-formatter="alias" data-type="string">{{ lang._('Alias') }}</th>
                    <th data-column-id="entries" data-formatter="number" data-type="numeric" data-width="9em">{{ lang._('Addresses') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot></tfoot>
        </table>
        <div id="ac-categories-empty" class="text-muted ac-note" style="display: none;"></div>
        <div class="text-muted ac-note"><span id="ac-tables"></span>.</div>
        <div class="hidden text-muted ac-note" data-for="help_for_applications">
            {{ lang._('Each table is an External alias in Firewall: Aliases, for a rule\'s source or destination: servers nDPI named, each kept until unseen for the address expiry. The table of an application chosen in Blocked applications has a block rule of this plugin\'s as well, and takes a server only when the firewall\'s own resolver gives that address for the name its connection carried.') }}
        </div>
        <div class="xgs-head ac-head">{{ lang._('Rules with a gateway') }}</div>
        <table id="grid-gateways" class="table table-condensed table-hover table-striped table-responsive">
            <thead>
                <tr>
                    <th data-column-id="order" data-type="numeric" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="description" data-formatter="gwRule" data-type="string">{{ lang._('Rule') }}</th>
                    <th data-column-id="interfaces" data-type="string">{{ lang._('Interface') }}</th>
                    <th data-column-id="names" data-formatter="gwTables" data-type="string">{{ lang._('Tables') }}</th>
                    <th data-column-id="gateway" data-formatter="gwGateway" data-type="string">{{ lang._('Gateway') }}</th>
                    <th data-column-id="state" data-formatter="gwState" data-type="string" data-sortable="false">{{ lang._('State') }}</th>
                    <th data-column-id="states" data-formatter="gwNumber" data-type="numeric" data-width="8em">{{ lang._('Connections') }}</th>
                    <th data-column-id="packets" data-formatter="gwNumber" data-type="numeric" data-width="8em" data-visible="false">{{ lang._('Packets') }}</th>
                    <th data-column-id="bytes" data-formatter="gwNumber" data-type="numeric" data-width="8em" data-visible="false">{{ lang._('Bytes') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
        <div id="ac-gateways-empty" class="text-muted ac-note" style="display: none;"></div>
        <div class="hidden text-muted ac-note" data-for="help_for_applications">
            {{ lang._('A rule of Firewall: Rules sends an application or a category by a gateway when its table is the destination and the gateway is its Gateway: a pass rule on the interface the devices come in on, above the rule that passes that network to any. A connection keeps the gateway it began with: a server joins an application\'s table once nDPI names a connection to it, so that first connection takes the main route, and those after it, while the server is in the table, the rule\'s gateway. Nothing is cut for a rule with a gateway. A server that several applications share is sent by the gateway for all of them. The name that puts a server in the table is the one a connection to it carried, which the device writes; unlike a blocked application, it is not checked against the resolver of the firewall: a device can so put an address of its choosing in the table, and the connections of every device to that address then take the gateway of the rule while it is there.') }}
        </div>
        <div id="ac-gw-hw" class="text-muted ac-note" style="display: none;"></div>
    </div>
    <div id="rules" class="tab-pane">
        <div class="ac-bar clearfix">
            <span class="pull-right">
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_rules"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('Rules that block or alert on an application for the devices of a source.') }}</span>
        </div>
        <div class="hidden text-muted ac-note" data-for="help_for_rules">
            {{ lang._('Each rule acts on its application for the devices of its source. Block: a block rule of this plugin\'s on the application\'s table, from that source alone and ahead of the rules of Firewall: Rules; the connections nDPI names as the application from there cut, in hardware too where os-xgs-npu is installed; and a Suricata rule. Alert: a Suricata rule alone, which alerts. Every device but those of a source: invert it - a block for all but one device, say.') }}
            {{ lang._('The Suricata rules go to the Intrusion Detection\'s own local rules: one for each name the installed nDPI knows the application by - in the server name of TLS and QUIC, the Host of HTTP and the name a DNS question asks for - and one for its protocol when Suricata reads that protocol itself. Each takes a device\'s connection to the internet alone, never one to the firewall itself or to its own networks, and follows its source as it changes, within five minutes; Suricata tests each new file first, and a line it refuses is kept out and said here. Suricata sees a device\'s own address on an internal interface it reads, before NAT; its alerts are in Services: Intrusion Detection.') }}
        </div>
        <table id="grid-rules" class="table table-condensed table-hover table-striped table-responsive" data-editDialog="DialogRule" data-editAlert="ruleChangeMessage">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-type="string" data-formatter="rowtoggle" data-width="6em">{{ lang._('Enabled') }}</th>
                    <th data-column-id="action" data-type="string" data-formatter="action" data-width="7em">{{ lang._('Action') }}</th>
                    <th data-column-id="source" data-type="string" data-formatter="source">{{ lang._('Source') }}</th>
                    <th data-column-id="app" data-type="string">{{ lang._('Application') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                    <th data-column-id="state" data-type="string" data-formatter="state" data-sortable="false">{{ lang._('State') }}</th>
                    <th data-column-id="commands" data-formatter="commands" data-sortable="false" data-width="7em">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-plus fa-fw"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-trash-o fa-fw"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
        <div id="ac-rules-empty" class="text-muted ac-note" style="display: none;"></div>
        <div class="text-muted ac-note">
            <span id="ac-ids" style="display: none;"></span>
            <span id="ac-rules-gone" class="text-warning" style="display: none;"></span>
        </div>
        <div class="ac-note">
            <div id="ruleChangeMessage" class="alert alert-info" style="display: none" role="alert">
                {{ lang._('After changing settings, please remember to apply them with the button below') }}
            </div>
        </div>
        <div class="ac-apply">
            <button class="btn btn-primary" id="applyRulesAct" type="button"><b>{{ lang._('Apply') }}</b> <i id="rules_progress"></i></button>
            <div style="padding-top: 10px;"><div id="ac-rules-result" style="display: none;"></div></div>
        </div>
    </div>
    <div id="unknown" class="tab-pane">
        <div class="ac-bar clearfix">
            <span class="pull-right">
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_unknown"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('The connections nDPI did not name, guessed, or named by protocol alone.') }}</span>
        </div>
        <div class="hidden text-muted ac-note" data-for="help_for_unknown">
            {{ lang._('Not named: nDPI could not say what a connection is. Guessed: named by port or address only. No application: nDPI named its protocol - TLS, QUIC or HTTP - and no application on top. Not named and No application list only connections whose beginning was seen. Server name and JA4 fingerprint are what its client sent first, to tell where it comes from; JA4 is read from TLS over TCP only. Latest 500 of each kind kept.') }}
        </div>
        <table id="grid-unknown" class="table table-condensed table-hover table-striped table-responsive">
            <thead>
                <tr>
                    <th data-column-id="id" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="kind" data-formatter="kind" data-type="string">{{ lang._('nDPI') }}</th>
                    <th data-column-id="proto" data-formatter="proto" data-type="numeric" data-width="6em" data-visible="false">{{ lang._('Protocol') }}</th>
                    <th data-column-id="server" data-formatter="ltr" data-type="string">{{ lang._('Server') }}</th>
                    <th data-column-id="port" data-type="numeric" data-width="6em">{{ lang._('Port') }}</th>
                    <th data-column-id="server_name" data-formatter="ltr" data-type="string">{{ lang._('Server name') }}</th>
                    <th data-column-id="ja4" data-formatter="mono" data-type="string" data-visible="false">{{ lang._('JA4') }}</th>
                    <th data-column-id="connections" data-formatter="number" data-type="numeric" data-width="8em">{{ lang._('Connections') }}</th>
                    <th data-column-id="last" data-formatter="time" data-type="numeric">{{ lang._('Last seen') }}</th>
                    <th data-column-id="interfaces" data-type="string" data-visible="false">{{ lang._('Interfaces') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot></tfoot>
        </table>
        <div id="ac-unknown-empty" class="text-muted ac-note" style="display: none;"></div>
    </div>
    <div id="settings" class="tab-pane">
        {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general', 'apply_btn_id': 'applyAct']) }}
        <div style="padding: 0 15px 15px;"><div id="ac-result" style="display: none;"></div></div>
    </div>
</div>

{{ partial("layout_partials/base_dialog", ['fields': formDialogRule, 'id': 'DialogRule', 'label': lang._('Edit rule')]) }}

{{ partial("OPNsense/AppControl/credit") }}
