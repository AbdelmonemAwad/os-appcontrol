<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-appcontrol (https://github.com/AbdelmonemAwad/os-appcontrol). These lines bind every
 * copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 * port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * The page's API (Api/ServiceController), run as OPNsense runs it, with stand-ins for what it reaches of
 * OPNsense's MVC: ApiControllerBase - the request, and the grids' search, which here hands the rows
 * back - configd (Backend), and the plugin's model, whose classify it reads.
 *
 * What is checked: the status script's answer passed on, and one that cannot be read said; the
 * Applications and Unknown grids' rows; and Apply - the aliases, then the filter, cron, the tables of
 * aliases gone, the Suricata rules of the Rules tab - and the Intrusion Detection's reload when they
 * changed, or when it has not taken an earlier change yet - and the classifier, in that order; the
 * classifier stopped when classifying is off; nothing after the aliases when they could not be written,
 * but the classifier stopped and the Suricata rules taken away all the same when classifying is off;
 * nothing at all for a GET. A filter reload that ended with an error or gave no answer, one whose rules
 * pf refused - configd's answer is "OK" then too, and OPNsense's filter.inc leaves what pf said in
 * /tmp/rules.debug.error - and a reload of the Intrusion Detection that failed are each said among the errors,
 * with every other step done all the same; an older refusal, what OPNsense says of an alias of ports by URL in
 * /tmp/rules.error, and a reload still under way after the two minutes configd's answer is waited for, are not.
 * For that the controller is run from a copy in which the file is in a folder of the test's. And the Rules tab
 * (Api/SettingsController, with
 * stand-ins for ApiMutableModelControllerBase, config.xml and the Alias model): its grid's rows with what
 * each rule does now, its action and source as stored; each of its calls on the model's rules.rule; and
 * the source selector's networks and aliases.
 *
 *   php tools/test-mvc.php
 */

namespace OPNsense\Base {
    class ApiControllerBase
    {
        public $request;

        public function __construct()
        {
            $this->request = new class {
                public $post = true;

                public function isPost()
                {
                    return $this->post;
                }
            };
        }

        protected function searchRecordsetBase($records, $fields = null, $defaultSort = null)
        {
            return ['rows' => $records, 'fields' => $fields, 'sort' => $defaultSort];
        }
    }

    /* the model's grid calls, written down; searchBase gives the rows set here, as OPNsense's gives the model's */
    class ApiMutableModelControllerBase extends ApiControllerBase
    {
        public static $rows = [];
        public static $calls = [];
        public static $model = null;

        protected function searchBase($path, $fields = null)
        {
            self::$calls[] = ['searchBase', $path, $fields];
            return ['rows' => self::$rows, 'rowCount' => count(self::$rows), 'total' => count(self::$rows), 'current' => 1];
        }

        protected function getModel()
        {
            return self::$model;
        }

        public function __call($name, $args)
        {
            self::$calls[] = array_merge([$name], $args);
            return ['result' => $name];
        }
    }
}

namespace OPNsense\Core {
    class Backend
    {
        public static $answers = [];
        public static $asked = [];

        public function configdRun($event, $detach = false)
        {
            self::$asked[] = $event;
            $answer = self::$answers[$event] ?? null;
            return $answer instanceof \Closure ? $answer() : $answer;
        }

        public function configdpRun($event, $params = [], $detach = false)
        {
            foreach ($params as $param) {
                $event .= ' ' . escapeshellarg($param);
            }
            return $this->configdRun($event, $detach);
        }
    }

    /* config.xml's interfaces, as OPNsense's Config object gives them: name => node with its descr */
    class Config
    {
        public static $interfaces = [];

        public static function getInstance()
        {
            return new self();
        }

        public function object()
        {
            $nodes = [];
            foreach (self::$interfaces as $name => $descr) {
                $nodes[$name] = $descr === null ? (object)[] : (object)['descr' => $descr];
            }
            return (object)['interfaces' => new class ($nodes) {
                private $nodes;

                public function __construct($nodes)
                {
                    $this->nodes = $nodes;
                }

                public function children()
                {
                    return $this->nodes;
                }
            }];
        }
    }
}

namespace OPNsense\Firewall {
    class Alias
    {
        public static $given = [];
        public $aliases;

        public function __construct()
        {
            $items = array_map(function ($a) {
                return (object)['name' => $a[0], 'type' => $a[1]];
            }, self::$given);
            $this->aliases = (object)['alias' => new class ($items) {
                private $items;

                public function __construct($items)
                {
                    $this->items = $items;
                }

                public function iterateItems()
                {
                    foreach ($this->items as $i => $item) {
                        yield 'uuid-' . $i => $item;
                    }
                }
            }];
        }
    }
}

namespace OPNsense\AppControl\Api {
    /* PHP's clock, moved on by a command that takes its time: \Clock::$passed seconds */
    function hrtime($as_number = false)
    {
        return \hrtime($as_number) + (int)(\Clock::$passed * 1e9);
    }
}

namespace OPNsense\AppControl {
    class AppControl
    {
        public static $classify = '1';
        public $general;

        public function __construct()
        {
            $this->general = (object)['classify' => self::$classify];
        }
    }
}

namespace {
    class Clock
    {
        public static $passed = 0;
    }

    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    /* the controller, its file of the filter's in a folder of the test's */
    $tmp = sys_get_temp_dir() . '/appcontrol-mvc-' . getmypid();
    mkdir($tmp, 0700, true);
    $source = file_get_contents(dirname(__DIR__) .
        '/src/opnsense/mvc/app/controllers/OPNsense/AppControl/Api/ServiceController.php');
    file_put_contents($tmp . '/controller.php', str_replace("'/tmp/rules.", "'" . $tmp . '/rules.', $source, $moved));
    require $tmp . '/controller.php';
    require dirname(__DIR__) . '/src/opnsense/mvc/app/controllers/OPNsense/AppControl/Api/SettingsController.php';
    require dirname(__DIR__) . '/src/opnsense/mvc/app/library/OPNsense/AppControl/Rules.php';

    use OPNsense\AppControl\Api\ServiceController;
    use OPNsense\AppControl\Api\SettingsController;
    use OPNsense\AppControl\AppControl;
    use OPNsense\Base\ApiMutableModelControllerBase;
    use OPNsense\Core\Backend;

    $failed = 0;
    $checks = 0;

    function check($ok, $what)
    {
        global $failed, $checks;
        $checks++;
        if (!$ok) {
            $failed++;
            echo "FAIL $what\n";
        } else {
            echo "ok   $what\n";
        }
    }

    /* status: the script's answer, or that it could not be read */
    Backend::$answers = ['appcontrol status' => json_encode(['running' => true, 'totals' => ['named' => 3]])];
    check((new ServiceController())->statusAction() === ['running' => true, 'totals' => ['named' => 3]],
        'status: the status script\'s answer passed on');
    foreach (['', 'not json', '"a string"', null] as $bad) {
        Backend::$answers = ['appcontrol status' => $bad];
        check((new ServiceController())->statusAction() === ['error' => 'No answer could be read.'],
            'status: configd answering ' . json_encode($bad) . ': could not be read');
    }

    /* the grids */
    Backend::$answers = ['appcontrol status' => json_encode(['apps' => [
        ['name' => 'YouTube', 'category' => 'Media', 'protocols' => ['TLS', 'QUIC'], 'named' => 3, 'guessed' => 1,
            'last' => 1794926400, 'table' => 'appcontrol_YouTube', 'chosen' => true, 'entries' => 2],
        'not a row',
        ['name' => 'DNS', 'named' => 5],
    ], 'categories' => [['table' => 'appcontrol_cat_Web', 'name' => 'Web', 'entries' => 7]]])];
    $grid = (new ServiceController())->searchAppsAction();
    check(count($grid['rows']) === 2 && $grid['rows'][0]['protocols'] === 'TLS, QUIC' && $grid['rows'][0]['entries'] === 2 &&
        $grid['rows'][1]['table'] === '' && $grid['rows'][1]['entries'] === null && $grid['rows'][1]['last'] === null,
        'Applications: each application\'s row, a row that is none left out, what is missing empty');
    check($grid['sort'] === 'name' && $grid['fields'] === ['name', 'category', 'protocols', 'table'],
        'Applications: searched by name, category, protocol and table, by name');
    $grid = (new ServiceController())->searchCategoriesAction();
    check($grid['rows'] === [['table' => 'appcontrol_cat_Web', 'name' => 'Web', 'entries' => 7]], 'Categories: each table');
    $on = (new ServiceController())->searchAppsAction()['rows'][0]['blocks_off'];
    Backend::$answers = ['appcontrol status' => json_encode(['apps' => [['name' => 'YouTube', 'blocked' => true]],
        'blocking' => ['apps' => ['YouTube'], 'off' => true]])];
    $grid = (new ServiceController())->searchAppsAction();
    check($on === false && $grid['rows'][0]['blocked'] === true && $grid['rows'][0]['blocks_off'] === true,
        'Applications: a row says that the self-check has the blocks switched off');
    Backend::$answers = ['appcontrol unknown' => json_encode(['rows' => [
        ['id' => 'k', 'kind' => 'no_app', 'name' => 'TLS', 'proto' => 6, 'server' => '198.51.100.20', 'port' => 443,
            'server_name' => 'api.example.com', 'ja4' => 't13d1516h2_8daaf6152771_e5627efa2ab1', 'connections' => 2,
            'last' => 1794926400, 'interfaces' => ['lan', 'opt1']]]])];
    $grid = (new ServiceController())->searchUnknownAction();
    check(count($grid['rows']) === 1 && $grid['rows'][0]['interfaces'] === 'lan, opt1' && $grid['rows'][0]['port'] === 443 &&
        $grid['rows'][0]['ja4'] === 't13d1516h2_8daaf6152771_e5627efa2ab1', 'Unknown: each row, its interfaces joined');

    /* the rules with a gateway (gateways.py) */
    $u = '11111111-1111-4111-8111-111111111110';
    Backend::$answers = ['appcontrol gateways' => json_encode(['rules' => [
        ['store' => 'rules', 'id' => $u, 'description' => 'by WAN2', 'interfaces' => ['lan', 'opt2'], 'interface_names' => ['LAN', 'GUEST'], 'family' => 'inet',
            'gateway' => 'WAN2_GW', 'gateway_kind' => 'gateway', 'tables' => [['name' => 'appcontrol_YouTube', 'side' => 'source',
            'inverted' => true, 'enabled' => true], ['name' => 'appcontrol_cat_Video', 'side' => 'destination', 'enabled' => false]],
            'state' => 'in_force', 'problems' => ['side', 'one_family', 'shadowed', 'new'], 'states' => 3, 'packets' => 10, 'bytes' => 900,
            'shadowed_by' => ['id' => '22222222-2222-4222-8222-222222222222', 'description' => 'Default allow LAN to any', 'more' => 1]],
        ['store' => 'filter', 'id' => '4', 'gateway' => 'GROUP', 'gateway_kind' => 'group', 'tables' => 'not a list',
            'state' => 'both_families', 'shadowed_by' => ['id' => '7', 'description' => 'not one of Firewall: Rules']],
        ['store' => 'rules', 'id' => 'not-a-uuid', 'state' => 'off', 'interfaces' => ['opt9'], 'shadowed_by' => 'a text'],
        'not a row',
    ], 'counts' => ['rules' => 3], 'pf' => true, 'hardware' => ['driver' => 'octep', 'follows' => true]]),
        'appcontrol gateways \'hardware\'' => json_encode(['hardware' => ['driver' => 'octep', 'follows' => true]])];
    $grid = (new ServiceController())->searchGatewaysAction();
    $first = $grid['rows'][0];
    check(count($grid['rows']) === 3 && $grid['sort'] === 'order' &&
        $grid['fields'] === ['description', 'interfaces', 'gateway', 'names'],
        'Rules with a gateway: one row each, a row not an object left out, in gateways.py\'s order - pf\'s');
    check($first['interfaces'] === 'LAN, GUEST' && $grid['rows'][2]['interfaces'] === 'opt9' && $first['names'] === 'appcontrol_YouTube, appcontrol_cat_Video' && $first['tables'][0]['inverted'] === true &&
        $first['tables'][1] === ['name' => 'appcontrol_cat_Video', 'side' => 'destination', 'inverted' => false, 'enabled' => false] &&
        [$first['states'], $first['packets'], $first['bytes']] === [3, 10, 900],
        'Rules with a gateway: its interfaces by their names - their keys when gateways.py gave none - and tables said, its counts');
    check($first['href'] === '/ui/firewall/filter#' . $u && $grid['rows'][1]['href'] === '/ui/firewall/migration' &&
        $grid['rows'][2]['href'] === '/ui/firewall/migration',
        'Rules with a gateway: linked to Firewall: Rules by a uuid alone, an older rule or another id to the migration page');
    check($first['problems'] === ['side', 'one_family', 'shadowed'] && $grid['rows'][1]['state'] === 'unknown' && $grid['rows'][1]['tables'] === [] &&
        $grid['rows'][1]['gateway_kind'] === 'group' && $grid['rows'][1]['states'] === null && $grid['rows'][2]['state'] === 'off',
        'Rules with a gateway: a state or a problem not known not passed on - both_families of before among them - one_family and shadowed passed, no tables read from a text, no counts as none');
    check($first['shadowed_by'] === ['description' => 'Default allow LAN to any', 'href' => '/ui/firewall/filter#22222222-2222-4222-8222-222222222222'] &&
        $grid['rows'][1]['shadowed_by'] === null && $grid['rows'][2]['shadowed_by'] === null,
        'Rules with a gateway: the earlier rule that takes its connections, its description and its link by a uuid alone; another id, or none, null');
    Backend::$asked = [];
    check((new ServiceController())->gatewaysAction() === ['hardware' => ['driver' => 'octep', 'follows' => true]] &&
        Backend::$asked === ['appcontrol gateways \'hardware\''], 'the rules with a gateway: the hardware alone, asked of sysctl alone');
    Backend::$answers = ['appcontrol gateways' => 'not json', 'appcontrol gateways \'hardware\'' => 'not json'];
    check((new ServiceController())->searchGatewaysAction()['rows'] === [] &&
        (new ServiceController())->gatewaysAction() === ['error' => 'No answer could be read.'],
        'the rules with a gateway, no answer: no rows, and said');

    /* Apply */
    check($moved === 1, 'the controller names the file of a refusal of the filter\'s rules once');
    $controller = new ServiceController();
    $controller->request->post = false;
    Backend::$asked = [];
    check($controller->reconfigureAction() === ['status' => 'failed'] && Backend::$asked === [], 'Apply by GET: refused, nothing asked');
    Backend::$answers = ['appcontrol apply' => json_encode(['status' => 'ok', 'changes' => ['appcontrol_cat_Web: added']]),
        'filter reload skip_alias' => 'OK',
        'appcontrol flush' => json_encode(['killed' => ['appcontrol_cat_Gone'], 'errors' => []]),
        'appcontrol suricata' => json_encode(['status' => 'ok', 'changed' => false, 'lines' => 37, 'errors' => []]),
        'appcontrol release' => json_encode(['released' => 2, 'kept' => 1, 'errors' => []])];
    Backend::$asked = [];
    AppControl::$classify = '1';
    $result = (new ServiceController())->reconfigureAction();
    check(Backend::$asked === ['appcontrol apply', 'filter reload skip_alias', 'cron restart', 'appcontrol flush',
        'appcontrol suricata', 'appcontrol reload', 'appcontrol release'], 'Apply, classifying on: the aliases, the filter and ' .
        'its block rules, cron, the tables of aliases gone, the Suricata rules of the Rules tab - unchanged, so no reload of the ' .
        'Intrusion Detection - the classifier\'s settings read again (not a restart, which forgets what it remembers), then ' .
        'what was dropped in hardware for an application no longer blocked handed back');
    check(($result['status'] ?? '') === 'ok' && $result['classify'] === true && !isset($result['errors']) &&
        $result['changes'] === ['appcontrol_cat_Web: added'],
        'Apply: what changed passed on to the page, no error said');
    check(($result['gone_tables']['killed'] ?? null) === ['appcontrol_cat_Gone'],
        'Apply: the tables of aliases gone, taken out of pf, passed on to the page');
    check(($result['released']['released'] ?? null) === 2, 'Apply: how many were handed back from hardware, passed on to the page');
    check(($result['suricata']['lines'] ?? null) === 37, 'Apply: what the Suricata rules came to, passed on to the page');
    Backend::$answers['appcontrol suricata'] = json_encode(['status' => 'ok', 'changed' => true, 'lines' => 38]);
    Backend::$asked = [];
    (new ServiceController())->reconfigureAction();
    check(array_slice(Backend::$asked, 4, 2) === ['appcontrol suricata', 'appcontrol idsreload'],
        'Apply, the Suricata rules changed: the Intrusion Detection\'s rules installed again and Suricata told (ids reload)');

    /* what became of that reload: one that failed said, one still under way after configd's two minutes not */
    $changed = ['status' => 'ok', 'changed' => true, 'lines' => 38, 'reload_due' => true,
        'errors' => ['the rules: why']];
    $due = ['status' => 'ok', 'changed' => false, 'lines' => 38, 'reload_due' => true, 'errors' => []];
    $told = function ($written, $answer, $seconds = 0) {
        Backend::$answers['appcontrol suricata'] = json_encode($written);
        Backend::$answers['appcontrol idsreload'] = function () use ($answer, $seconds) {
            Clock::$passed += $seconds;
            return $answer;
        };
        Backend::$asked = [];
        $result = (new ServiceController())->reconfigureAction();
        return [$result['suricata']['errors'] ?? null, in_array('appcontrol idsreload', Backend::$asked, true),
            array_slice(Backend::$asked, -2)];
    };
    $after = ['appcontrol reload', 'appcontrol release'];
    $error = 'configctl ids reload: Error (1)';
    $failed_reload = json_encode(['status' => 'ok', 'errors' => [$error], 'reload_due' => true]);
    check($told($changed, $failed_reload) === [['the rules: why', $error], true, $after],
        'Apply, the Intrusion Detection\'s reload failed: said beside what the rules\' own answer said, the ' .
        'classifier\'s settings read again all the same');
    $done = json_encode(['status' => 'ok', 'errors' => [], 'reload_due' => false, 'reload' => 'ok']);
    check($told($due, $done) === [[], true, $after],
        'Apply, the Suricata rules as they were but not taken by the Intrusion Detection yet: its reload asked for ' .
        'again');
    check($told(['reload_due' => false] + $due, $done) === [[], false, $after],
        'Apply, nothing changed and nothing due: no reload of the Intrusion Detection');
    check($told($due, '', 5) === [['No answer could be read.'], true, $after],
        'Apply, no answer of that reload within seconds, configd away: said');
    check($told($due, '', 120) === [[], true, $after],
        'Apply, that reload still under way as configd\'s two minutes were over: no error');
    unset(Backend::$answers['appcontrol idsreload']);

    /* what became of the filter's reload: a file written so many seconds ago, or away */
    $written = function ($name, $ago, $text = '') use ($tmp) {
        if ($ago === null) {
            @unlink($tmp . '/' . $name);
        } else {
            file_put_contents($tmp . '/' . $name, $text);
            touch($tmp . '/' . $name, time() - $ago);
        }
        clearstatcache();
    };
    /* OPNsense's filter reload: the rules given to pf, which takes them, or says why not */
    $reload = function ($refused = '') use ($written) {
        $written('rules.debug.error', $refused === '' ? null : 0, $refused);
        if ($refused !== '') {
            $written('rules.error', 0, 'There were error(s) loading the rules: ' . $refused);
        }
        return 'OK';
    };
    Backend::$answers['appcontrol suricata'] = '{"status": "ok", "changed": false, "lines": 37, "errors": []}';
    $steps = ['appcontrol apply', 'filter reload skip_alias', 'cron restart', 'appcontrol flush', 'appcontrol suricata',
        'appcontrol reload', 'appcontrol release'];
    $why = "/tmp/rules.debug:40: syntax error\npfctl: Syntax error in config file: pf rules not loaded\n";
    $filter = function ($answer, $what, $status, $errors, $refusal = null) use ($written, $steps, $why) {
        $written('rules.debug.error', $refusal, $why);
        $written('rules.error', $refusal, $why);
        Backend::$answers['filter reload skip_alias'] = $answer;
        Backend::$asked = [];
        $result = (new ServiceController())->reconfigureAction();
        $got = [$result['status'] ?? null, $result['errors'] ?? null];
        check($got === [$status, $errors] && Backend::$asked === $steps &&
            $result['changes'] === ['appcontrol_cat_Web: added'] && $result['classify'] === true,
            "Apply, $what, every other step done: " . json_encode($got));
    };
    $said = 'Filter reload did not finish.';
    $filter('Error (1)', 'the filter\'s reload failed: said, with its answer', 'failed', [$said . ' Error (1)']);
    $filter('', 'no answer of the filter\'s reload, configd away or its two minutes over: said', 'failed', [$said]);
    $filter(fn() => $reload($why), 'the rules refused by pf, "OK" all the same: said', 'failed',
        [$said . ' (last rule set refused by pf)']);
    $filter(fn() => $reload($why), 'the rules refused once more: said', 'failed',
        [$said . ' (last rule set refused by pf)'], 190);
    $filter(fn() => $reload(), 'rules refused once, these taken: nothing said', 'ok', null, 190);
    $filter('OK', 'the firewall disabled since a refusal, no rules written: nothing said', 'ok', null, 190);
    $filter('OK', 'no such file at all: nothing said', 'ok', null);
    $filter(function () use ($written, $reload) {
        $written('rules.error', 0, 'URL port aliases types not supported [ports_by_url]');
        return $reload();
    }, 'what OPNsense says of an alias of ports by URL, these rules taken: nothing said', 'ok', null);
    $filter(function () use ($written, $reload) {
        $reload();
        $written('rules.debug.error', 0);
        return 'OK';
    }, 'another reload just begun, pf still reading its rules: nothing said', 'ok', null);
    $written('rules.debug.error', null);
    $kept = Backend::$answers['appcontrol apply'];
    Backend::$answers['appcontrol apply'] = '{"status": "ok", "changes": [], "errors": ["a name left out"]}';
    Backend::$answers['filter reload skip_alias'] = 'Error (1)';
    check((new ServiceController())->reconfigureAction()['errors'] === ['a name left out', $said . ' Error (1)'],
        'Apply, the filter\'s reload failed and the aliases said something: both said');
    Backend::$answers['appcontrol apply'] = $kept;
    Backend::$answers['filter reload skip_alias'] = 'OK';

    Backend::$answers['appcontrol suricata'] = 'not json';
    $result = (new ServiceController())->reconfigureAction();
    check($result['suricata'] === ['status' => 'failed', 'changed' => false, 'errors' => ['No answer could be read.']],
        'Apply, the Suricata rules\' answer not to be read: said, no reload');
    AppControl::$classify = '0';
    Backend::$answers['appcontrol suricata'] = json_encode(['status' => 'ok', 'changed' => true, 'lines' => 0]);
    Backend::$asked = [];
    (new ServiceController())->reconfigureAction();
    check(array_slice(Backend::$asked, -4) === ['appcontrol suricata', 'appcontrol idsreload', 'appcontrol stop',
        'appcontrol release'],
        'Apply, classifying off: the Suricata rules taken away, the classifier stopped, then everything dropped in hardware ' .
        'handed back - no alias, nothing blocked');
    AppControl::$classify = '1';
    Backend::$answers = ['appcontrol apply' => json_encode(['status' => 'failed', 'errors' => ['refused']])];
    Backend::$asked = [];
    $result = (new ServiceController())->reconfigureAction();
    check(Backend::$asked === ['appcontrol apply'] && $result['errors'] === ['refused'],
        'Apply, classifying on, the aliases not written: nothing more done, the reason passed on');
    Backend::$answers = [];
    Backend::$asked = [];
    $result = (new ServiceController())->reconfigureAction();
    check(Backend::$asked === ['appcontrol apply'] && $result['status'] === 'failed',
        'Apply, classifying on, no answer: failed, nothing more done');
    AppControl::$classify = '0';
    Backend::$answers = ['appcontrol apply' => json_encode(['status' => 'failed', 'errors' => ['refused']]),
        'appcontrol suricata' => json_encode(['status' => 'ok', 'changed' => true])];
    Backend::$asked = [];
    $result = (new ServiceController())->reconfigureAction();
    check(Backend::$asked === ['appcontrol apply', 'appcontrol stop', 'appcontrol suricata', 'appcontrol idsreload'] &&
        $result['errors'] === ['refused'] && $result['classify'] === false, 'Apply, classifying off, the aliases not written: ' .
        'the classifier stopped and the Suricata rules taken away all the same, the reason passed on');
    Backend::$answers = [];
    Backend::$asked = [];
    $result = (new ServiceController())->reconfigureAction();
    check(Backend::$asked === ['appcontrol apply', 'appcontrol stop', 'appcontrol suricata'] && $result['status'] === 'failed',
        'Apply, classifying off, no answer: failed, the classifier stopped all the same');

    /* what the page asks of configd, and the installer: each an action the plugin brings */
    $actions = [];
    preg_match_all('/^\[(\w+)\]\n((?:\w+:.*\n)+)/m', file_get_contents(dirname(__DIR__) .
        '/src/opnsense/service/conf/actions.d/actions_appcontrol.conf'), $sections, PREG_SET_ORDER);
    foreach ($sections as [, $name, $lines]) {
        $actions[$name] = $lines;
    }
    $asks = [];
    foreach ([$source, file_get_contents(dirname(__DIR__) . '/install/install.sh')] as $text) {
        preg_match_all('/(?:configdp?Run\(.*?\'|configctl (?:-w 60 )?)appcontrol (\w+)/', $text, $found);
        $asks = array_merge($asks, $found[1]);
    }
    $asks = array_unique($asks);
    check(count($asks) >= 8 && array_diff($asks, array_keys($actions)) === [] &&
        preg_match('~^command:/\S+/suricata_rules\.py reload$~m', $actions['idsreload'] ?? '') === 1 &&
        strpos($actions['idsreload'], "\ntype:script_output\n") !== false,
        'each action asked of configd is one the plugin brings: ' .
        implode(', ', array_diff($asks, array_keys($actions)) ?: $asks));

    /* the Rules tab: what each rule does now */
    Backend::$answers = ['appcontrol rules' => json_encode(['rules' => ['u1' => ['state' => 'active']], 'ids' => ['enabled' => true]])];
    check((new ServiceController())->rulesAction() === ['rules' => ['u1' => ['state' => 'active']], 'ids' => ['enabled' => true]],
        'the Rules tab\'s state: status.py rules\' answer passed on');

    /* the Rules tab's grid and its calls on the model */
    ApiMutableModelControllerBase::$rows = [
        ['uuid' => 'u1', 'enabled' => '1', 'action' => 'Block', 'source' => 'GUEST net', 'source_not' => '0', 'app' => 'YouTube',
            'description' => 'guests'],
        ['uuid' => 'u2', 'enabled' => '1', 'action' => 'Alert', 'source' => 'any', 'source_not' => '0', 'app' => 'SSH',
            'description' => ''],
    ];
    ApiMutableModelControllerBase::$model = (object)['rules' => (object)['rule' => new class {
        public function iterateItems()
        {
            yield 'u1' => (object)['action' => 'block', 'source' => 'opt2'];
            yield 'u2' => (object)['action' => 'alert', 'source' => 'any'];
        }
    }]];
    Backend::$answers = ['appcontrol rules' => json_encode(['rules' => [
        'u1' => ['state' => 'active', 'cut' => 4, 'suricata' => ['lines' => 36, 'reason' => null, 'refused' => 2,
            'refused_by' => 'E: detect-parse: why']],
        'u2' => ['state' => 'pending', 'cut' => 0, 'suricata' => ['lines' => 0, 'reason' => 'no_match']]]])];
    ApiMutableModelControllerBase::$calls = [];
    $grid = (new SettingsController())->searchRuleAction();
    check(ApiMutableModelControllerBase::$calls[0] === ['searchBase', 'rules.rule', ['enabled', 'action', 'source', 'source_not',
        'app', 'description']], 'the Rules grid: the model\'s rules.rule, its columns');
    check(array_map(function ($r) {
        return [$r['uuid'], $r['action_key'], $r['source_key'], $r['state'], $r['cut'], $r['suricata_lines'], $r['suricata_reason'],
            $r['suricata_refused'], $r['suricata_refused_by'], $r['blocks_off'], $r['suricata_due']];
    }, $grid['rows']) === [['u1', 'block', 'opt2', 'active', 4, 36, '', 2, 'E: detect-parse: why', false, false],
        ['u2', 'alert', 'any', 'pending', 0, 0, 'no_match', 0, '', false, false]],
        'the Rules grid: each rule\'s action and source as stored, its state, the connections cut for it, its Suricata lines or ' .
        'why none, and those Suricata\'s own test refused, with what it said');
    Backend::$answers = ['appcontrol rules' => json_encode(['off' => true, 'rules' => ['u1' => ['state' => 'active']]])];
    $grid = (new SettingsController())->searchRuleAction();
    check([$grid['rows'][0]['state'], $grid['rows'][0]['blocks_off']] === ['active', true],
        'the Rules grid: a row says that the self-check has the blocks switched off');
    $due = ['rules' => ['u1' => ['state' => 'active', 'suricata' => ['lines' => 36]]],
        'suricata' => ['lines' => 36, 'due' => true]];
    Backend::$answers = ['appcontrol rules' => json_encode($due)];
    $grid = (new SettingsController())->searchRuleAction();
    check($grid['rows'][0]['suricata_lines'] === 36 && $grid['rows'][0]['suricata_due'] === true,
        'the Rules grid: a row says that the Intrusion Detection has not taken its Suricata lines yet');
    Backend::$answers = [];
    $grid = (new SettingsController())->searchRuleAction();
    check($grid['rows'][0]['state'] === '' && $grid['rows'][0]['cut'] === 0 && $grid['rows'][0]['suricata_reason'] === '',
        'the Rules grid, what the rules do now not to be read: the rules listed all the same, nothing said of them');
    ApiMutableModelControllerBase::$calls = [];
    $settings = new SettingsController();
    $settings->getRuleAction('u1');
    $settings->addRuleAction();
    $settings->setRuleAction('u1');
    $settings->delRuleAction('u1');
    $settings->toggleRuleAction('u1', '0');
    check(ApiMutableModelControllerBase::$calls === [['getBase', 'rule', 'rules.rule', 'u1'], ['addBase', 'rule', 'rules.rule'],
        ['setBase', 'rule', 'rules.rule', 'u1'], ['delBase', 'rules.rule', 'u1'], ['toggleBase', 'rules.rule', 'u1', '0']],
        'the Rules grid\'s calls: get, add, set, del and toggle, each on rules.rule, as the dialog posts it under "rule"');

    /* the source selector */
    \OPNsense\Core\Config::$interfaces = ['wan' => 'WAN', 'lan' => 'LAN', 'opt2' => 'GUEST', 'opt3' => null, 'opt4' => 'R&D <lab>'];
    $escaped = (new SettingsController())->listNetworkSelectOptionsAction()['networks']['items']['opt4'] ?? null;
    check($escaped === 'R&amp;D &lt;lab&gt; network', 'the source selector: an interface\'s description in its label escaped, ' .
        'as OPNsense\'s own selector options are - the selector writes them as markup');
    \OPNsense\Core\Config::$interfaces = ['wan' => 'WAN', 'lan' => 'LAN', 'opt2' => 'GUEST', 'opt3' => null];
    \OPNsense\Firewall\Alias::$given = [['Teachers', 'host'], ['web_ports', 'port'], ['appcontrol_YouTube', 'external'],
        ['Countries', 'geoip'], ['__lan_network', 'internal']];
    $options = (new SettingsController())->listNetworkSelectOptionsAction();
    check($options === [
        'single' => ['label' => 'Single host or Network'],
        'aliases' => ['label' => 'Aliases', 'items' => ['Countries' => 'Countries', 'Teachers' => 'Teachers']],
        'networks' => ['label' => 'Networks', 'items' => ['any' => 'any', 'opt2' => 'GUEST network', 'lan' => 'LAN network',
            'opt3' => 'OPT3 network', 'wan' => 'WAN network']],
    ], 'the source selector: an address by hand; any and each interface\'s network, by its description; the aliases of ' .
        'addresses - not those of ports, OPNsense\'s internal ones, nor this plugin\'s tables of servers; not the firewall itself');

    array_map('unlink', glob($tmp . '/*'));
    rmdir($tmp);
    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
