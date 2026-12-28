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
 */

namespace OPNsense\AppControl\Api;

use OPNsense\AppControl\AppControl;
use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    /* what pf said of the rules the last filter reload gave it: OPNsense takes it away once pf took them */
    private const REFUSED = '/tmp/rules.debug.error';

    private function json($action, $params = null)
    {
        $backend = new Backend();
        $text = $params === null ? $backend->configdRun('appcontrol ' . $action) :
            $backend->configdpRun('appcontrol ' . $action, $params);
        $result = json_decode((string)$text, true);
        return is_array($result) ? $result : ['error' => gettext('No answer could be read.')];
    }

    public function statusAction()
    {
        return $this->json('status');
    }

    /**
     * the Rules tab: what each rule does now, and the Intrusion Detection's state (status.py rules)
     */
    public function rulesAction()
    {
        return $this->json('rules');
    }

    /**
     * the Applications tab's grid: each application nDPI named since the classifier started, and each
     * one chosen in Settings, with its category and its table; and, for one blocked, the connections cut
     * and the packets its block rule stopped
     */
    public function searchAppsAction()
    {
        $rows = [];
        $status = $this->json('status');
        /* the blocks switched off by the self-check: a row blocked by choice is not blocked meanwhile */
        $off = !empty($status['blocking']['off']);
        foreach (($status['apps'] ?? []) as $app) {
            if (!is_array($app)) {
                continue;
            }
            $rows[] = [
                'name' => (string)($app['name'] ?? ''),
                'category' => (string)($app['category'] ?? ''),
                'protocols' => implode(', ', array_map('strval', (array)($app['protocols'] ?? []))),
                'named' => (int)($app['named'] ?? 0),
                'guessed' => (int)($app['guessed'] ?? 0),
                'last' => isset($app['last']) ? (int)$app['last'] : null,
                'table' => (string)($app['table'] ?? ''),
                'chosen' => !empty($app['chosen']),
                'entries' => isset($app['entries']) ? (int)$app['entries'] : null,
                'blocked' => !empty($app['blocked']),
                'blocks_off' => $off,
                'block_pending' => !empty($app['block_pending']),
                'ruled' => !empty($app['ruled']),
                'rules' => (int)($app['rules'] ?? 0),
                'cut' => (int)($app['cut'] ?? 0),
                'packets' => isset($app['packets']) ? (int)$app['packets'] : null,
            ];
        }
        return $this->searchRecordsetBase($rows, ['name', 'category', 'protocols', 'table'], 'name');
    }

    /**
     * the category tables: one alias each, and the addresses pf holds in it
     */
    public function searchCategoriesAction()
    {
        $rows = [];
        foreach (($this->json('status')['categories'] ?? []) as $category) {
            if (!is_array($category)) {
                continue;
            }
            $rows[] = [
                'table' => (string)($category['table'] ?? ''),
                'name' => (string)($category['name'] ?? ''),
                'entries' => isset($category['entries']) ? (int)$category['entries'] : null,
            ];
        }
        return $this->searchRecordsetBase($rows, ['table', 'name'], 'name');
    }

    /**
     * the Unknown tab's grid: the connections nDPI did not name, by server, latest first
     */
    public function searchUnknownAction()
    {
        $rows = [];
        foreach (($this->json('unknown')['rows'] ?? []) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $rows[] = [
                'id' => (string)($row['id'] ?? ''),
                'kind' => (string)($row['kind'] ?? ''),
                'name' => (string)($row['name'] ?? ''),
                'proto' => (int)($row['proto'] ?? 0),
                'server' => (string)($row['server'] ?? ''),
                'port' => (int)($row['port'] ?? 0),
                'server_name' => (string)($row['server_name'] ?? ''),
                'ja4' => (string)($row['ja4'] ?? ''),
                'connections' => (int)($row['connections'] ?? 0),
                'last' => isset($row['last']) ? (int)$row['last'] : null,
                'interfaces' => implode(', ', array_map('strval', (array)($row['interfaces'] ?? []))),
            ];
        }
        return $this->searchRecordsetBase($rows, ['name', 'server', 'server_name', 'ja4']);
    }

    /**
     * whether a connection in hardware keeps the gateway of its rule, for the line under the grid of the
     * rules with a gateway: gateways.py asked for the hardware alone, sysctl, not config.xml or pf's rules
     */
    public function gatewaysAction()
    {
        return $this->json('gateways', ['hardware']);
    }

    /**
     * the grid of the rules with a gateway that name this plugin's tables, in pf's order: each with
     * the tables it names, its gateway, what pf holds of it and what keeps it from sending by its
     * gateway; the link to it on its own page
     */
    public function searchGatewaysAction()
    {
        $states = ['in_force', 'no_route', 'not_loaded', 'unknown', 'off', 'not_pass', 'family', 'table_off', 'older'];
        $problems = ['side', 'gateway_off', 'one_family', 'shadowed'];
        $rows = [];
        foreach (($this->json('gateways')['rules'] ?? []) as $rule) {
            if (!is_array($rule)) {
                continue;
            }
            $tables = [];
            foreach ((array)($rule['tables'] ?? []) as $table) {
                if (is_array($table)) {
                    $tables[] = [
                        'name' => (string)($table['name'] ?? ''),
                        'side' => ($table['side'] ?? '') === 'destination' ? 'destination' : 'source',
                        'inverted' => !empty($table['inverted']),
                        'enabled' => !empty($table['enabled']),
                    ];
                }
            }
            $id = (string)($rule['id'] ?? '');
            $new = ($rule['store'] ?? '') === 'rules';
            $rows[] = [
                'order' => count($rows),
                'id' => $id,
                'store' => $new ? 'rules' : 'filter',
                'description' => (string)($rule['description'] ?? ''),
                /* its interfaces as OPNsense's pages name them, else their keys */
                'interfaces' => implode(', ', array_map('strval', (array)($rule['interface_names'] ?? $rule['interfaces'] ?? []))),
                'family' => (string)($rule['family'] ?? ''),
                'gateway' => (string)($rule['gateway'] ?? ''),
                'gateway_kind' => ($rule['gateway_kind'] ?? '') === 'group' ? 'group' : '',
                'tables' => $tables,
                'names' => implode(', ', array_column($tables, 'name')),
                'state' => in_array($rule['state'] ?? '', $states, true) ? $rule['state'] : 'unknown',
                'problems' => array_values(array_intersect($problems, (array)($rule['problems'] ?? []))),
                'states' => isset($rule['states']) ? (int)$rule['states'] : null,
                'packets' => isset($rule['packets']) ? (int)$rule['packets'] : null,
                'bytes' => isset($rule['bytes']) ? (int)$rule['bytes'] : null,
                /* the rule on its own page: Firewall: Rules by its uuid, an older one on the migration page */
                'href' => $new && preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i', $id) ?
                    '/ui/firewall/filter#' . $id : '/ui/firewall/migration',
                /* the earlier pass rule that takes its connections first: its description, linked by its uuid alone */
                'shadowed_by' => $this->earlierRule($rule['shadowed_by'] ?? null),
            ];
        }
        return $this->searchRecordsetBase($rows, ['description', 'interfaces', 'gateway', 'names'], 'order');
    }

    /**
     * the earlier rule gateways.py says takes a rule's connections first, for the grid: its description and its
     * link - Firewall: Rules by a uuid alone - or null when there is none or it is not one of Firewall: Rules
     */
    private function earlierRule($earlier)
    {
        $id = is_array($earlier) ? (string)($earlier['id'] ?? '') : '';
        if (!preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i', $id)) {
            return null;
        }
        return ['description' => (string)($earlier['description'] ?? ''), 'href' => '/ui/firewall/filter#' . $id];
    }

    /**
     * the settings just saved put into the firewall: the aliases made to say what they say (aliases.php,
     * which reads the installed nDPI again first), the filter reloaded so pf holds their tables and the
     * block rules of the applications blocked - for every device, or from a rule's source - cron so their
     * Expire runs, the tables of aliases gone taken out of pf; the Suricata rules of the Rules tab written
     * (suricata_rules.py) and, when they changed, the Intrusion Detection's rules installed again and
     * Suricata told (ids reload); then the classifier has its settings read again - started if it is not
     * running - or is stopped, when classifying is off; and what was dropped in hardware for an
     * application no longer blocked is handed back. Read again and not restarted: it keeps what it
     * remembers, so an application blocked now has the connections it named as it cut at once. When the
     * aliases could not be written nothing more is done, except that classifying turned off stops the
     * classifier and takes the Suricata rules away all the same: off means it does not act. A filter
     * reload that did not load is said among the errors; every other step is done all the same.
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $result = json_decode((string)$backend->configdRun('appcontrol apply'), true);
        if (!is_array($result) || ($result['status'] ?? '') !== 'ok') {
            $result = is_array($result) ? $result : ['status' => 'failed', 'errors' => [gettext('No answer could be read.')]];
            if (!$this->classifying()) {
                $backend->configdRun('appcontrol stop');
                $result['classify'] = false;
                $result['suricata'] = $this->suricata($backend);
            }
            return $result;
        }
        $unloaded = $this->reloadFilter($backend);
        if ($unloaded !== '') {
            $result['status'] = 'failed';
            $result['errors'] = array_merge((array)($result['errors'] ?? []), [$unloaded]);
        }
        $backend->configdRun('cron restart');
        $result['gone_tables'] = json_decode((string)$backend->configdRun('appcontrol flush'), true);
        $result['suricata'] = $this->suricata($backend);
        $on = $this->classifying();
        $backend->configdRun($on ? 'appcontrol reload' : 'appcontrol stop');
        $result['classify'] = $on;
        $result['released'] = json_decode((string)$backend->configdRun('appcontrol release'), true);
        return $result;
    }

    /**
     * The filter reloaded, so the rules of the aliases just made are pf's: '' where pf took them, else what to
     * say. configd answers "OK", or "Error" and the status of the script it ran, and nothing where it is away
     * or the reload took over two minutes. "OK" is the answer too where pf refused the rules: OPNsense then
     * loads those before them again and leaves REFUSED where it is (filter.inc). One from before this reload
     * says nothing of it - with the firewall disabled none is written - nor does an empty one, that of another
     * reload just begun. /tmp/rules.error is not asked: OPNsense writes it of an alias of ports by URL too.
     */
    private function reloadFilter(Backend $backend)
    {
        $began = time();
        $answer = trim((string)$backend->configdRun('filter reload skip_alias'));
        if (strpos($answer, 'OK') !== 0) {
            return trim(gettext('Filter reload did not finish.') . ' ' . $answer);
        }
        clearstatcache();
        if (is_file(self::REFUSED) && filesize(self::REFUSED) > 0 && filemtime(self::REFUSED) >= $began) {
            return gettext('Filter reload did not finish.') . ' (' . gettext('last rule set refused by pf') . ')';
        }
        return '';
    }

    /**
     * the Suricata rules of the Rules tab written as the settings say, and - when the file changed, or the
     * Intrusion Detection has not taken an earlier change yet - the Intrusion Detection's rules installed again
     * and Suricata told to read them (suricata_rules.py reload: OPNsense's own ids reload, installRules.py, then
     * its signal); suricata_rules.py's answer, with what the reload could not do among its errors. A reload that
     * takes longer than the two minutes configd's answer is waited for goes on, and is no error: the script keeps
     * what comes of it, and the classifier does again one that failed.
     */
    private function suricata($backend)
    {
        $answer = json_decode((string)$backend->configdRun('appcontrol suricata'), true);
        if (!is_array($answer)) {
            return ['status' => 'failed', 'changed' => false, 'errors' => [gettext('No answer could be read.')]];
        }
        if (!empty($answer['changed']) || !empty($answer['reload_due'])) {
            $began = hrtime(true);
            $told = json_decode((string)$backend->configdRun('appcontrol idsreload'), true);
            $seconds = (hrtime(true) - $began) / 1e9;
            $errors = is_array($told) ? (array)($told['errors'] ?? []) :
                ($seconds < 110 ? [gettext('No answer could be read.')] : []);
            $answer['errors'] = array_merge((array)($answer['errors'] ?? []), $errors);
        }
        return $answer;
    }

    /**
     * whether classifying is on in the settings just saved
     */
    private function classifying()
    {
        return (string)(new AppControl())->general->classify === '1';
    }
}
