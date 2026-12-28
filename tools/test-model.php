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
 * The model's own checks of a rule of the Rules tab (models/OPNsense/AppControl/AppControl.php, and
 * library/OPNsense/AppControl/Rules.php that it asks), with stand-ins for OPNsense's BaseModel - whose own
 * validation gives nothing here - its messages, and config.xml's interfaces. No OPNsense needed.
 *
 * What is checked: a source any, an interface's network, an alias, an address, several of them, or one
 * inverted, taken; any with others, an inverted source of more than one item or of any, the firewall itself,
 * an address of one of its interfaces - by its name, or written by hand as config.xml gives it one, a virtual
 * IP's among them - and a table of this plugin's, refused - each on the field it is about, the rule's own
 * reference; only the rules changed, unless the whole model is validated. And the fields that offer nDPI's
 * applications (FieldTypes/ApplicationField.php, on a stand-in for OPNsense's JsonKeyValueStoreField): one
 * saved stays an option where nDPI's list could not be read or does not hold it.
 *
 *   php tools/test-model.php
 */

namespace OPNsense\Base\Messages {
    class Message
    {
        public $text;
        public $field;

        public function __construct($text, $field)
        {
            $this->text = $text;
            $this->field = $field;
        }
    }
}

namespace OPNsense\Base {
    class Messages
    {
        public $all = [];

        public function appendMessage($message)
        {
            $this->all[] = [$message->field, $message->text];
        }
    }

    class BaseModel
    {
        public $rules;

        public function performValidation($validateFullModel = false)
        {
            return new Messages();
        }
    }
}

namespace OPNsense\Base\FieldTypes {
    /* OPNsense's JsonKeyValueStoreField, as far as ApplicationField uses it: the options of configd's answer, none
       where there was no answer or an empty one */
    class JsonKeyValueStoreField
    {
        public static $answer = '';
        protected $internalOptionList = [];
        protected $internalValue = '';

        protected function actionPostLoadingEvent()
        {
            $data = json_decode(self::$answer, true);
            if ($data != null) {
                $this->internalOptionList = $data;
            }
        }

        public function loaded($value, $answer)
        {
            self::$answer = $answer;
            $this->internalValue = $value;
            $this->actionPostLoadingEvent();
            return $this->internalOptionList;
        }
    }
}

namespace OPNsense\Core {
    class Config
    {
        public static function getInstance()
        {
            return new self();
        }

        /* config.xml's interfaces - the WAN's address from upstream, the LAN's written there, IPv6 by tracking, the
           guests' IPv6 written - and a virtual IP on the LAN */
        public function object()
        {
            return (object)['interfaces' => new class {
                public function children()
                {
                    return ['wan' => (object)['ipaddr' => 'dhcp'], 'lan' => (object)['ipaddr' => '192.168.1.1',
                        'ipaddrv6' => 'track6'], 'opt2' => (object)['ipaddrv6' => '2001:db8:2::1']];
                }
            }, 'virtualip' => (object)['vip' => [(object)['subnet' => '192.168.1.3'], (object)['subnet' => '']]]];
        }
    }
}

namespace {
    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    require dirname(__DIR__) . '/src/opnsense/mvc/app/library/OPNsense/AppControl/Rules.php';
    require dirname(__DIR__) . '/src/opnsense/mvc/app/models/OPNsense/AppControl/AppControl.php';
    require dirname(__DIR__) . '/src/opnsense/mvc/app/models/OPNsense/AppControl/FieldTypes/ApplicationField.php';

    use OPNsense\AppControl\AppControl;
    use OPNsense\AppControl\FieldTypes\ApplicationField;
    use OPNsense\AppControl\Rules;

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

    $interfaces = ['wan' => true, 'lan' => true, 'opt2' => true];
    $taken = ['any', 'opt2', 'Teachers', '192.0.2.5', '2001:db8::/48', 'lan,opt2,Teachers'];
    check(array_map(function ($s) use ($interfaces) {
        return Rules::sourceProblems($s, false, $interfaces);
    }, $taken) === array_fill(0, count($taken), []) && Rules::sourceProblems('Teachers', true, $interfaces) === [],
        'a source taken: any, an interface\'s network, an alias, an address, a network, several at once; one alias inverted');
    check(Rules::sourceProblems('any,lan', false, $interfaces) === [['source', 'Any can not be combined with other aliases']],
        'any with others: refused, as OPNsense\'s own rules refuse it');
    check(Rules::sourceProblems('lan,opt2', true, $interfaces) === [['source_not',
        'Inverting sources is only allowed for single targets to avoid mis-interpretations']],
        'an inverted source of more than one item: refused, on Invert source, as OPNsense\'s own rules refuse it');
    check(Rules::sourceProblems('any', true, $interfaces) === [['source_not',
        'Inverted, any is no device: choose the devices to leave out.']], 'any inverted - no device: refused');
    check(Rules::sourceProblems('(self),lanip,opt9ip,appcontrol_YouTube', false, $interfaces) === [
        ['source', '(self) is the firewall itself, not a device connecting through it.'],
        ['source', 'lanip is the firewall itself, not a device connecting through it.'],
        ['source', 'appcontrol_YouTube is a table of this plugin\'s: it holds servers, not devices.']],
        'the firewall itself, an address of one of its interfaces, a table of this plugin\'s: refused; a name ending in ip ' .
        'that is no interface\'s address left to OPNsense\'s own check');

    $own = Rules::ownAddresses(\OPNsense\Core\Config::getInstance()->object());
    check($own === ['192.168.1.1', '2001:db8:2::1', '192.168.1.3'],
        'the addresses config.xml gives the firewall: its interfaces\' written there - not dhcp nor track6 - and its virtual IPs\'');
    check(array_map(function ($s) use ($interfaces, $own) {
        return Rules::sourceProblems($s, false, $interfaces, $own);
    }, ['192.168.1.1', '192.168.1.1/32', '192.168.1.3', '2001:db8:2::1/128', '192.168.1.0/24', '192.168.1.10',
        '2001:db8:2::/64']) === [
        [['source', '192.168.1.1 is the firewall itself, not a device connecting through it.']],
        [['source', '192.168.1.1/32 is the firewall itself, not a device connecting through it.']],
        [['source', '192.168.1.3 is the firewall itself, not a device connecting through it.']],
        [['source', '2001:db8:2::1/128 is the firewall itself, not a device connecting through it.']], [], [], []],
        'an address of the firewall\'s own written by hand - an interface\'s, a virtual IP\'s, alone or as a network of one: ' .
        'refused as the firewall itself; a network holding one, and another address, taken');

    function item($uuid, $source, $inverted, $changed)
    {
        return new class ($uuid, $source, $inverted, $changed) {
            public $source;
            public $source_not;
            private $changed;

            public function __construct($uuid, $source, $inverted, $changed)
            {
                $this->source = new class ($source, 'rules.rule.' . $uuid . '.source') {
                    public $__reference;
                    private $value;

                    public function __construct($value, $reference)
                    {
                        $this->value = $value;
                        $this->__reference = $reference;
                    }

                    public function __toString()
                    {
                        return $this->value;
                    }
                };
                $this->source_not = new class ($inverted ? '1' : '0', 'rules.rule.' . $uuid . '.source_not') {
                    public $__reference;
                    private $value;

                    public function __construct($value, $reference)
                    {
                        $this->value = $value;
                        $this->__reference = $reference;
                    }

                    public function __toString()
                    {
                        return $this->value;
                    }
                };
                $this->changed = $changed;
            }

            public function isFieldChanged()
            {
                return $this->changed;
            }
        };
    }

    $model = new AppControl();
    $model->rules = (object)['rule' => new class {
        public function iterateItems()
        {
            yield 'r1' => item('r1', '(self)', false, true);
            yield 'r2' => item('r2', 'lan,opt2', true, true);
            yield 'r3' => item('r3', 'opt2', false, true);
            yield 'r4' => item('r4', 'any,lan', false, false);
            yield 'r5' => item('r5', '192.168.1.3', false, true);
        }
    }];
    check($model->performValidation()->all === [
        ['rules.rule.r1.source', '(self) is the firewall itself, not a device connecting through it.'],
        ['rules.rule.r2.source_not', 'Inverting sources is only allowed for single targets to avoid mis-interpretations'],
        ['rules.rule.r5.source', '192.168.1.3 is the firewall itself, not a device connecting through it.']],
        'the model: each refusal on its rule\'s own field - a virtual IP of config.xml\'s written by hand among them; a rule ' .
        'unchanged not looked at');
    check(count($model->performValidation(true)->all) === 4, 'the whole model validated: the unchanged rule looked at too');

    /* the applications offered: nDPI's list, and what is saved whatever became of that list */
    $offered = fn($saved, $answer) => (new ApplicationField())->loaded($saved, $answer);
    $known = ['DNS' => 'DNS', 'YouTube' => 'YouTube (video)'];
    $list = json_encode($known);
    check($offered('YouTube', $list) === $known && $offered('', $list) === $known && $offered('', '') === [],
        'the applications offered: those of nDPI\'s list, as it has them, nothing beside them');
    $kept = ['Facebook' => 'Facebook', 'YouTube' => 'YouTube'];
    check($offered('Facebook,YouTube', '') === $kept && $offered('Facebook,YouTube', '{}') === $kept,
        'nDPI\'s list not there, configd giving no answer or an empty one: what is saved offered still, so the ' .
        'page\'s next Apply does not take it away');
    check($offered('Facebook,YouTube', $list) === $known + ['Facebook' => 'Facebook'],
        'an application saved that a later nDPI names otherwise: offered still, beside that nDPI\'s own');
    $model = file_get_contents(dirname(__DIR__) . '/src/opnsense/mvc/app/models/OPNsense/AppControl/AppControl.xml');
    preg_match_all('/<(\w+) type="' . preg_quote(ApplicationField::class) . '">/', $model, $fields);
    check($fields[1] === ['apps', 'blocked', 'app'] && strpos($model, '"JsonKeyValueStoreField"') === false,
        'Application tables, Blocked applications and a rule\'s application: each such a field, none read otherwise');

    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
