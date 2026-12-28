#!/bin/sh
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
# Remove the Application Control plugin: the classifier stopped, its aliases taken out of
# Firewall: Aliases - switched off instead where a rule or a setting still names one - so its block
# rules go at the filter reload, what it dropped in hardware handed back, its Suricata rules taken out
# of the Intrusion Detection's, its files, its state in /var/db/os-appcontrol, and the addresses its
# tables held. Kept: the settings in config.xml, and the package ndpi unless install/install.sh
# installed it and no other package needs it.

# the classifier and its aliases first, while the files that stop and remove them are there
/usr/local/etc/rc.d/appcontrol onestop > /dev/null 2>&1 || true
# a classifier the rc script did not find - daemon(8) first, which would start it again - and what it
# started; the brackets keep the patterns from matching a shell that carries this text
/bin/pkill -f 'daemon: [a]ppcontrol\[' 2> /dev/null || true
/bin/pkill -f '/usr/local/opnsense/scripts/[a]ppcontrol/' 2> /dev/null || true
configctl appcontrol remove > /dev/null 2>&1 || true
# with no alias of the plugin's switched on, no application is blocked: every connection a cut dropped on
# the coprocessor is handed back to the host (os-xgs-npu's hwdrop.py; nothing to do without it)
configctl appcontrol release > /dev/null 2>&1 || true
# the Suricata rules of the Rules tab taken out of the Intrusion Detection's local rules; its rules
# installed again without them, and Suricata told when it runs (ids reload)
# installed, the file is in opnsense.rules/ too: with it alone there - a reload that failed before, configd busy -
# the reload is asked for all the same, which takes it out
if [ -f /usr/local/etc/suricata/rules/appcontrol.rules ] || [ -f /usr/local/etc/suricata/opnsense.rules/appcontrol.rules ]; then
    rm -f /usr/local/etc/suricata/rules/appcontrol.rules /usr/local/etc/suricata/rules/appcontrol.rules.new \
        /usr/local/etc/suricata/rules/.appcontrol.rules.*.new
    configctl ids reload > /dev/null 2>&1 || true
fi

NDPI=
[ -f /usr/local/share/os-appcontrol/ndpi-installed ] && NDPI=ours

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py): a run still going stopped, and its hooks, its hourly look and its line in
# OPNsense's status removed by their own names. The bracket keeps the pattern from matching a shell that
# carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[a]ppcontrol/selfcheck' 2> /dev/null || true
rm -f /usr/local/etc/rc.syshook.d/start/50-appcontrol-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-appcontrol-selfcheck \
    /usr/local/etc/cron.d/appcontrol-selfcheck \
    /usr/local/opnsense/mvc/app/library/OPNsense/System/Status/AppControlSelfCheckStatus.php
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/appcontrol-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-appcontrol-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-appcontrol-selfcheck.pkgsave
# selfcheck: end

# the hook and the rc script, then everything else src/ lays down
rm -f /usr/local/etc/inc/plugins.inc.d/appcontrol.inc
rm -f /usr/local/etc/rc.d/appcontrol
rm -rf /usr/local/share/os-appcontrol
rm -f /usr/local/opnsense/service/conf/actions.d/actions_appcontrol.conf
rm -rf /usr/local/opnsense/service/templates/OPNsense/AppControl
rm -rf /usr/local/opnsense/scripts/appcontrol
# the menu file place-menu.sh wrote, which is not one of src/'s files
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/AppControl/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/AppControl/Menu 2>/dev/null || true
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/AppControl
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/AppControl
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/AppControl
rm -rf /usr/local/opnsense/mvc/app/library/OPNsense/AppControl
# what the classifier kept, and its pidfiles if it had to be killed; the tmpfs of its window files
# first, should the rc script not have taken it down
/sbin/umount -f /var/db/os-appcontrol/work 2> /dev/null || true
rm -rf /var/db/os-appcontrol
rm -f /var/run/appcontrol.pid /var/run/appcontrol.daemon.pid
service configd restart > /dev/null
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
# The Intrusion Detection's copy of the Suricata rules still there: the reload above failed, and is asked for
# once more. -w: configd, restarted above, may need longer than its rc script waits for the socket.
if [ -f /usr/local/etc/suricata/opnsense.rules/appcontrol.rules ]; then
    configctl -w 60 ids reload > /dev/null 2>&1 || true
fi
# The labels OPNsense gave the plugin's rules when it last wrote its rules, and the time before - where pf
# refused the last, it holds those - by which pf's own list tells them from the owner's.
RULES=$(sed -n 's/.* label "\([^"]*\)".* # Application Control: block .*/\1/p' /tmp/rules.debug /tmp/rules.debug.old 2> /dev/null)
configctl -w 60 filter reload skip_alias > /dev/null 2>&1 || true
configctl cron restart > /dev/null 2>&1 || true
# The tables of the plugin's aliases that are gone, taken out of pf: a table outlives its alias and goes on holding the
# addresses (os-blocklists, 2026-10-29). One whose alias is still in Firewall: Aliases - switched off, as something
# names it - is OPNsense's to keep. One a rule still holds is taken out too. pf keeps a rule the reload replaced while
# a connection the rule made is open, and frees it some seconds after the last one ends: on the second XGS 3300
# (2026-11-29) a gateway rule taken out a minute before held appcontrol_Zoom, with its address, past the 30 seconds
# this removal used to wait for it. A kill empties such a table at once and takes it out of pfctl -s Tables, and pf
# drops it when it frees the rule (FreeBSD 15.1, 2026-11-29).
# config.xml says which aliases are still there, once it is whole: a save empties the file and writes it
# again (OPNsense's Config::save()), and an alias is not gone because the file is empty. It is given 5
# seconds to have its end; without one every table stays.
for second in 0 1 2 3 4 5; do
    [ ${second} -eq 0 ] || sleep 1
    NAMED=$(awk '/<name>appcontrol_/ { print } /<\/opnsense>/ { whole = 1 } END { exit !whole }' \
        /conf/config.xml 2> /dev/null) && WHOLE=yes && break
    WHOLE=
done
[ -z "${WHOLE}" ] || /sbin/pfctl -v -s Tables 2> /dev/null | awk '$2 ~ /^appcontrol_/ { print $2 }' |
while read -r table; do
    case ${NAMED} in *"<name>${table}</name>"*) continue ;; esac
    /sbin/pfctl -t "${table}" -T kill > /dev/null 2>&1 || true
done

if [ "${NDPI}" = ours ]; then
    if [ -z "$(pkg query '%rn' ndpi 2> /dev/null)" ]; then
        pkg delete -y ndpi > /dev/null 2>&1 && echo "The package ndpi, which install/install.sh installed, removed."
    else
        echo "The package ndpi stays: another package needs it."
    fi
fi
# None of the plugin's rules is left in pf when that reload loaded, nor in the Intrusion Detection when its own
# did. When the filter's did not, OPNsense loads the rule set before it again (filter.inc), the plugin's rules
# with it. What is left is said, and the exit is 1.
LEFT=0
[ -n "${RULES}" ] && LEFT=$(/sbin/pfctl -s rules 2> /dev/null | grep -cF -e "${RULES}")
STILL=
if [ "${LEFT:-0}" -gt 0 ]; then
    STILL=yes
    echo "Application Control removed, but pf still holds ${LEFT} of its rules: the filter reload did not load (where pf refused it, /tmp/rules.error says why); they go at the next reload that does"
fi
if [ -f /usr/local/etc/suricata/opnsense.rules/appcontrol.rules ]; then
    STILL=yes
    echo "Application Control removed, but the Intrusion Detection still has its Suricata rules: its reload did not finish; Apply in Services: Intrusion Detection: Administration takes them out"
fi
[ -z "${STILL}" ] || exit 1
echo "Application Control removed; its settings stay in config.xml"
