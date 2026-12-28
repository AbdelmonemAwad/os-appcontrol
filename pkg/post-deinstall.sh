#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-appcontrol (https://github.com/AbdelmonemAwad/os-appcontrol). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
# Run by pkg(8) after the files of os-appcontrol have been removed; not during an upgrade. The
# classifier was stopped and the aliases taken out in pre-deinstall, while the files that do it were
# there. Kept: the settings in config.xml, and the package ndpi, which pkg autoremove takes once
# nothing needs it.

# A release installed over this package brought files pkg does not know of, a hook or a line in cron among
# them. install/copy-files.sh keeps the list of what it laid down: what pkg left of it goes too.
if [ -f /usr/local/share/os-appcontrol/files ]; then
	while IFS= read -r FILE; do
		rm -f "/usr/local/${FILE}" "/usr/local/${FILE}.pkgsave"
	done < /usr/local/share/os-appcontrol/files
fi

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php remove os-appcontrol > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_DEINSTALL
fi

# The menu file place-menu.sh wrote is not one of the package's files, so pkg left it, and the
# model's directory with it. The menu is cached by PHP in /var/lib/php/tmp on 26.7, in /tmp before.
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/AppControl/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/AppControl/Menu /usr/local/opnsense/mvc/app/models/OPNsense/AppControl 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /tmp/opnsense_menu_cache.xml

# Nor what Python compiles beside a script it imports, which would keep the scripts' directory, nor
# what the classifier kept - its tmpfs taken down first, if it is still there - nor its pidfiles if it
# had to be killed; the plugin's directories go once empty.
/sbin/umount -f /var/db/os-appcontrol/work 2> /dev/null || true
rm -rf /usr/local/opnsense/scripts/appcontrol/__pycache__ /var/db/os-appcontrol
rm -f /var/run/appcontrol.pid /var/run/appcontrol.daemon.pid
for d in /usr/local/opnsense/scripts/appcontrol /usr/local/opnsense/mvc/app/library/OPNsense/AppControl \
    /usr/local/opnsense/service/templates/OPNsense/AppControl; do
	[ -d "${d}" ] && find "${d}" -depth -type d -empty -delete 2> /dev/null
done

# And what the self-update keeps, which it writes outside pkg: its lock from the first check on, and what it
# installed where it took a release over this package. Left there, os-xgs-npu takes the plugin for one whose
# install failed, and installs it again with its next update.
rm -rf /usr/local/share/os-appcontrol

# The Suricata rules of the Rules tab, should pre-deinstall not have taken them out: no file of the package's. Its
# installed copy in opnsense.rules/ too - pre-deinstall's reload failed, configd busy: the reload asked again.
# -w: configd, restarted above, may need longer than its rc script waits for the socket.
if [ -f /usr/local/etc/suricata/rules/appcontrol.rules ] || [ -f /usr/local/etc/suricata/opnsense.rules/appcontrol.rules ]; then
	rm -f /usr/local/etc/suricata/rules/appcontrol.rules /usr/local/etc/suricata/rules/appcontrol.rules.new \
		/usr/local/etc/suricata/rules/.appcontrol.rules.*.new
	[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl -w 60 ids reload > /dev/null 2>&1 || true
fi

# The labels OPNsense gave the plugin's rules when it last wrote its rules, and the time before - where pf
# refused the last, it holds those - by which pf's own list tells them from the owner's.
RULES=$(sed -n 's/.* label "\([^"]*\)".* # Application Control: block .*/\1/p' /tmp/rules.debug /tmp/rules.debug.old 2> /dev/null)
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl -w 60 filter reload skip_alias > /dev/null 2>&1 || true
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl cron restart > /dev/null 2>&1 || true

# The tables of the plugin's aliases that are gone, taken out of pf: a table outlives its alias and goes on holding
# the addresses (os-blocklists, 2026-10-29). One whose alias is still in Firewall: Aliases - switched off, as
# something names it - is OPNsense's to keep. One a rule still holds is taken out too: pf keeps a rule the reload
# replaced while a connection it made is open; a kill empties the table at once, and pf drops it when it frees the
# rule (install/uninstall.sh says when it was seen).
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

# None of the plugin's rules is left in pf when that reload loaded, nor in the Intrusion Detection when its own
# did. When the filter's did not, OPNsense loads the rule set before it again (filter.inc), the plugin's rules
# with it. What is left is said, in place of a removal that is whole.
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
[ -n "${STILL}" ] || echo "Application Control removed; its settings stay in config.xml"
