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

# The Suricata rules of the Rules tab, should pre-deinstall not have taken them out: no file of the package's. Its
# installed copy in opnsense.rules/ too - pre-deinstall's reload failed, configd busy: the reload asked again.
if [ -f /usr/local/etc/suricata/rules/appcontrol.rules ] || [ -f /usr/local/etc/suricata/opnsense.rules/appcontrol.rules ]; then
	rm -f /usr/local/etc/suricata/rules/appcontrol.rules /usr/local/etc/suricata/rules/appcontrol.rules.new \
		/usr/local/etc/suricata/rules/.appcontrol.rules.*.new
	[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl ids reload > /dev/null 2>&1 || true
fi

[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl filter reload skip_alias > /dev/null 2>&1 || true
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl cron restart > /dev/null 2>&1 || true

# The tables of the plugin's aliases that are gone, taken out of pf: a table outlives its alias and goes on holding
# the addresses (os-blocklists, 2026-10-29). One whose alias is still in Firewall: Aliases - switched off, as
# something names it - is OPNsense's to keep. One a rule still holds is taken out too: pf keeps a rule the reload
# replaced while a connection it made is open; a kill empties the table at once, and pf drops it when it frees the
# rule (install/uninstall.sh says when it was seen).
/sbin/pfctl -v -s Tables 2> /dev/null | awk '$2 ~ /^appcontrol_/ { print $2 }' |
while read -r table; do
	grep -q "<name>${table}</name>" /conf/config.xml 2> /dev/null && continue
	/sbin/pfctl -t "${table}" -T kill > /dev/null 2>&1 || true
done

echo "Application Control removed; its settings stay in config.xml"
