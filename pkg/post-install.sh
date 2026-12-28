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
# Run by pkg(8) after the files of os-appcontrol are in place, on install and on upgrade alike.
# tools/make-package.sh inlines it into the package manifest. The first blocks and the registration
# are what every OPNsense plugin runs; the chmod lines and syntax checks of install/install.sh are
# not repeated, for the reasons os-netreport's post-install gives. The package ndpi is a dependency
# of this one (PLUGIN_DEPENDS), so pkg has installed it already.

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

install -d -o root -g wheel -m 0750 /var/db/os-appcontrol

if [ -f /usr/local/opnsense/mvc/script/run_migrations.php ]; then
	/usr/local/opnsense/mvc/script/run_migrations.php OPNsense/AppControl
fi

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php install os-appcontrol > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_INSTALL
fi

# The page's place in the menu: the XGS section where os-xgs-npu is installed, Firewall where it is
# not. The menu file is not one of the package's files; place-menu.sh writes it and says which it
# chose.
WHERE=
if [ -x /usr/local/opnsense/scripts/appcontrol/place-menu.sh ]; then
	WHERE=$(/usr/local/opnsense/scripts/appcontrol/place-menu.sh) || WHERE=
fi

# On by default, so the page's Apply is done here: the aliases, the filter so pf
# holds their tables, cron so their Expire runs, the Suricata rules of the Rules tab - the Intrusion
# Detection's rules installed again when they changed - and the classifier, started again on an
# upgrade, so it runs the new code. Off in Settings, it is stopped. -w: configd, restarted above, may need
# longer than its rc script waits for the socket. What came of a call is in what configctl prints, not in
# its exit status. Suricata's rules it has yet to take, the classifier asks for again.
STATE=
if [ -f /usr/local/sbin/configctl ]; then
	/usr/local/sbin/configctl -w 60 appcontrol apply > /dev/null 2>&1 || true
	case $(/usr/local/sbin/configctl filter reload skip_alias 2> /dev/null) in
	OK*)	;;
	*)	echo "The filter reload did not finish: pf may hold the rules of before; Apply in Application Control reloads it again." ;;
	esac
	/usr/local/sbin/configctl cron restart > /dev/null 2>&1 || true
	if /usr/local/sbin/configctl appcontrol suricata 2> /dev/null | grep -qE '"(changed|reload_due)": true'; then
		/usr/local/sbin/configctl appcontrol idsreload > /dev/null 2>&1 || true
	fi
	if /usr/local/bin/python3 /usr/local/opnsense/scripts/appcontrol/tables.py wanted 2> /dev/null | grep -q '"classify": true'; then
		/usr/local/sbin/configctl appcontrol restart > /dev/null 2>&1 || true
		STATE=" (classifying)"
	else
		/usr/local/sbin/configctl appcontrol stop > /dev/null 2>&1 || true
		STATE=" (classifying is off in Settings)"
	fi
fi

case "${WHERE}" in
xgs)	echo "Application Control installed: the page is at XGS > Application Control${STATE}" ;;
own)	echo "Application Control installed: the page is at Firewall > Application Control${STATE}" ;;
*)	echo "Application Control installed${STATE}; its menu file was not written: run /usr/local/opnsense/scripts/appcontrol/place-menu.sh" ;;
esac

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/appcontrol-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-appcontrol-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-appcontrol-selfcheck.pkgsave
# The self-check (selfcheck.py), as after every install or update of the plugin. pkg is still in its
# transaction here, so it is started detached and waits (--wait) until pkg and OPNsense's firmware run have
# ended. install/install.sh runs the same.
if [ -x /usr/local/opnsense/scripts/appcontrol/selfcheck.py ]; then
	/usr/sbin/daemon -f /usr/local/opnsense/scripts/appcontrol/selfcheck.py --after install --wait > /dev/null 2>&1 || true
fi
# selfcheck: end
