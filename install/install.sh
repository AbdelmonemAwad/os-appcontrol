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
# Install the Application Control plugin from a copy of this repository on the firewall:
#   sh install/install.sh
# Safe to run again after an update: settings in config.xml are kept. Classifying is on by default,
# so once this has run the classifier reads the internal interfaces and the category tables fill,
# with nothing set; nothing is blocked.

set -e
HERE=$(cd "$(dirname "$0")/.." && pwd)

# Syntax first, on the tree about to be copied, so nothing with an error is ever copied - as
# os-blocklists found (2026-10-29). The Python is compiled into a directory of its own, removed after,
# not beside the tree's files.
for f in $(find "${HERE}/src" -name '*.php' -o -name '*.inc'); do
    php -l "$f" > /dev/null
done
PYC=$(mktemp -d -t os-appcontrol-check)
trap 'rm -rf "${PYC}"' EXIT
for f in $(find "${HERE}/src" -name '*.py'); do
    PYTHONPYCACHEPREFIX="${PYC}" python3 -m py_compile "$f"
done
rm -rf "${PYC}"
trap - EXIT

# The engine: ndpiReader, from OPNsense's own package ndpi, which installs with nothing else (OPNsense
# 26.7.9). Installed here when it is not there, and marked so: the removal takes it away again only
# when this installed it and no other package needs it. Without it the classifier waits and says so.
install -d -m 0755 /usr/local/share/os-appcontrol
if ! pkg info -e ndpi > /dev/null 2>&1; then
    if pkg install -y ndpi > /dev/null 2>&1; then
        echo "installed by install/install.sh" > /usr/local/share/os-appcontrol/ndpi-installed
    else
        echo "The package ndpi could not be installed (pkg install ndpi): the classifier waits for it."
    fi
fi

# plugin files: src/ maps to /usr/local. copy-files.sh lays each of them down whole or not at all, and
# leaves the release keys this tree holds and no other.
sh "${HERE}/install/copy-files.sh" "${HERE}/src" /usr/local/ os-appcontrol
chmod 644 /usr/local/opnsense/scripts/appcontrol/release-keys/*.pub
chmod 755 /usr/local/opnsense/scripts/appcontrol/*.py /usr/local/opnsense/scripts/appcontrol/aliases.php \
    /usr/local/opnsense/scripts/appcontrol/place-menu.sh /usr/local/etc/rc.d/appcontrol
chmod 644 /usr/local/opnsense/scripts/appcontrol/categories.json \
    /usr/local/opnsense/scripts/appcontrol/i18n/ui/source.json /usr/local/opnsense/scripts/appcontrol/menu/*.xml
chmod 644 /usr/local/etc/inc/plugins.inc.d/appcontrol.inc \
    /usr/local/opnsense/service/conf/actions.d/actions_appcontrol.conf \
    /usr/local/opnsense/service/templates/OPNsense/AppControl/appcontrol.rules

# The page's place in the menu: the XGS section where os-xgs-npu is installed, Firewall where it is
# not. place-menu.sh writes the menu file and says which it chose: "xgs" or "own".
WHERE=$(/usr/local/opnsense/scripts/appcontrol/place-menu.sh)

install -d -o root -g wheel -m 0750 /var/db/os-appcontrol

# reload configd actions, menu and ACL caches
# configd is asked again where another plugin's install was starting it at that moment, which its rc
# script answers with an error
service configd restart > /dev/null || { sleep 2; service configd restart > /dev/null; }
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json

# What the page's Apply does: the aliases made to say what the settings say, the filter reloaded so
# pf holds their tables, cron so their Expire runs, the Suricata rules of the Rules tab written - the
# Intrusion Detection's rules installed again and Suricata told when they changed - then the classifier
# started, or stopped when classifying was turned off before. -w: configd, restarted above, may need longer
# than its rc script waits for the socket. What came of a call is in what configctl prints, not in its exit
# status. Suricata's rules it has yet to take, the classifier asks for again.
configctl -w 60 appcontrol apply > /dev/null 2>&1 || true
case $(configctl filter reload skip_alias 2> /dev/null) in
OK*) ;;
*) echo "The filter reload did not finish: pf may hold the rules of before; Apply in Application Control reloads it again." ;;
esac
configctl cron restart > /dev/null 2>&1 || true
if configctl appcontrol suricata 2> /dev/null | grep -qE '"(changed|reload_due)": true'; then
    configctl appcontrol idsreload > /dev/null 2>&1 || true
fi
if python3 /usr/local/opnsense/scripts/appcontrol/tables.py wanted 2> /dev/null | grep -q '"classify": true'; then
    configctl appcontrol restart > /dev/null 2>&1 || true
    STATE="classifying"
else
    configctl appcontrol stop > /dev/null 2>&1 || true
    STATE="classifying is off in Settings"
fi

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py), as after every install or update of the plugin: its hooks made runnable, and
# the check started detached, waiting for an install or update still going on to end - nothing it says, and
# nothing it does, can stop the install. A part whose assumption broke is switched off, one that was off and
# holds again switched back on.
chmod 755 /usr/local/opnsense/scripts/appcontrol/selfcheck.py /usr/local/opnsense/scripts/appcontrol/selfcheck_probe.php \
    /usr/local/etc/rc.syshook.d/start/50-appcontrol-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-appcontrol-selfcheck
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/appcontrol-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-appcontrol-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-appcontrol-selfcheck.pkgsave
/usr/sbin/daemon -f /usr/local/opnsense/scripts/appcontrol/selfcheck.py --after install --wait > /dev/null 2>&1 || true
# selfcheck: end

# What this install is, for the self-update: the commit, from a git checkout, or from the
# .source-commit stamp that an xgs-image-builder image or the self-update leaves in the tree.
# Without either it is recorded as unknown, and the self-update takes the latest release once.
REV=; RDATE=; RSRC=unknown
if [ -e "${HERE}/.git" ] && REV=$(git -C "${HERE}" rev-parse HEAD 2>/dev/null); then
    RDATE=$(git -C "${HERE}" log -1 --format=%cI 2>/dev/null); RSRC=git
elif [ -s "${HERE}/.source-commit" ]; then
    read -r REV RDATE _ < "${HERE}/.source-commit"; RSRC=stamp
else
    REV=
fi
case ${REV} in *[!0-9a-f]*) REV=; RDATE=; RSRC=unknown ;; esac
printf '{"commit": "%s", "date": "%s", "source": "%s", "installed_at": %s}\n' \
    "${REV}" "${RDATE}" "${RSRC}" "$(date +%s)" > /usr/local/share/os-appcontrol/installed.json

if [ "${WHERE}" = xgs ]; then
    echo "Application Control installed: XGS > Application Control (${STATE})"
else
    echo "Application Control installed: Firewall > Application Control (${STATE})"
fi
