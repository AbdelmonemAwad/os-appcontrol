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
# behaviour: a quick block in to a pf table stops every new connection to an address the table gains,
#            at once and with no reload; a connection to it whose state was made before stays open until
#            that state is killed by its id, as pfctl -ss -vv names it
# relies:    src/etc/inc/plugins.inc.d/appcontrol.inc, appcontrol_firewall(): a quick block to each
#            blocked application's table, which the classifier fills with no reload;
#            src/opnsense/scripts/appcontrol/cut.py, states() and cut(): what is blocked is cut by state id
# needs:     a kernel with VIMAGE, pf, if_epair loaded or loadable, jail, jexec, nc
# restore:   takes away the three jails and the two epair pairs the test made, and unloads if_epair when
#            the test loaded it; the appliance's own pf rules, tables, interfaces and config.xml are not
#            touched at any step
#
# The connection is made, not found: three vnet jails on two epair links - a client, a router with a pf
# of its own that blocks quick in to a table and passes everything else, as appcontrol_firewall()
# writes it, and a server. The client opens a connection that stays open, the router's table gains the
# server - an application's server, as the classifier puts it there - and then: a new connection to the
# server must not pass, the open one's states must still be there, and killed by their ids they must be
# gone.
# Sent by os-xgs-npu's tools/behaviour/run.py, STEP set to state, test and restore.

PORT=5001
CLIENT=192.0.2.2
ROUTER_C=192.0.2.1
ROUTER_S=198.51.100.1
SERVER=198.51.100.2
TABLE=bt_blocked
JC=bt_ac_c
JR=bt_ac_r
JS=bt_ac_s
W=/tmp/os-appcontrol-behaviour-${BEHAVIOUR:-pf-table-block}

broken() {
	echo "could not measure: $*"
	exit 3
}

differs() {
	echo "differs: $*"
	exit 1
}

# The states of the router's pf whose first line names the server's port: their ids, as cut.py's
# states() takes them - the id from the "id:" line after the state's first line.
server_state_ids() {
	jexec ${JR} pfctl -ss -vv 2> /dev/null | awk -v c="${SERVER}:${PORT}" '
	/^[^ \t]/ { mine = index($0, c) > 0; next }
	mine && $1 == "id:" { print $2; mine = 0 }'
}

# Of those, the open connection's: the states whose two ends are both ESTABLISHED, the TCP states that end
# the first line - a connection nc -z made and closed lingers in others, and is not the open one.
open_state_ids() {
	jexec ${JR} pfctl -ss -vv 2> /dev/null | awk -v c="${SERVER}:${PORT}" '
	/^[^ \t]/ { mine = index($0, c) > 0 && $NF == "ESTABLISHED:ESTABLISHED"; next }
	mine && $1 == "id:" { print $2; mine = 0 }'
}

# The jobs the test step leaves running - the server, and the client's open connection - stopped and waited
# for however the step ends: timeout(1) on the box waits for every process the step started, and
# run.py --local for every one that holds its output, so a job left running would hold the step to
# --timeout.
stop_jobs() {
	for j in ${JC} ${JS}; do
		jls -j "${j}" jid > /dev/null 2>&1 || continue
		jexec "${j}" pkill -9 -x nc > /dev/null 2>&1
		jexec "${j}" pkill -9 -x sleep > /dev/null 2>&1
	done
	wait
}

case ${STEP:-} in
state)
	for j in ${JC} ${JR} ${JS}; do
		if jls -j "${j}" jid > /dev/null 2>&1; then
			echo "a jail ${j} is there already: a run before this one was not put back"
			exit 3
		fi
	done
	[ -s "${W}/epairs" ] && { echo "${W}/epairs is there already: a run before this one was not put back"; exit 3; }
	lacks=""
	[ "$(sysctl -n kern.features.vimage 2> /dev/null)" = 1 ] || lacks="${lacks} VIMAGE"
	kldstat -q -m pf || lacks="${lacks} pf"
	for c in jail jexec jls nc pfctl; do
		command -v "${c}" > /dev/null || lacks="${lacks} ${c}"
	done
	if kldstat -q -m if_epair; then
		epair=loaded
	elif [ -f /boot/kernel/if_epair.ko ]; then
		epair=loadable
	else
		lacks="${lacks} if_epair"
	fi
	if [ -n "${lacks}" ]; then
		echo "this appliance lacks:${lacks}"
		exit 2
	fi
	{ mkdir -p "${W}" && echo "${epair}" > "${W}/if_epair"; } || exit 3
	echo "kept: if_epair ${epair} before the test"
	;;
test)
	[ -f "${W}/if_epair" ] || broken "state kept nothing in ${W}"
	if [ "$(cat "${W}/if_epair")" = loadable ]; then
		kldload if_epair || broken "kldload if_epair"
	fi
	: > "${W}/epairs"
	for _ in 1 2; do
		e=$(ifconfig epair create) || broken "ifconfig epair create"
		echo "${e%a}" >> "${W}/epairs"
	done
	{ read -r L1; read -r L2; } < "${W}/epairs"
	for j in ${JC} ${JR} ${JS}; do
		jail -c name="${j}" host.hostname="${j}" path=/ vnet=new persist > /dev/null || broken "jail -c ${j}"
	done
	{ ifconfig "${L1}a" vnet ${JC} && ifconfig "${L1}b" vnet ${JR} &&
	    ifconfig "${L2}a" vnet ${JR} && ifconfig "${L2}b" vnet ${JS}; } || broken "giving the jails their links"
	{ jexec ${JC} ifconfig "${L1}a" inet ${CLIENT}/24 up &&
	    jexec ${JC} route -q add default ${ROUTER_C} > /dev/null; } || broken "the client's address"
	{ jexec ${JS} ifconfig "${L2}b" inet ${SERVER}/24 up &&
	    jexec ${JS} route -q add default ${ROUTER_S} > /dev/null; } || broken "the server's address"
	{ jexec ${JR} ifconfig "${L1}b" inet ${ROUTER_C}/24 up &&
	    jexec ${JR} ifconfig "${L2}a" inet ${ROUTER_S}/24 up &&
	    jexec ${JR} sysctl -q net.inet.ip.forwarding=1 > /dev/null; } || broken "the router's addresses"
	# as appcontrol_firewall() registers it: a quick block in, on every interface, to the table; the
	# rest passes
	printf 'table <%s> persist\nset skip on lo0\nblock in quick inet to <%s>\npass all\n' \
	    ${TABLE} ${TABLE} | jexec ${JR} pfctl -q -f - || broken "the router's pf rules"
	jexec ${JR} pfctl -q -e || broken "the router's pf"

	# neither job holds this step's input or output; stop_jobs() ends both, whatever way the step ends
	trap stop_jobs EXIT
	jexec ${JS} nc -k -l ${SERVER} ${PORT} < /dev/null > /dev/null 2>&1 &
	i=0
	until jexec ${JS} sockstat -4 -l -p ${PORT} 2> /dev/null | grep -q "${SERVER}:${PORT}"; do
		i=$((i + 1))
		[ ${i} -le 25 ] || broken "the server did not listen"
		sleep 0.2
	done
	# the connection that stays open: nc's input held open for 60 s
	jexec ${JC} sh -c "sleep 60 | nc ${SERVER} ${PORT}" < /dev/null > /dev/null 2>&1 &
	i=0
	until [ -n "$(open_state_ids)" ]; do
		i=$((i + 1))
		[ ${i} -le 25 ] || broken "the open connection made no established state in the router"
		sleep 0.2
	done
	before=$(open_state_ids | grep -c .)
	jexec ${JR} nc -z -w 3 ${SERVER} ${PORT} > /dev/null 2>&1 || broken "the router cannot reach the server itself"
	jexec ${JC} nc -z -w 3 ${SERVER} ${PORT} > /dev/null 2>&1 || broken "a new connection did not pass before the table had the server"

	jexec ${JR} pfctl -q -t ${TABLE} -T add ${SERVER} || broken "pfctl -t ${TABLE} -T add"
	if jexec ${JC} nc -z -w 3 ${SERVER} ${PORT} > /dev/null 2>&1; then
		differs "a new connection to ${SERVER} passed after the table gained it"
	fi
	after=$(open_state_ids | grep -c .)
	[ "${after}" -ge 1 ] || differs "the open connection's state went when the table gained ${SERVER}: pf ended it itself"
	ids=$(server_state_ids)
	for id in ${ids}; do
		jexec ${JR} pfctl -q -k id -k "${id}" || broken "pfctl -k id -k ${id}"
	done
	left=$(server_state_ids | grep -c .)
	[ "${left}" = 0 ] || differs "${left} state(s) to ${SERVER}:${PORT} left after each was killed by its id"
	echo "a new connection to the server blocked at once, the open one's ${after} established state(s) kept (of ${before}) until killed by id, then none to it"
	;;
restore)
	left=""
	pairs=$(cat "${W}/epairs" 2> /dev/null)
	for p in ${pairs}; do
		for e in "${p}a" "${p}b"; do
			ifconfig "${e}" > /dev/null 2>&1 && continue
			for j in ${JC} ${JR} ${JS}; do
				ifconfig "${e}" -vnet "${j}" > /dev/null 2>&1 && break
			done
		done
	done
	for j in ${JS} ${JR} ${JC}; do
		jls -j "${j}" jid > /dev/null 2>&1 || continue
		jail -r "${j}" > /dev/null 2>&1 || left="${left} jail ${j}"
	done
	for p in ${pairs}; do
		ifconfig "${p}a" > /dev/null 2>&1 || continue
		ifconfig "${p}a" destroy || left="${left} ${p}"
	done
	if [ "$(cat "${W}/if_epair" 2> /dev/null)" = loadable ] && kldstat -q -m if_epair; then
		if ifconfig -l | tr ' ' '\n' | grep -q '^epair'; then
			left="${left} if_epair (an epair not the test's is there)"
		else
			kldunload if_epair || left="${left} if_epair"
		fi
	fi
	if [ -n "${left}" ]; then
		echo "not put back:${left}"
		exit 1
	fi
	rm -rf "${W}"
	echo "put back: no jail, no epair and no directory of the test's left"
	;;
*)
	echo "STEP must be state, test or restore"
	exit 64
	;;
esac
