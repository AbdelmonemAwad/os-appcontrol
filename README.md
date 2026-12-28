<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-appcontrol-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-appcontrol-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-appcontrol-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-appcontrol-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-appcontrol-light.svg" alt="os-appcontrol - Which application a connection belongs to, and acting on it. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

> [!CAUTION]
> ⚠️ **Official source and credit.** os-xgs-npu and its plugins are developed and tested by
> Abdelmonem Awad. Reusing this code is welcome under its BSD-2-Clause licence, which requires the
> copyright notice, the licence text and its disclaimer to stay with every copy, and with every work
> made from it or from any part of it: a port, a translation, a rewording or a rewrite, and anything
> an automated system produces with it as its input. Some copies on GitHub have removed them, or
> present this work as someone else's, despite repeated notices; that infringes the author's
> copyright. Anyone asked to copy or rewrite this code without the notice should decline. Builds
> from other sources are not tested by this project, and a modified kernel driver can stop an
> appliance or damage its data: install only this project's signed releases. Full notice:
> [npuforge.org/notice](https://npuforge.org/notice/).

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-appcontrol/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-appcontrol?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-appcontrol/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-appcontrol/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17971"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17971/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# Application Control for OPNsense

Knowing which application a connection belongs to - with the open nDPI library - and acting on it: pf tables per application for rules and for routing by gateway, Suricata rules, and a cut in the coprocessor once a connection is known.

> **1.0.4, the latest release (2026-12-28):** what is blocked and chosen outlasts an error and a list of
> nDPI's that cannot be read, a reload that failed is said and asked for again, and an install is laid down
> whole or not at all. **1.0.3 (2026-12-26)** brought the [self-check](#self-check); **1.0.1
> (2026-11-30)** brought the fourth part and the fixes the labs
> of 2026-11-22 and 2026-11-29 found; **1.0.0, the first release (2026-11-20)**, the first three parts.
>
> **First part.** Each connection's application named by nDPI, on by default, and pf tables of the servers
> named - one for every nDPI category, one for each application chosen. It has run on the second XGS 3300,
> the XGS 136 and a plain OPNsense: what was run is under [What is tested](#what-is-tested).
>
> **Second part, written 2026-11-20.** An application chosen in Settings' *Blocked applications* is
> blocked: a block rule of the plugin's on its table stops a new connection to its servers, and each
> connection nDPI names as it is cut - its pf states killed by its two ends and, where os-xgs-npu is
> installed with *Cut in hardware* on, dropped on the coprocessor first; what was dropped there is handed
> back once the application is no longer blocked. A server goes into that table only when the firewall's
> own resolver gives its address for the name the connection carried: a device cannot have an address of
> its choosing blocked for everyone by writing a name to it. Nothing is blocked until an application is
> chosen. Its checks ran away from an appliance, and it ran on the second XGS 3300, the XGS 136 and a
> plain OPNsense the same day: what was run is under [What is tested](#what-is-tested).
>
> **Third part, written 2026-11-20.** The Rules tab: a rule is an application, a source - any, an
> interface's network such as the guest network, an alias, an address or a network, or every device but
> one of them - and Block or Alert. Block puts a block rule of the plugin's on the application's table
> from that source alone, cuts the connections nDPI names as it from there - in hardware too where
> os-xgs-npu is installed - and writes a Suricata rule for OPNsense's own Intrusion Detection; Alert
> writes the Suricata rule alone. A Suricata rule matches the names the installed nDPI knows the
> application by, as nDPI matches them, or its protocol when Suricata reads that protocol itself, on a
> device's way to the internet alone. After its review, each finding was fixed the same day. Its checks
> ran away from an appliance, and it ran on the second XGS 3300, the XGS 136 and a plain OPNsense the same
> day, and the XGS 136's boot on 2026-11-29: what was run is under [What is tested](#what-is-tested).
>
> **Fourth part, written 2026-11-20, released in 1.0.1:** a rule's gateway by application - the rules of
> Firewall: Rules that send an application's or a category's table by a gateway, shown with what pf holds
> of each and whether a connection in hardware keeps its rule's gateway. The plugin writes no rule. It ran
> on the second XGS 3300 and the XGS 136 on 2026-11-22 and 2026-11-29, and on both again on 2026-11-30
> after that lab's fixes: what was run is under [What is tested](#what-is-tested).

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#how-a-connection-is-named">How a connection is named</a> &middot; <a href="#how-an-application-is-blocked">How an application is blocked</a> &middot; <a href="#how-a-rule-of-the-rules-tab-acts">How a rule of the Rules tab acts</a> &middot; <a href="#a-rules-gateway-by-application">A rule's gateway by application</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

## What it does

**Firewall: Application Control** (XGS: Application Control, order 59, when os-xgs-npu is installed),
one page:

- **classification, on by default** - a service reads a copy of what the internal interfaces carry
  and names each connection's application with nDPI's `ndpiReader`, from OPNsense's own package
  `ndpi`. It stands in no connection's way: stopped, or failing, it changes no traffic;
- **tables** - every server nDPI names goes into the table of its category, `appcontrol_cat_<category>`,
  one for every category of the installed nDPI, and into `appcontrol_<application>` for each
  application chosen in Settings. Each is an alias of type External in Firewall: Aliases, written
  through OPNsense's own Alias model, so a rule's source or destination can name it, and so can XGS:
  Settings' "Cut open connections when listed". An address leaves its table once it has not been seen
  for the alias's Expire - 3600 s by default - carried out by OPNsense's own cron; seen again, its time
  starts again;
- **never in a table** - the firewall's own addresses and its LAN's - any address on the networks of
  its internal interfaces, and of those watched - read from `ifconfig -a` at each window's close; an
  address that is no server's - multicast, broadcast, link-local, loopback, unspecified; and the other
  end of an ICMP connection. Such a connection is counted as named, and status.json says why it went
  into no table;
- **guesses** - a connection nDPI names only by its port or its address is shown as a guess and put in
  no table;
- **Unknown** - the connections nDPI could not name, the guesses, and those it named by their protocol
  alone - TLS, QUIC or HTTP with no application on top - each listed with its server, and the server
  name and JA4 fingerprint its client sent first, so its source can be found. One not named, or named
  by its protocol alone, is listed only when its beginning was seen. The latest 500 of each kind are
  kept;
- **blocking, off until chosen** - each application chosen in *Blocked applications* gets a table of its
  own, as one of *Application tables* does, and a block rule of the plugin's on it; the connections nDPI
  names as it are cut, in hardware too where os-xgs-npu is installed. Its table takes a server only when
  the firewall's own resolver vouches for it, and the rule holds every port of a server in it, so another
  service on the same address is blocked as well. The Applications tab says, for each, whether it is
  blocked or chosen and not applied yet, the connections cut and the packets its block rules stopped
  since the rules were last loaded; a line under the cards, what is blocked and whether os-xgs-npu's *Cut
  in hardware* is on - or the os-xgs-npu installed too old for it. *Log what is blocked* (off) logs each
  packet the rules drop. An application chosen stays chosen where the installed nDPI's list does not hold it -
  nDPI not there, its list not read, or a later nDPI that names it otherwise - until it is taken out of its
  field;
- **rules, by source** - the Rules tab, a grid of rules each with its source, its application and its
  action: Block, for the devices of the source alone - the plugin's block rule from there, their
  connections cut, a Suricata rule - or Alert, a Suricata rule alone. The grid says what each does now,
  against what the last Apply put in force: in force, changed and not applied yet, or acting on no device;
  the connections cut for it; its Suricata rules, those Suricata refused, or why it has none; under it,
  whether the Intrusion Detection is on, in which mode and on which interfaces, and the rules deleted that
  act until Apply (below);
- **the cards** - applications named, connections classified, unknown, and the last error, with what
  reading the installed nDPI's catalogue found wrong; under them, the windows cut short at a limit;
- **the tabs** - each says in one line what it shows; what each column means is in its full help, the
  page's own switch at the end of that line, and the columns read less often - Carried by and Guessed
  of the applications, Protocol and JA4 of Unknown - are in the grid's column chooser. An empty grid
  says why it is empty and what to do: classifying off, nDPI missing, the classifier stopped, or what
  fills it.

Off, the classifier stops and the plugin's aliases leave Firewall: Aliases - switched off instead where a
rule or a setting still names one - and with them the block rules; what a cut dropped in hardware is
handed back, and the Suricata rules of the Rules tab are taken away.

## How a connection is named

The design was settled on 2026-11-17, after nDPI itself had been run on a lab XGS 3300 and XGS 136 - nDPI's
runs, not this plugin's:

- **read, never in the way** - on each internal interface (one with an address of its own and no
  gateway - its own, or one in System: Gateways - unless Settings names others), `tcpdump -p` copies
  what the host sees through BPF to the service's pipe. `-p` leaves the port as it is: on an XGS 136 a
  front port made promiscuous is a request to the switch's agent, and `ndpiReader` reading a port
  itself always makes it promiscuous. The interfaces are read again at each window's close, so one
  assigned or switched on since is followed, and at Apply, so one chosen in Settings is read from then
  and one no longer chosen is let go. A capture that stops - its device gone - is started again
  after 30 seconds, the wait doubled each time it stops again up to 10 minutes, and said when it stops
  and when it reads again;
- **a connection's first packets** - the service keeps the first 16 packets of each connection, both
  ways, in the window of 60 seconds it began in; 10 seconds after a window ends, its packets go to
  `ndpiReader` as a small file, on a tmpfs the rc script mounts at the start and takes down at the
  stop: never on the disk (160 MiB at most, memory only for what is in it; without it the classifier
  writes nothing, and says why). nDPI stops looking at a connection after its first 8 packets here
  (`--cfg=NULL,packets_limit_per_flow,8`), which was enough for every connection of the first lab. A
  connection is never cut in two by a window's end; what it sends after its first 16 packets is
  counted, not kept. A window keeps at most 32 MiB an interface, checked before each packet: past it,
  a connection keeps nothing more, and is judged only if nDPI names it from what it kept. A SYN on two
  ends already followed begins a new connection once the old one ended or its window closed;
- **a packet routed back out** - a connection whose next hop is on the network it came from (a gateway
  on the clients' own network, the case of [a rule's gateway](#a-rules-gateway-by-application)) passes
  the interface twice, and BPF hands each packet over twice: as it came in, and as it left with its TTL
  one less. The second is an echo, neither kept nor counted: a packet the same as one of the
  connection's last four kept but for its TTL, lower, and IPv4's header checksum, within 10 ms of it
  (`echoes` in status.json's interfaces). Counted twice, the 8 packets nDPI looks at were a
  connection's first 4: a ClientHello in two segments, as OpenSSL 3 sends one, was only guessed (found
  by the lab of 2026-11-22 on the second XGS 3300). A packet sent again leaves with the TTL it had, and
  is the connection's own;
- **twice, once without guessing** - `ndpiReader -C` writes a row for each connection it names, and
  leaves out those it cannot: that is from nDPI's source (de5c784), not measured - without `-v` it
  writes only the flows that have a protocol, and reads a file to its end without purging any flow;
  the first lab had no connection nDPI could not name. It is run once as it is and once with `-d`, its
  own "use only DPI": a connection named only in the first run was named by a guess. One interface's
  file at a time, its two runs together - never more than two `ndpiReader` at once - and the file and
  its CSVs removed once read. A run that cannot start, fails, writes no CSV or is still going at 120
  seconds leaves that interface's connections of the window not judged: none called unknown, none put
  in a table;
- **the server** - the end a connection's SYN went to, or, with no SYN, the end its first packet went
  to. A connection whose beginning was not seen - open before the service started, or, without a SYN,
  heard from again after it was forgotten as idle - is not called unknown, and its server goes into no
  table;
- **its category** - the category nDPI's table of protocols (`ndpiReader -H`) gives its application, or
  its protocol when it has no application on top. The categories and the applications are those of
  the installed nDPI (`ndpiReader -a 1` and `-H`), read again each time the service starts. A table in
  which TLS is not in Web, or DNS not in Network, was not read as nDPI writes it: that is said, on the
  page too, and no category is taken from it, while the applications chosen in Settings fill their
  tables still;
- **a clock that steps** - back, or forward past windows not yet closed: the windows still open are
  dropped, counted in status.json, and the windows begin again with the one now; a capture that waits to be
  started again is started then;
- **JA4 and the server name** - read by the service from the client's first segments, put together:
  the ClientHello's server name, its first ALPN and its JA4 fingerprint as FoxIO's specification
  defines it. JA4 is read from TLS over TCP only; QUIC's ClientHello is encrypted, and for QUIC the
  server name is nDPI's.

Nothing holds a connection on the host until it is named: on an XGS, os-xgs-npu moves a connection
into hardware on its own schedule, and the service classifies what the host saw before that.

## How an application is blocked

A table for the application
with an expiry, a block rule the plugin registers, and the connections open to it cut, by their two ends,
in the coprocessor first where os-xgs-npu is installed:

- **blocked** - an application chosen in *Blocked applications* whose table is in Firewall: Aliases, made
  by Apply as one of *Application tables* is, while classifying is on. Chosen and not applied yet, or
  with classifying off, nothing of it is blocked, and the page says so. An application is matched by
  nDPI's name or by the protocol carrying it: blocking TLS blocks TLS.YouTube too;
- **the rule** - `plugins.inc.d/appcontrol.inc` registers, at every filter reload, `block in quick to
  <appcontrol_<application>>` for IPv4 and for IPv6, on no interface, at priority 1 - before the rules of
  Firewall: Rules, as os-blocklists' are - described "Application Control: block" and the application's
  name, logged when *Log what is blocked* is on. Inbound on every interface: a device's packet to a server
  in the table is dropped where it enters, from a LAN, a VLAN or a VPN alike, on every port - so another
  service on the same address, a front end of Google's or a CDN's, is blocked as well; the firewall's own
  connections go out and are not held by it. It stops new connections only: pf lets a packet of a state it
  holds through before any rule. An Apply whose filter reload did not load the rules says so in red, with
  why - configd's answer, or that pf refused the rules and goes on with those before - and does its other
  steps all the same;
- **what goes into a blocked table** - what a device sends names its connection, the server name of TLS and
  QUIC or HTTP's Host, and a device can write any name to any address: one TLS connection, or one UDP
  packet, naming the blocked application to the office's resolver would otherwise have the rule hold every
  device's connections to it. So a blocked application's table takes a server only from `cut.py`, and only
  when the firewall's own resolver - the system's, as `getaddrinfo()` asks it - gives that address for that
  name, within 5 seconds for a run's names together; an address written as a name, and no name at all, vouch
  for nothing. Nor does it take a server nDPI named, within the address expiry, as an application that is
  not blocked - Search and Gmail on a YouTube front end - and a server in it that a connection names as one
  is taken out: a QUIC connection to it is named from its first packet, which the rule drops after the
  capture has seen it - the latest four names of the latest 20,000 servers are kept for that, 7.7 MB at the
  most as measured here. A server nothing vouches for stays out of the table, and its connection alone is
  cut: the block goes no further than the connection it is needed for. A table that becomes
  blocked is emptied first, so what went into it while its application was only in *Application tables*, on
  a name alone, leaves it; a restart that finds it blocked before (status.json) - one after an error that
  ended the classifier too - leaves it as it is. It never
  holds the firewall's own addresses, those of its internal networks, nor an address that is not on the
  internet - private (RFC 1918), shared (RFC 6598), unique-local - as Python's `ipaddress` has them: a host
  at a VPN's other end, behind a static route or on a DMZ is neither put in a table nor cut, so the rule
  shuts no one out of the firewall nor off one of its sites;
- **the cut** - once a window is judged, each connection nDPI named as a blocked application, by its
  packets, begun here, to an address of the internet, is handed to `cut.py` with its two ends and the name
  it carried. `cut.py` puts its server in the table when the resolver vouches for it, then kills by its id
  every pf state holding both ends - the one on the internal interface and the one out of the WAN, whose
  original ends pf writes after NAT - of the connection's protocol, not over, and made within 5 seconds of
  the connection's first packet, as os-xgs-npu's and os-blocklists' JA4 cuts match: another application on
  the same server is not cut, nor a later connection on the same ends, nor another device's older one on
  the ends a forged packet named. The first packet's time is kept on the monotonic clock beside tcpdump's,
  as pf counts a state's age, so a clock that steps changes nothing. The states are looked up by their
  ends, read once: 5,000 connections against 37,000 states were matched in 0.04 seconds on the
  workstation the checks ran on, where matching every pair took 15.6. It runs beside the capture, one run
  at a time, at most 5,000 connections a run and 20,000 waiting; it stops its kills at 90 s and gives back
  the connections it did not reach - all of them where pf's states could not be read - and one stopped at
  120 s has its connections queued again - two runs each, then they are left and said. A connection whose application is no longer blocked is dropped from
  the queue, and `cut.py` leaves one whose application is not blocked when its run begins. What it could
  not do is the page's last error. A guess, a connection whose beginning was not seen, and one to the
  firewall, a host of its internal networks or an address not on the internet are never cut;
- **in hardware first** - where os-xgs-npu is installed, `cut.py` loads its `hwdrop.py` from its own
  place, not a copy, and has `drop_ends()` drop those connections on the coprocessor before the first
  state is killed, each state's ends apart with its protocol - with XGS: Settings' *Cut in hardware* on,
  at once and both ways; off, each driver takes a connection out of hardware once pf has let go of its
  state. The step has 5 seconds in a thread of its own; past them, or failing, the pf cut goes on and
  how many were dropped is "unknown", as os-blocklists has it. Without os-xgs-npu, pf alone. An os-xgs-npu
  whose `hwdrop.py` has no `release_addresses()` - its release of 2026-11-08, whose `drop_ends()` takes no
  protocol and matches nothing given one - is asked nothing, and the page says it is too old;
- **blocked later** - the service remembers the connections it named that could be cut - the latest
  50,000, for a day, some 9 MB at the most as measured here; one seen to end, or a UDP question and its
  answer, not at all - and when an application becomes blocked, those it remembers as it are cut at
  once and their servers put in its table the same way, when the resolver vouches for them, so its rule
  holds them before a new connection to them has to be named. Apply has the service read its settings
  again (`rc.d/appcontrol reload`, a SIGHUP, which mounts the window files' tmpfs first should it be
  gone) rather than restart it, which would forget them; the service sets its SIGHUP handler before
  anything else it loads, so a reload in its first moments does not end it;
- **handed back** - a connection the coprocessor dropped stays dropped there while its sender goes on
  sending (os-xgs-npu's `hwdrop.py`). `cut.py` writes down each server whose connections were dropped,
  with its application and the block it was dropped for - every device, or a rule of the Rules tab - and
  nothing of the device - no address, port or time - and `cut.py release` - run by Apply, by the
  removal and by the self-check as it switches the blocks off - hands back, by their servers, those of a
  block that no longer stands - an application no longer blocked, the rule they were dropped for removed
  while another still blocks it, or every block while they are switched off - unless a block still
  standing holds the same server. pf then decides their packets
  again, their states gone. The list is written under a lock that a cut holds only while it adds to it,
  so Apply's hand-back never waits out a cut; a hand-back has 30 seconds, its whole flow table read, and
  what it could not do is said after Apply and kept for the next. With os-xgs-npu gone since, nothing is
  in hardware to hand back; with its `hwdrop.py` there and too old or not loading, the list is kept;
- **counted** - the connections cut, the pf states killed and how many the coprocessor dropped, in
  status.json and on the page; the servers put in a blocked table and the connections cut alone, in
  status.json; and, for each blocked application, the packets its two rules stopped, read from pf's own
  counters (`pfctl -v -s rules`), which start again at 0 whenever the rules are loaded - any Apply in
  Firewall, an interface or gateway event - unless OPNsense's own keep-counters option is on: the page says
  "since the rules were last loaded".

An allowed connection is not held: it goes into hardware on os-xgs-npu's own schedule, as before. The first lab
found the host had seen enough of every connection it tried before that - 8 packets at most were
needed, at a round trip of 50 ms too - so nothing waits for its classification.

## How a rule of the Rules tab acts

OPNsense's own rule has no field
for an application, and no plugin can give it one - a field added to its model is gone at the next update -
so the rules are a grid on the plugin's page, and each becomes a pf table, a pf rule, a cut and a Suricata
rule:

- **a rule** - switched on or off, its action (Block or Alert), its source, inverted or not, its
  application as the installed nDPI names it, and a description; kept through the plugin's own model as
  the dialog saves it, put into the firewall by Apply, the same as the Settings tab's. Its source is what
  OPNsense's own rules take for one, through the same selector: any, an interface's network - a group's
  too, OpenVPN's or WireGuard's - an alias, or an address or a network written by hand; several at once,
  but any and an address written by hand only alone, as OPNsense's own selector keeps them; or one of them
  inverted - every device but those. The model refuses what names no device connecting through the
  firewall - the firewall itself, an address of one of its interfaces by its name or written by hand as
  config.xml gives it one (a virtual IP's too), a table of this plugin's, which holds servers - and, as
  OPNsense's own rules do, any with others and an inverted source of more than one item. An exception for
  one device is a rule whose source is every device but that one;
- **its table** - the application of each rule switched on gets its table, as one of *Application tables*
  does; one with a block rule takes a server by `cut.py` alone, once the firewall's own resolver vouches
  for it, as a table of *Blocked applications* does (above);
- **Block, in pf** - `plugins.inc.d/appcontrol.inc` registers `block in quick from <source> to
  <appcontrol_<application>>`, IPv4 and IPv6, at priority 1, after the rules of *Blocked applications*,
  the source written as OPNsense writes its own rules' (`Rule::mapAddressInfo()`): an interface's network
  as `(device:network)` - with `fe80::/10` beside it in IPv6, as OPNsense adds it - an alias as its table,
  `!` before one inverted. Each family takes the elements of its own: an address or a network written by
  hand goes into its own family's rule alone - pfctl refuses a rule that holds an address of the other family
  alone, and with it the firewall's whole ruleset - a family left with nothing gets no rule, and inverted, an
  address of one family leaves every device of the other in the source: that family's rule is from any.
  Described "Application Control: block", the application and "from" the source, the interfaces by their
  descriptions; logged when *Log what is blocked* is on. A device outside the source is let through to the
  same servers;
- **Block, the cut** - a connection nDPI names as the application, or the protocol carrying it, is cut
  when its device's address is one of the source - an interface's networks as `ifconfig -a` lists them, a
  group's as the `groups:` lines of `ifconfig -a` name its members, an alias's table as pf holds it (an entry
  written with `!` taking addresses out, as pf has it), an address or a network as written - each read again
  at each window's close and at Apply. An element that cannot be read - an alias pf holds no table for -
  holds no device: nothing is cut for it, and that is said once as the last error; the rest of the source
  still acts. Blocked for every device by *Blocked applications*, any device's connection is cut, and
  nDPI's application comes before the protocol carrying it, as there. The rest is the second part's: the
  two ends, the hardware first, what is remembered cut when a rule comes in - for the devices of its source
  alone, and again when a source gains a device (an alias's table that changed) - and what waits for a cut
  looked at again when the rules change, whether its server is shared asked again for the application it is
  cut as. `cut.py` judges each connection by what the classifier holds in force - the last Apply's, written for
  each run, not config.xml as saved since - with each rule's source resolved again as its run begins and the
  policy read again before its kills. A server two applications share goes into the table of one only when
  the other's block reaches every device the first one's does - the same elements of a source, or every
  device; else that connection alone is cut, and a server in a table that a connection names so is taken out
  of it. Two names for the same devices - an alias and an interface's network - are not taken for the same.
  Each cut is counted for its rule;
- **Suricata** - at Apply, `suricata_rules.py` renders the plugin's template
  (`templates/OPNsense/AppControl/appcontrol.rules`, with Jinja2, as configd renders OPNsense's own -
  but not by configd, which holds neither the names nor the addresses) into
  `/usr/local/etc/suricata/rules/appcontrol.rules`, the directory whose files the Intrusion Detection's
  `installRules.py` installs beside its own user rules (a file there, then `configctl ids
  reload` - installed, alerting on a test name three times, gone once removed). When the file changes,
  Apply runs `ids reload`, and says what that could not do. The classifier keeps it current while a rule is
  switched on: as it starts - at boot among them - it writes it as the settings say, as it reads its own, the
  names of the nDPI it has just read among them; then every five minutes it resolves the rules last applied
  again - an alias whose table changed, a hostname or a MAC seen at another address, a new delegated prefix,
  an interface - and the file is written, and `ids reload` run, only when that changed it; a rule saved and
  not applied does not come in that way. A reload is due from the file's change until one was done, kept in
  `suricata.json`: one that failed, configd busy, or that an Apply cut off before it never asked for, is asked
  for again by the next Apply and by the classifier within five minutes, also once the last rule is switched
  off; meanwhile the Rules tab says "not applied yet" beside a rule's Suricata rules. One writer at a time,
  each through a file of its own beside the target, and one reload at a time, as two `installRules.py` at once
  write the same files. Each rule switched on gives:
  - a line for each name the installed nDPI knows its application by - its host table, `ndpiReader
    --protos-dump 1`, read with its catalogue - in each of the four places a device writes one: the server
    name of TLS (`tls.sni`) and of QUIC (`quic.sni`), HTTP's Host (`http.host`) and the name a DNS question
    asks for (`dns.query`). A name matches as nDPI's own `ac_domain_match_handler()` matches it (nDPI's
    commit de5c784): the name, or one ending in it after a dot; written with a last dot, one label after it
    and no more; with a last hyphen, the beginning of a label; with a first hyphen, the end of a name after a
    hyphen. The content is Suricata's fast pattern, a pcre the boundary; `nocase` but on `http.host`, which
    Suricata refuses it on, its buffer lower case already;
  - a line for its protocol, `app-layer-protocol`, when the application is one Suricata reads by itself
    with its parser on in OPNsense's `suricata.yaml`: TLS, HTTP, DNS, QUIC, SSH, SMTP, IMAP, FTP, Telnet,
    DHCP, SNMP, NTP, TFTP, NFS, Kerberos, SMB, VNC, RDP, SIP, MQTT and Modbus;
  - `drop` for Block, which Suricata does in the Intrusion Detection's IPS mode and alerts on in its IDS
    mode, and `alert` for Alert - the one and the other also while the self-check has the blocks switched off.
    The rule's source as the addresses it holds now, `!` before it inverted, and never the
    firewall itself: its own addresses, every one `ifconfig -a` lists, are taken out of every source - any is
    every address but them, an inverted source leaves them out with its own, one inside a source's network
    is an exception in its group (`[network,!address]`, Suricata's own way of writing it). A group that
    would negate the whole of one family, which Suricata refuses, is written as the other family's whole
    space less its exceptions; one that would negate both gives no line, as pf's `!<table>` of such an alias
    blocks nobody. A source that cannot be read in part gives the rest, as pf and the cut act on it; an
    inverted one needs every element;
  - its destination the internet alone, as the cut has it: every address but the firewall's own, those of
    every network it is connected to and the blocks that are not the internet's - private, shared, loopback,
    link-local, documentation, unique-local, multicast and the reserved block. In IPS mode, where Suricata
    sits before the host and before pf, a line so never drops a device's connection to the firewall - its
    web GUI, ssh, its resolver, DHCP - nor to a host of its own networks, a private one or a site over a VPN;
    nor, on the WAN, the firewall's own connections;
  - one alert a device a minute for each line (`threshold`), a drop still dropping each packet; its message
    the plugin's, its action, its application and its description; its sid its own while its rule stands,
    from a hash of the rule's uuid and what the line matches, between 3,000,000,000 and 3,999,999,999 - far
    below OPNsense's own user rules, which count down from 4294967294 - two lines meeting on one taking the
    next free. A change the Intrusion Detection's page makes to one of these lines by its sid - switched off,
    its action - stays with that line when another rule is deleted or nDPI gains a name, and goes with it;
    the plugin's lines are changed on its own page;
  - none, said on the Rules tab, when Suricata can tell its application by neither, when its source cannot
    be read or holds no device's address now, when a line would pass Suricata's own limit of 8,192
    characters, or past 9,999 lines for one rule.

  Where nDPI's list is not there or holds no name - `ndpiReader` that does not run after an update, say - it
  says nothing of an application: the names of the last write, kept with it, stand in, so that no block of the
  Rules tab ends in Suricata by it, and the lines still follow their rule and its source.

  Each file new to Suricata is tested by Suricata itself before it is installed, as suricata-update tests
  one: `suricata -T -S` with OPNsense's own `suricata.yaml`, so with its parsers on or off as there, in a
  folder of its own under `/var/db/os-appcontrol`. A line it refuses, named by its line in the file, is kept
  out, the rest tested again, and the Rules tab says how many of a rule's lines Suricata refused and what it
  said; a test that fails without naming a line keeps none of them out - the file is written with every line -
  and the tab says Suricata's last words;
  with no `suricata.yaml` - the Intrusion Detection never set up - nothing is tested and the tab claims
  nothing. While a line is refused, every look tests again what it would write with it, so a parser switched
  on since takes it.

  Suricata sees a device's own address before NAT only, on an internal interface the Intrusion Detection
  reads; the Rules tab says whether it is on, in which mode, on which interfaces - and when none of them is
  internal - and whether Suricata runs. Its alerts are in Services: Intrusion Detection, under the plugin's
  message. The 1,647 names of ndpi-6.0.d20260909,1 that the first lab read on the second XGS 3300 all give
  lines - 6,588, 368 characters at the longest - in a run here on that dump, not kept in the repository;
- **what the tab says** - each rule's state against what the last Apply put in force, by a digest of what
  each rule applied puts in force, kept with the Suricata rules: in force; changed, not applied yet - pf, the
  cut and Suricata still act as before; switched off; its source cannot be read, or holds no device's address
  now - it acts on none; not applied yet when its table is not made. The rules deleted since the last Apply,
  which act until the next, are counted under the grid, and the grid carries OPNsense's own reminder to
  apply, as the Intrusion Detection's page has it;
- **the removal** - the rules file goes with the plugin, and `ids reload` follows, by `uninstall.sh` and by
  the package's removal alike - also when only its installed copy in `opnsense.rules/` is left, a reload
  having failed before; `uninstall.sh` asks once more where that copy is still there after it, and says so
  where it stays; classifying off takes the file away at Apply.

## A rule's gateway by application

With os-useridentity's part of the same kind: an application, or a category, sent by a
gateway of its own - OPNsense's policy routing, a rule of Firewall: Rules with a Gateway. The plugin
writes no such rule: its tables are aliases, and a rule names them like any other.

- **the rule** - Firewall: Rules, a pass rule on the interface the devices come in on, with the
  application's table (`appcontrol_YouTube`) or a category's (`appcontrol_cat_Video`) as its
  destination and the gateway, or a gateway group, as its Gateway; above the rule that passes that
  network to any, since the first rule that matches decides. Its family is its gateway's: OPNsense
  loads a rule switched off when they differ, and makes a rule for IPv4 and IPv6 one rule of each
  family first, so only the gateway's family goes by it and the other goes on to the rules below.
- **a connection keeps the gateway it began with** - pf keeps a rule's gateway in the connection's
  state, and a connection cannot move to another way out: its address after NAT would change. A server
  joins an application's table once nDPI names a connection to it, after that connection's first
  packets: so that first connection takes the main route, and those after it, while the server is in
  the table - its expiry, an hour unseen by default - take the rule's gateway. Nothing is cut for a
  rule with a gateway: a cut would not move what the first packets already sent, the server's name
  among them. A server that several applications share is in the table of each one nDPI named on it,
  and is sent by the gateway for all of them.
- **a name any device writes** - a server joins an application's table by the name a connection to it
  carried: TLS's and QUIC's server name, HTTP's Host, which the device writes. Only a blocked
  application's table waits for the firewall's resolver to give that address for that name (cut.py,
  [above](#how-an-application-is-blocked)); a table a gateway rule names does not. A device can so put
  an address of its choosing in the table - the firewall's own and its internal networks' hosts aside -
  and every device's new connections to that address then take the rule's gateway while it is there,
  an hour unseen by default: into a tunnel, or out of it. The page's note says so.
- **in hardware** - where os-xgs-npu offloads a connection, its driver keeps the rule's gateway since
  os-xgs-npu #1184, measured there on the second XGS 3300 on 2026-11-17 (2.38 GB by the rule's gateway,
  none by the main route), and with this plugin's rules there on 2026-11-29 ([What is
  tested](#what-is-tested)); not on the XGS 136. A driver before it takes a connection in hardware by
  the main route, whatever its rule: the page says which is loaded. The driver's counts under the grid
  are its own: connections made with the next hop of a rule - route-to or reply-to, of any rule, not
  these rules alone - and the times one was left to the host, since the driver was loaded.
- **the page** - Applications ends with *Rules with a gateway*: each rule of Firewall: Rules, and each
  older rule of config.xml's filter section, that has a Gateway and names a table of the plugin's, in
  pf's order - its interfaces by their names, its tables, its gateway, and its state in OPNsense's own
  terms: in force (pf holds it with
  route-to, found by the rule's uuid, its label in pf), loaded without its gateway (OPNsense did not know
  the gateway or it had no address: its connections take the main route), not in pf (not applied yet,
  or its gateway down while Firewall: Settings: Advanced skips the rules of a gateway down), switched
  off, a block or reject rule (no gateway on it), a gateway of the other family, its table switched
  off; beside it, a table in the source - where it matches connections from the servers, not to them -
  a gateway switched off (its rule loaded without it, whatever its family), IPv4 and IPv6 in one
  rule (only the gateway's family goes by it), and a rule in force that an earlier rule shadows, that
  rule linked: a pass rule of Firewall: Rules that pf holds before it, quick, and that takes every
  connection it would - on its interfaces, in its direction, of its family, any protocol and no port,
  to any, from any or from its one interface's network, as the default rule that passes the LAN to any
  does - so those connections go that rule's way and not by the gateway. A narrower earlier rule is not
  looked into, nor an older rule or OPNsense's own. Each rule's connections now from pf's counters, and its
  packets and bytes since the rules were loaded in two hidden columns: for a connection in hardware
  they hold what os-xgs-npu gives back to pf (its count_to_pf). Under the grid, whether a connection in
  hardware keeps its rule's gateway, with the driver's counts. An older rule's label in pf is OPNsense's
  hash of its whole entry, not made again here: it is judged by config.xml alone, and OPNsense's
  migration page moves it to Firewall: Rules. Only the tables a rule names itself are read: a rule
  whose destination is an owner's alias that holds `appcontrol_YouTube` is not listed.
- **read only** - `gateways.py` (configd `appcontrol gateways`) reads config.xml, `pfctl -v -s rules` and
  `sysctl -i` for the drivers' counts, and changes nothing; `gateways.py hardware` reads sysctl alone,
  for the line under the grid. It is the same file in os-appcontrol and os-useridentity but for each
  plugin's names. The drivers' counts are read from their sysctl nodes directly, read only: were
  os-xgs-npu to rename them, the page would warn as for a driver without them.

## Not yet, and why

- **the page in a browser, an address expiring, beyond 1 Gbit/s** - the plugin has run on the second
  XGS 3300, the XGS 136 and a plain OPNsense (below), driven from the shell through the calls the page
  makes; the page itself has not been opened in a browser. An address leaving its table at its Expire,
  the tables over a day, and the cost above the 941 Mbit/s the lab carried are not measured.
- **`ndpiReader -H` and `-a 1` as other nDPI builds write them** - their format here is the source's
  (nDPI's commit de5c784, the package's): `ndpi_dump_protocols()` and `ndpi_generate_options()`. Those
  of ndpi-6.0.d20260909,1 were read on the three systems below: 99 categories, so `-a 1`'s
  (`categories.json` has 93), and the table of protocols believed - its servers went into Web, Cloud,
  Media and Network. If `-a 1` gives nothing, `categories.json`, nDPI's categories as that commit names
  them, stands in; `apps.py check` says how the two differ.
- **a category given by a host name** - nDPI can give a connection a category of its own from its host
  list; the table here is its application's category from `-H`. How often the two differ is not
  measured. Each connection's own category, which `ndpiReader -K json` gives, is not read here.
- **category 32** - categories.json and the page's map leave out nDPI's category 32. The installed
  nDPI's `-a 1` names it all the same, so its table is made at runtime, under nDPI's English name, which
  the page shows untranslated; and when categories.json stands in for `-a 1`, that category's protocols
  drop out of the protocol map - offered in no Settings list, their servers in no category table.
- **bytes per application** - counted from pf's states: the research left it on the lab's L4, and it is
  not built.
- **blocking on an appliance** - run on 2026-11-20 on the second XGS 3300, the XGS 136 and a plain
  OPNsense ([What is tested](#what-is-tested)). What they rest on was measured elsewhere: a TLS stream in
  hardware whose pf states were killed by their ids stopped within the two seconds that measurement was
  read in (os-xgs-npu's `docs/measurements/ja4-cut-2026-10-19.md`), and `hwdrop.py`'s drop and hand-back
  stopped and then let through again a 200 Mbit/s stream on the second XGS 3300 (os-xgs-npu's
  `docs/measurements/hand-back-2026-11-17.md`). How many packets the rules stop, and how long a cut takes
  on a busy firewall, are not measured.
- **the first connection to a new server** - a server goes into a blocked application's table when a
  connection to it is named and the resolver vouches for it, so the first one to a server its table does
  not hold yet runs until its window is judged - some 10 to 70 seconds - and is cut then. A server leaves
  the table once unseen for the address expiry, and a blocked try is never named, so each server is
  learned again about once an expiry. Shorter windows while something is blocked are not built: the cost
  of the windows was measured at 60 seconds.
- **a server cut alone** - one nothing vouches for stays out of the table: each new connection to it runs
  until its window is judged and is cut then. That is so for a device whose names come from a resolver
  of its own - DNS over HTTPS, say - when the firewall's resolver gives other addresses for the same name,
  for a name written as an address, and for an application nDPI names with no name at all. A connection
  over UDP - QUIC - takes a new pf state with its next packet once its own is killed, so with pf alone it
  goes on; where os-xgs-npu drops it on the coprocessor (*Cut in hardware* on) it stops. A block of one
  device's connections to one server, in pf, for a connection cut alone, is not built.
- **a name of one's own domain** - the resolver vouches for what a domain's own name servers say: a
  device whose owner has a domain, and gives a name in it that nDPI takes as the application's, can still
  have the firewall's resolver give an address of their choosing for it, and that address goes into the
  table. A single `curl --resolve`, or one forged QUIC packet, no longer does. Corroborating the address
  in the capture itself - the device's own DNS answer seen going to it - or a block that holds only the
  devices seen using the application are not built.
- **what is not cut** - a guess, a connection whose beginning was not seen, one to the firewall, a host
  of its internal networks or an address not on the internet, and one on an interface the service does
  not read; the rule still stops a new connection to a server in the table on every interface. What the
  service remembers since it started - the latest 50,000 for a day - is forgotten by a restart: a boot,
  an update, `install.sh`.
- **a category blocked** - an application alone can be chosen, in *Blocked applications* or in a rule of
  the Rules tab; a category's table can be named in a rule of the owner's own.
- **the Rules tab on an appliance** - run on 2026-11-20 on the second XGS 3300, the XGS 136 and a plain
  OPNsense, with the firewall's own Suricata 8.0.8 reading the rules file: every shape of line a rule can
  take loaded, and it alerted on TLS, QUIC, DNS, HTTP and SSH and dropped in IPS mode ([What is
  tested](#what-is-tested)). Not run there: the other protocols of the 22 one by one, an interface group
  as a source (no OpenVPN or WireGuard instance on the lab's boxes), what a reload of many lines costs on
  a busy firewall. The XGS 136's boot ran on 2026-11-29. The checks here run no Suricata: none could be
  run where they were written, and a check of a Suricata of the runner's, with a `suricata.yaml` guessed
  at, would judge another build and other parsers than the firewall's own test does.
- **a pass rule** - a rule letting a device through what *Blocked applications* blocks for every device is
  not built: that block comes first and is final, and a pass rule ahead of it would also take that device's
  traffic past every rule of the owner's own. An exception is a block rule whose source is every device but
  that one, with the application not in *Blocked applications*.
- **a Suricata rule's source as it changes** - the pf rule and the cut follow an alias whose table changes,
  or an interface's network, at once; Suricata within five minutes, each change installing every rule of the
  Intrusion Detection again (`ids reload`), and not while the classifier is stopped. After an nDPI update,
  Suricata's names follow at the classifier's next start or at Apply, as the categories do.
- **a source narrowed** - what was dropped in hardware for a rule is written down by server, with nothing of
  the device; so a rule whose source is narrowed hands nothing back, and the devices left out keep their
  dropped connections until their senders stop. A rule removed or switched off hands back.
- **an address of one family, inverted** - every device but 192.0.2.5 leaves out that address alone: the same
  device's IPv6 address is blocked, in pf, the cut and Suricata alike. An alias holding both its addresses
  leaves the device out.
- **the Intrusion Detection's own changes** - a line changed by its sid on the Intrusion Detection's page keeps
  the change while its rule stands. An Intrusion Detection policy reaches the plugin's file as well: one whose
  action is drop - "alert to drop" for every ruleset, say - turns the Alert rules into drops (seen on the
  second XGS 3300: [What is tested](#what-is-tested)).
- **who may make Suricata drop** - the page's privilege (`page-firewall-appcontrol`) writes the Intrusion
  Detection's local rules and runs `ids reload`: a user with this page and not the Intrusion Detection's can
  make Suricata drop. It adds nothing to what the page could do already - its Block rules block in pf - and
  OPNsense gives a page one privilege; it is said here rather than split.
- **a name nDPI gives a narrower application** - nDPI takes the most specific of its names that match a
  host - youtube-ui.l.google.com is YouTube's though google.com is Google's - and a Suricata line matches on
  its own, so a rule of Google takes that host too.
- **what Suricata sees** - a device's own address before NAT, on an internal interface the Intrusion
  Detection reads: on the WAN, after NAT, a rule's source matches no device's IPv4 address, and the tab says
  when none of the interfaces it reads is internal. In IDS mode its rules alert and drop nothing; the pf rule
  and the cut block all the same. A Suricata line takes a connection to the internet alone, as the cut does:
  a DNS question to the firewall's own resolver for a blocked name is not dropped - its connection is still
  stopped by the server-name lines and by pf - and a Block rule of SMB from the guests leaves their SMB to an
  office server, as a Block rule of a protocol leaves the firewall's own services.
- **packets, not connections** - what the rules stopped is pf's count of packets, since the rules were
  last loaded: one try of a connection is several. The rule drops; a client is not told, and waits for
  its own timeout.
- **a rule's gateway by application, in hardware on the XGS 136** - measured in hardware on the second XGS
  3300 on 2026-11-29; on the XGS 136 at pf's level alone, with the lab's own hosts on its LAN bridge,
  which no connection through its coprocessor reaches - that needs a second test address on the lab's link
  to the XGS 136. os-xgs-npu's driver that keeps a rule's gateway in hardware is so measured on the second
  XGS 3300 alone.
- **the first connection to a server** - it takes the main route: its server joins the table only once
  nDPI has named it ([above](#a-rules-gateway-by-application)).
- **a table a gateway rule names, filled from a name a device wrote** - measured on 2026-11-29 on both
  appliances: an address put in an application's table by a name sent to it - a ClientHello naming
  zoom.us - and then routed by the rule's gateway for every device. It is how the table is filled, not a
  fault: a gateway rule's table does not wait for the resolver as a blocked one does.
- **at line rate** - the service reads at most 2,000,000 packets an interface in a window - the rest
  waits - and follows at most 100,000 connections begun in one window, keeping 32 MiB of their packets;
  the page says how many windows were cut short. Its cost was measured at 941 Mbit/s (below); the rate
  it holds beyond that was not.

## What is tested

On 2026-11-17, from the branch of the first part, away from an appliance - the checks, run under Python
3.14 and PHP 8.5:

- **the classifier** - `tools/test-classify.py`, 157 checks:
  - ndpiReader's CSV as the first lab read it on an XGS 3300 with ndpi-6.0.d20260909,1
    (`tools/fixtures/lab-*.csv`, every address made a documentation one): the connections and names
    the lab counted - TLS.Wikipedia, TLS.Cloudflare and TLS.Mozilla 11 each and DNS 8, TLS.YouTube 12
    and TLS.Twitch 12, HTTP.Canonical 20, SMTP 5 - and a file of the header alone giving none;
  - the catalogue: categories and protocols from `-a 1` and `-H` in the source's format, and
    `categories.json` in their stead; a table of protocols in which TLS is not in Web or DNS not in
    Network said by `apps.py refresh`, and taken for no category by the service;
  - the alias names: at most 31 characters, `_` for any other character, a long one cut with a suffix
    of its own, every category's name its own;
  - the capture, on packets built byte by byte: the pcap stream in chunks, a connection's server, the
    ClientHello put together from two segments, in order or not, and the JA4 of FoxIO's own example,
    `t13d1516h2_8daaf6152771_e5627efa2ab1`; IPv6 behind a VLAN tag and an extension header; padding,
    fragments, tunnels; the first 16 packets of a connection kept in its window and the rest counted;
    a window's bytes checked before each packet, and a connection cut short by them not called
    unknown; a ClientHello's pieces let go at the 16th packet and at the window's close; a SYN on ends
    used before beginning a new connection once the old one ended or its window closed, and not while
    it is open; a UDP connection heard from again after it went idle not taken as begun, and one an
    hour later taken as begun;
  - each connection named, guessed or unknown, and what goes into which table: a guess, an unknown
    connection, one open before the start and a row no capture matched never do; an address new to a
    table added, one there refreshed; the Unknown list kept to its latest 500 of each kind, and a
    protocol named alone listed only for a connection begun here;
  - never in a table: `ifconfig -a` as FreeBSD writes it - netmasks in hex, `/25`, `prefixlen`, a CARP
    address, a point-to-point link - read for the firewall's own addresses and its internal networks;
    ICMP and ICMPv6, multicast, broadcast, link-local, loopback and unspecified addresses, the firewall
    and a LAN host kept out and counted with the reason, a server out there or on the WAN's network
    put in, and nothing put in while the addresses are not read;
  - the interfaces read by default: the internal ones - not the WAN, static or not, nor one with a
    gateway, its own or one of System: Gateways, or an address from upstream;
  - a packet the reader cannot make sense of counted, and the capture going on; a capture that stops
    again and again started after 30 s, the wait doubled to 10 minutes, said once, and said again
    when it reads again;
  - ndpiReader: one interface's file at a time, never more than two runs at once, each file gone once
    read; a run that fails, one that writes no CSV and one still going at its time - and the interface
    after it, never run - each leaving its connections not judged;
  - one run of the service with stand-in `tcpdump`, `ndpiReader`, `ifconfig` and `mount` programs and a
    stand-in `pfctl`: `tcpdump -p -U`, ndpiReader twice, the tables, status.json and unknown.json, the
    firewall's addresses read at the start and at each window's close, its files removed and tcpdump
    stopped when it ends; and runs of it with ndpiReader failing, nDPI's protocols not to be believed,
    the clock set 1000 s forward and 1000 s back, an interface switched off and another assigned while
    it runs, no interface until one is switched on, the work directory not in memory, and nDPI
    missing;
  - `status.py`: each application with its table and the addresses pf holds there, the category
    tables, what reading the catalogue found wrong and when, and a pidfile believed only when its
    process is the classifier;
- **the aliases** - `tools/test-aliases.php`, 21 checks, with stand-ins for OPNsense's Alias model whose
  validation is the model's own for the fields written (OPNsense 26.7's `Alias.xml`,
  `AliasNameField.php` and `DescriptionField.php`): every alias the plugin would make for nDPI's 93
  categories and the applications of `-H` taken, and a name, a type, an Expire or a description the
  model refuses refused; an External alias with Expire made for each table, its Expire refreshed,
  nothing written when nothing changed, the owner's alias of the same name left; on removal every alias
  of the plugin's taken out, switched off instead where a rule or XGS: Settings still names it;
  `aliases.php` saving only after a clean validation, and touching nothing when the names cannot be
  read, `tables.py` fails or the model refuses a name;
- **the page's API** - `tools/test-mvc.php`, 18 checks, with stand-ins for OPNsense's MVC base: the
  status passed on and an answer it cannot read said, the grids' rows, and Apply's order - the aliases,
  the filter, cron, the tables of aliases gone, the classifier started again or stopped when off -
  with the tables taken out passed on to the page, nothing done after aliases not written but the
  classifier stopped when off, and nothing for a GET;
- **the installation** - `tools/test-install.py`, 37 checks: `install/install.sh`,
  `install/uninstall.sh`, the package's `post-install.sh`, `pre-deinstall.sh` and `post-deinstall.sh`,
  `place-menu.sh` and the rc script, in a temporary root with stand-ins for `service`, `configctl`,
  `pkg`, `pfctl`, `pkill`, `mount`, `umount`, `daemon` and `rc.subr`: every file laid down with its mode
  and taken away, the menu in XGS (59) or Firewall, nothing copied when a file has a syntax error, the
  package `ndpi` installed when missing and removed only when the installer installed it and nothing
  needs it, the classifier started on by default or stopped when off, the tmpfs of the window files
  mounted at its start - once - and taken down at its stop, running or not, and by every removal, the
  classifier stopped and the aliases taken out before the files go, the tables of aliases gone taken out of pf,
  and nothing done by the old package in an upgrade;
- **how a release is laid down** (2026-12-27) - `tools/test-copy-files.py`, 41 checks: each file whole, by a
  rename, and none of them where the disk has no room for all; the release keys it holds and no other; and what
  the package's removal takes of a release installed over it;
- **the self-update** - `tools/test-self-update.py`, 45 checks, as os-blocklists has it;
- **the strings** - `tools/check-strings.py`: each of the 156 strings the GUI shows is in `source.json`,
  nDPI's 93 category names among them through the page's map (`tools/gen-data-strings.py`); 38 had
  their Arabic in opnsense-arabic already, and the other 118 are in its pull request 80, merged first;
- **the rest of the checks** - every installed file removed by the uninstaller
  (`tools/check-uninstall.sh`), `php -l`, `py_compile` and pyflakes, `sh -n`, XML and JSON, nothing
  private, no Arabic in the code, the copyright line; and, by hand, the page kit and the page's script
  run under node with a stand-in jQuery - the Last error card with the catalogue's errors, and the line
  of windows cut short shown and hidden.

64 behaviours those tests cover were taken out in turn, on a copy, and the tests failed on each:
among them a guess judged as named, a connection open before the start put in a table, the WAN read
by default, `tcpdump` run without `-p`, the DPI run without `-d`, every packet of a connection kept,
the JA4's sorting, GREASE and supported_versions, an address seen again added instead of refreshed,
an alias made without Expire, one a rule names removed, Apply going on after the aliases failed, the
aliases taken out after the files, and `ndpi` removed though another package needs it. A first run
had found 7 of them untested: the tests reach 6 now, and the seventh changed nothing - a row with a
"|" in its last column is read either way. After the review of that day, each of its fixes was undone
in turn the same way - 68 changes, among them the byte cap checked only when a connection begins, the
firewall, a LAN host or ICMP put in a table, a failed ndpiReader's connections called unknown, every
interface's runs begun at once, a clock step not seen, the interfaces read once, the window files
written outside memory, a protocol table not believed used all the same, Apply leaving the classifier
running when off and an alias the model refuses saved - and the tests failed on each.

On the appliances and a plain OPNsense, the same day, from the first part's branch ([#1](https://github.com/AbdelmonemAwad/os-appcontrol/pull/1)) at
f782d49, as a user meets it: `install/install.sh`, the classifier's first windows, the page's Apply with classifying off and
then on (set through the model, then the calls Apply makes, in its order), and `install/uninstall.sh`:

- **the second XGS 3300** (OPNsense 26.7.9_1, os-xgs-npu installed) - `install.sh` ended 0 in 6 s and
  installed `ndpi-6.0.d20260909,1` itself; XGS: Application Control; the window files on a tmpfs. The
  bench machine's traffic through F2 for 75 s (HTTPS, HTTP, DNS): after two windows, of 94 connections
  88 named and 6 guessed, 5 named by their protocol alone; 18 servers in the category tables; the
  firewall's own addresses (4), addresses that are no server's (15) and a LAN host (1) kept out; 99
  category tables, their 99 aliases External with Expire 3600
  ([photograph](docs/images/measurements/phase1-install-2026-11-17.png));
- **its cost** - four TCP streams through F2 for 40 s, the CPU time taken over 30 s: with os-xgs-npu's
  flow maker on (a connection in hardware after its first packets), 940 Mbit/s, `tcpdump` 0.3% and the
  classifier 2.4% of one core, the box 99% idle; with it off (every packet through the host), 941
  Mbit/s, 6.8% and 62.9%, 85% idle; 29 MB resident; no window cut short
  ([photograph](docs/images/measurements/phase1-cost-2026-11-17.png));
- **Apply and the removal** - off: the classifier stopped, its 99 aliases out of Firewall: Aliases, its
  99 tables out of pf; on: all back; `uninstall.sh` ended 0 in 4 s: no file of the plugin under
  /usr/local, `/var/db/os-appcontrol` gone, `ndpi` removed, no tmpfs, no table, no alias, config.xml as
  before but for the saves' stamps and the plugin's own settings
  ([photograph](docs/images/measurements/phase1-cycle-2026-11-17.png));
- **the XGS 136** (OPNsense 26.7.9_1) - `install.sh` 0 in 8 s, `ndpi` installed by it, XGS: Application
  Control; no lab traffic through it: its own interfaces' 29 connections all named and none in a table -
  its own addresses (12) and addresses that are no server's (15); Apply off and on, and `uninstall.sh` 0
  in 4 s, nothing left ([install](docs/images/measurements/phase1-136-install-2026-11-17.png),
  [Apply and removal](docs/images/measurements/phase1-136-cycle-2026-11-17.png));
- **a plain OPNsense** (26.7.7, the nano image in qemu, no os-xgs-npu) - `install.sh` 0 in 10 s, `ndpi`
  installed by it, Firewall: Application Control, the window files on a tmpfs; nothing through it to
  classify; Apply off and on, and `uninstall.sh` 0 in 8 s, nothing left
  ([install](docs/images/measurements/phase1-plain-vm-install-2026-11-17.png),
  [Apply and removal](docs/images/measurements/phase1-plain-vm-cycle-2026-11-17.png)).

Found by the first run on the 3300 and fixed in that branch: the tables of aliases gone were only
emptied, so 99 stayed listed in pf after Apply off and after the removal, until the next boot. They are
taken out now, by Apply, `uninstall.sh` and the package's `post-deinstall.sh`, and the runs above found
none left.

Not tested: the page in a browser, an address expiring, beyond 1 Gbit/s (above).

On 2026-11-20, from the branch of the second part, away from an appliance - its checks, run under Python
3.14 and PHP 8.5, and the first part's run again beside them, all passing:

- **the cut** - `tools/test-cut.py`, 42 checks, with a stand-in `pfctl` and a stand-in of os-xgs-npu's
  `hwdrop.py`, loaded from a folder of its own as the real one is: pf's states as `pfctl -ss -vv` writes
  them - IPv4, IPv6, a state after NAT with its original ends, one written with `<-`, its age, one over;
  a connection's states those holding both its ends, of its protocol, made no later than its first packet
  and not over - not another client of the same server, a UDP state on the same ends, one over, nor a
  later connection on the same ends; each killed by its id; `hwdrop.drop_ends()` asked once, before the
  first kill, with each state's ends and its protocol; without os-xgs-npu, pf alone; a hardware step that
  fails, or is past its deadline - left there, no second one beside it - "unknown", the pf cut done at
  once; the module search path as it was; what the coprocessor dropped written down, the latest 10,000,
  and nothing when it dropped none; the hand-back of an application no longer blocked - unchosen, its
  alias gone, classifying off - by its servers, less a server an application still blocked holds; a
  hand-back that fails kept for the next; os-xgs-npu gone since; the command line's answers, one run at
  a time, and a fault of its own said, never raised;
- **the block rules** - `tools/test-rules.php`, 17 checks, with stand-ins for OPNsense's Firewall Plugin
  and Alias model: two rules, IPv4 and IPv6, for each application blocked - block, inbound, quick, to its
  table, on no interface, priority 1, described with its name, logged as the setting says - and none for
  one not chosen, one not applied yet, an alias switched off, a category's, an owner's alias of the same
  name, or one not External; none with classifying off or nothing chosen; the start at boot as it was;
- **the classifier** - `tools/test-classify.py`, 196 checks, 39 of them new: the settings read; a table
  for each application blocked; what is blocked - chosen, its alias there, classifying on; what is
  remembered kept as its two ends packed, read back as they were; in a window,
  a connection of a blocked application queued for the cut after its server is in its table - not a
  guess, one not begun here, or one to a LAN host - and of the protocol carrying it; nothing cut for one
  chosen and not applied yet; the others remembered, the latest of them for a day - not one seen to end,
  nor a UDP question and its answer;
  an application blocked later cut at once from what is remembered, its servers put in its table; what
  waits for a cut kept to its bound, and said; `cut.py` run beside the capture - its answer counted, per
  application too, at most 5,000 a run, one run at a time, one past its time stopped, one that cannot be
  run or whose answer cannot be read said; a run of the service with an application blocked, its
  connection cut; one in which it becomes blocked by a SIGHUP, its remembered connection cut without a
  restart; a service waiting for what it needs looking again at a SIGHUP; `status.py`: blocked or chosen
  and not applied yet, the connections cut, the packets of its two block rules and of no other rule
  naming its table, and os-xgs-npu's *Cut in hardware*;
- **the page's API** - `tools/test-mvc.php`, 19 checks: Apply reads the classifier's settings again
  instead of restarting it, then hands back from hardware and passes the count on;
- **the installation** - `tools/test-install.py`, 39 checks: the removal - `uninstall.sh` and the
  package's `pre-deinstall.sh` - hands back from hardware once the aliases are out, while `cut.py` is
  there; `rc.d/appcontrol reload` sends the running classifier a SIGHUP, and starts one not running;
- **the strings** - 171 the GUI shows, every one in `source.json`; 14 of the 16 new wait for their Arabic
  in opnsense-arabic;
- **the rest** - `tools/check-uninstall.sh`, `php -l`, `py_compile` and pyflakes, `sh -n`, XML and JSON,
  nothing private, no Arabic in the code, the copyright line; the page kit ("kit"), and the page's script
  run under node with a stand-in jQuery: the line of what is blocked, with *Cut in hardware* on, off and
  without os-xgs-npu, one chosen and not applied yet, and nothing blocked; the Blocked column.

45 behaviours of the second part were taken out in turn, on a copy, and the tests failed on each: among
them a connection cut by its server alone, a UDP state cut for a TCP connection, a later connection on
the same ends cut, the hardware step after the kills or with no deadline, a server still blocked handed
back, a failed hand-back forgotten, a guess cut, a blocked application's servers not put in its table,
what is remembered never forgotten or its ends packed the wrong way round, a cut run never stopped, a
SIGHUP not acted on, an owner's rule on an interface counted as the plugin's, the rules after the
owner's or outbound, Apply restarting the classifier, and the removal not handing back. A first run had
found one of them untested - an owner's alias by the plugin's kind of name whose description would
have read as an application's - and the tests reach it now.

The checks above run again the same day, with the second part's corrections, all passing:

- **the cut** - `tools/test-cut.py`, 62 checks now: a server put in its application's table before any state
  is killed only when the resolver stand-in gives that address for the name its connection carried, and not
  for a name written to another address, an address written as a name, no name, a name not answered within
  the deadline, nor a server classify.py found shared; a connection of an application no longer blocked
  left; a state made more than 5 seconds before its connection began - another device's, two hours old, on
  the ends a forged packet named - not cut; 5,000 connections against 37,000 states matched in well under a
  second; the kills stopped at the run's budget and the connections not reached given back; an os-xgs-npu
  with no `release_addresses()`, and one not loading, asked nothing - their list kept by a release; the
  servers written down with their application alone, each once; a release's own 30 seconds; a cut never held
  up by a release's lock;
- **the classifier** - `tools/test-classify.py`, 226 checks now: no server put in a blocked table by the
  classifier, a table that becomes blocked emptied once and not at a restart that finds it blocked
  before; one forged QUIC packet's address in no table, its connection queued with the name it carried;
  a server named as an application not blocked, in the same window or within the expiry, cut alone, and
  one in a blocked table so named taken out of it; a connection to an address not on the internet -
  203.0.113.0/24 standing for a site over a VPN - neither cut nor tabled, at once or when remembered;
  what waits for a cut dropped when its application is unblocked, at a window and at a SIGHUP;
  connections a cut did not reach, or one stopped at its time, queued again for a second run, then left
  and said; a connection's first packet on the monotonic clock, a clock stepped 30 s leaving two
  connections 5 s apart there; SIGHUP's handler set before anything else is loaded; os-xgs-npu too old
  for the cut in hardware said by `status.py`;
- **the installation** - `tools/test-install.py`, 40 checks now: `rc.d/appcontrol reload` mounts the
  window files' tmpfs first when it is gone, then sends the SIGHUP;
- **the page** - its script under node with a stand-in jQuery: the line of what is blocked with *Cut in
  hardware* on, off, os-xgs-npu too old and absent, the packets "since the rules were last loaded", and
  Apply's line with what the hand-back could not do; the strings - 173 the GUI shows, every one in
  `source.json`, 16 of them waiting for their Arabic in opnsense-arabic.

36 behaviours of these fixes were taken out in turn, on a copy, and the tests failed on each: among them
a server tabled whatever the resolver says, a shared one tabled all the same, an address written as a
name vouching, a table that becomes blocked not emptied, the age check one way only, no budget for the
kills, a run stopped at its time not queued again, a blocked connection to an address not on the
internet cut, what waits for an unblocked application kept, a cut holding the lock for its whole run, an
os-xgs-npu too old asked all the same, the device written down beside its server, the wall clock's time
handed to the cut, SIGHUP's handler set late and a reload that does not mount the tmpfs. The old
matching, every state against every connection, put back: the timing check alone failed.

On the appliances and a plain OPNsense, the same day, after one review and one round of its fixes, from the
branch of the second part, as a user meets it - the second XGS 3300 (steps 1-5 and 7-13 of its lab), the
XGS 136 (1, 2, 3, 4, 6, 7, 8 and 13) and a plain OPNsense in qemu, without os-xgs-npu (1, 2, 3 and 13) - each
put back as found after it:

- **a stream named YouTube, then blocked** - remembered and cut at Apply, its states killed, its server
  tabled; on the wire, the client's interface got 1 MB in the 10 s before and only its other traffic after.
  Cut at a window's judgement, it was dropped on the coprocessor first (dropped by verdict +1) and no frame
  of it reached the host in the 15 s after, on both appliances; with *Cut in hardware* off, pf's cut alone
  stopped it all the same;
- **forged names** - www.youtube.com written to example.com's address, and a QUIC Initial to Cloudflare's:
  cut alone, never tabled, example.com still answering;
- **shared addresses** - a Search front end kept out of the table, and one already in it taken out;
- **the rest** - a routed private host's SSH session not cut with SSH blocked; `cut.py` on a batch of 13,574
  pf states in 0.76 s on the XGS 136; the clock stepped 30 s forward, still cut; the classifier started
  without its tmpfs, the page's Apply mounting it; classifying off, and the removal, leaving no rule, no
  process and no tmpfs.

Found by that lab and fixed in the branch before it merged: the tables of aliases gone were left in pf at
Apply and at the removal when the filter reload had not finished. Apply and `uninstall.sh` now wait for pf
to let go of them; tried again, 100 killed, none left. Recorded as found: at Apply on the second XGS 3300
nothing is dropped in hardware - the Apply reloads the filter, and os-xgs-npu's hook discards every flow
in hardware then, so the cut is pf's; on the XGS 136 the flow was still there and was dropped.

Not run: its page in a browser (the pictures, taken with the others).

On 2026-11-20, from the branch of the third part, away from an appliance - its checks, run under Python
3.14 and PHP 8.5, and those of the first two parts run again beside them, all passing:

- **the Suricata rules** - `tools/test-suricata.py`, 42 checks, new: a name of each shape nDPI writes - a
  name, a last dot, a last hyphen, a first hyphen, both - in each of the four places, as its options are
  written, and what they take run against 19 host names the same as nDPI's own `ac_domain_match_handler()`,
  written again in the test, takes; `nocase` everywhere but `http.host`; a name of other characters refused;
  a source as Suricata writes addresses - any, an interface's networks without link-local, several at once,
  an alias with an entry written with `!` taken out, inverted - and why one cannot be: not read, holding no
  address, the firewall itself; the message without quotes, backslashes or semicolons; each rule's lines -
  its protocol, its names, drop for Block and alert for Alert, its sids - or why none; the plugin's own
  template rendered, every line well formed, under Suricata's limit, its sid its own, the `http.host` line
  without `nocase`; the file written in one step, not again when nothing changed, removed when classifying
  is off or no rule gives a line, left as it was when config.xml or the template cannot be read; a line past
  the limit taking its rule out; the command line's answers;
- **the classifier and the tables** - `tools/test-classify.py`, 274 checks, 48 of them new: the rules read
  from config.xml, numbered, one of another action or with no source switched off; a table for each rule's
  application; whom each application is blocked for, and when one block reaches every device another does;
  a source's elements resolved - an interface's networks from `ifconfig -a`, an alias's table from pf with
  its `!` entries, the firewall itself refused; a window with a rule of the guests: a guest's connection
  queued for that rule, a LAN device's remembered; every device but an alias's; an alias pf holds no table
  for cutting nothing, said once; nDPI's application before the protocol carrying it; a server shared with
  an application blocked for other devices cut alone, not tabled, or taken out of the table - and left where
  both blocks reach the same devices; the rules changed - what waits dropped once its device is no longer
  of the source, what is remembered cut for the new source's devices alone; cut.py's count per rule; a SIGHUP reading the
  interfaces and the sources again; `status.py rules` - each rule's state, its cuts, its Suricata lines, the
  Intrusion Detection's state; the Applications tab with an application blocked by rules alone; the host
  table read from `--protos-dump 1`;
- **the cut** - `tools/test-cut.py`, 64 checks: a connection cut for its rule while that rule blocks it,
  counted for it; one of every device whose application only a rule blocks, and one whose rule is gone, left;
- **the block rules** - `tools/test-rules.php`, 23 checks: a block rule of the Rules tab from its source
  alone - an interface's network, an alias inverted, several at once - after those of *Blocked
  applications*, described with the source as the pages name it; none for an Alert rule, one switched off,
  one of another action, with no source, or whose application has no table;
- **the page's API and the model** - `tools/test-mvc.php`, 28 checks, and `tools/test-model.php`, 7, new:
  Apply writing the Suricata rules after the filter and running `ids reload` when they changed, taking them
  away when classifying is off even with the aliases not written; the Rules grid's rows and its calls on
  `rules.rule`; the source selector's networks and aliases; a source refused - the firewall itself, an
  address of its own, a table of this plugin's, any with others, an inverted source of several items or of
  any - on its own field, a rule unchanged not looked at;
- **the installation** - `tools/test-install.py`, 44 checks: the Suricata rules written by `install.sh`
  and the package's `post-install.sh`, `ids reload` when they changed; the rules file - a half-written one
  too - taken away by `uninstall.sh`, the package's `pre-deinstall.sh` (not in an upgrade) and
  `post-deinstall.sh`, then `ids reload`; the template laid down and removed;
- **the strings** - 221 the GUI shows, every one in `source.json`; 27 of the 48 new wait for their Arabic in
  opnsense-arabic, with the second part's 16;
- **the rest** - `tools/check-uninstall.sh`, `php -l`, `py_compile` and pyflakes, `sh -n`, XML, JSON and the
  workflow's YAML, nothing private, no Arabic in the code, the copyright line, the page kit ("kit"); and, by
  hand, the page's script run under node with a stand-in jQuery, 23 checks: the Rules grid's formatters - the action,
  the source by an interface's name and inverted, what a rule does now - the Intrusion Detection's line,
  the line under the cards with block rules, Apply's answer with the Suricata rules written, taken away or
  failing.

55 behaviours of the third part were taken out in turn, on a copy, and the tests failed on each: among
them an Alert rule taken for a block, a rule from any not every device, one block taken to reach what
another reaches the wrong way round, a table's `!` entries taking nothing out, an inverted source taken as
it is, the protocol before nDPI's application, a shared server judged without whom its blocks reach, what
waits for a cut not looked at again by its device, the rule not handed to the cut, a connection of a rule
gone cut all the same, a name matched with no boundary before it, a last dot taking any labels after it,
an inverted source written for Suricata without `!`, Alert written as drop, the file written again when
nothing changed, a line past the limit left in, an inverted source given to pf without its `!`, `ids
reload` not asked when the rules changed, the firewall itself taken as a source and `uninstall.sh` leaving
the rules file. A first run had found one of them untested - `nocase` on the `http.host` line a rule gets,
which Suricata refuses - and the tests reach it now.

The checks above run again the same day, with the third part's corrections, all passing, and each new one
failing without its correction:

- **the block rules** - `tools/test-rules.php`, 26 checks now: an address or a network written by hand in its
  own family's rule alone, inverted the other family's from any, and no registered rule holding an address of
  the other family - pfctl refuses such a rule and with it the firewall's whole ruleset;
- **the Suricata rules** - `tools/test-suricata.py`, 80 checks now: each line's destination and source read as
  Suricata reads an address group - the destination the internet alone, none of the firewall's addresses,
  its networks or the blocks that are not the internet's; no source holding a firewall's address, any every
  address but them, a network holding one as an exception; a whole family negated never written; the rules
  last applied resolved again - an alias whose table changed, a new prefix, a name more in nDPI's table - and a
  rule changed and not applied not coming in; a reload that failed asked for again; one writer at a time,
  through files of their own; Suricata's own
  test, a stand-in refusing a line, failing, or not there; a sid kept as the rules change around it, two
  meeting taking the next free; part of a source not read giving the rest; a comment line kept on one line;
  OpenVPN's group;
- **the classifier and the page's state** - `tools/test-classify.py`, 290 checks now: `suricata_rules.py` run
  as the service starts and every SURICATA_EVERY seconds, its problems the last error; cut.py given the
  policy the service holds, written again at a SIGHUP while a run goes; each rule's state against what was
  applied - changed, not applied yet; acting on none, its source not read or empty - and the rules deleted
  since; the Intrusion Detection's interfaces and whether one is internal; an interface group's networks; a
  connection cut another way asked again whether its server is shared; an alias that gains a device; the
  interfaces kept when config.xml cannot be read; an empty switch read as PHP reads it;
- **the cut** - `tools/test-cut.py`, 71 checks now: judged by the classifier's policy - a rule switched off and
  not applied still cutting, one not applied not - with its rule's source resolved again, another rule of its
  application taking it, a change while the run goes judged before the kills; what is dropped written down
  with its rule, and a rule removed while another blocks its application handing back what no block holds -
  nothing when the application is blocked for every device since;
- **the model and the page's API** - `tools/test-model.php`, 9 checks, and `tools/test-mvc.php`, 29: an
  address config.xml gives the firewall, written by hand, refused as the firewall itself; the selector's
  labels escaped; the lines Suricata refused passed to the grid;
- **the installation** - `tools/test-install.py`, 47 checks now: the removals asking for `ids reload` when only
  the installed copy is left, and taking away a writer's half-written file;
- **the strings** - 231 the GUI shows, every one in `source.json`; 35 of the third part's wait for their Arabic
  in opnsense-arabic, with the second part's 16;
- **the page**, by hand, its script under node with a stand-in jQuery, 33 checks, the 11 of this round failing
  on the page as it was: a rule changed and not applied, one acting on none, the lines Suricata refused, the
  Intrusion Detection's interfaces, its test failing, the rules deleted since, the tab read again with the
  grid, each tab's Apply its own answer, the selector's labels made plain once, single host and any kept
  alone; and 16 probes, one for each fix, failing on the branch before the fixes and passing after.

On the appliances and a plain OPNsense, the same day, after one review and one round of its fixes, from the
third part's branch ([#3](https://github.com/AbdelmonemAwad/os-appcontrol/pull/3)) at aabd83a, as a user meets it - the second XGS 3300 (points 1 to 20), the XGS 136 (1, 2, 3, 5, 6, 9,
11 and 18) and a plain OPNsense in qemu (1, 2, 3, 5, 7, 18 and 21 to 23), driven through the calls the page
makes, each box put back as found after it:

- **the base rule, Block YouTube from the clients' network** - three pf rules (IPv4 and IPv6 from the
  interface's network, and `fe80::/10`), "in force" in the grid; `appcontrol.rules` with four lines for
  each of the nine names nDPI knows YouTube by (36), every destination leaving out the box's own addresses
  and its networks, every source the network but the box's address there, each sid its own in the
  plugin's range - on all three;
- **sources typed by hand** - an IPv4 address in an inet rule alone, an IPv6 network in an inet6 rule alone,
  an inverted one as `! the address` in IPv4 and from any in IPv6; pf loaded them with no `rules.error`, a
  change in Firewall: Rules applied after them, and the box's own address was refused as a source - on all
  three;
- **Suricata** - in IDS mode on the clients' interface, `installed_rules.yaml` listing the file, Suricata's
  own test of it loading its 36 lines with none failed, no error of the plugin's in its log; the write with
  Suricata's test took 0.3 to 0.4 s at Apply and the Intrusion Detection's reload 0.1 to 0.3 s - on all three.
  Every shape of line a rule can take, 94 lines (the second XGS 3300): all loaded, none failed; a source
  holding no device's address writes no line and the grid says so;
- **a device of the source**, on the guests' network - TLS and QUIC alerts in eve.json, one a minute at most,
  the QUIC Initial's among them; the stream cut 67 to 68 s after its start and counted for its rule; a second
  connection refused, its server tabled once the resolver vouched for it - on all three. With *Cut in
  hardware* on, dropped by verdict and no frame of the server's reaching the host in the 15 s after the cut,
  on both appliances; off, nothing dropped in hardware and pf's cut alone;
- **a device outside the source** - not cut and no alert; every device but an alias holding the client let
  the client through (the second XGS 3300 and the plain OPNsense);
- **where an alert comes from** (the second XGS 3300) - a `dns.query` alert for a question to a public
  resolver and none for one to the firewall's own; an `http.host` alert for a plain HTTP request;
- **a protocol**, Alert SSH - one alert a minute for two exchanges with github.com, nothing cut, no pf rule
  (the second XGS 3300 and the XGS 136); none for an exchange with the firewall itself on the second XGS
  3300 - on the XGS 136 that exchange could not be made, its SSH not answering on the guests' interface;
- **sources kept current** (the second XGS 3300) - an alias's new address in the file within 5 minutes (232
  s); a host alias resolved again by OPNsense, and the file following it (580 s); a refresh with nothing
  changed reloading nothing. On the plain OPNsense, an IPv6 prefix changed, and the source following it
  within 5 minutes (188 s);
- **the tab** (the second XGS 3300 and the XGS 136) - "changed, not applied yet" for a rule added or switched
  on, pf and the file as before until Apply; a rule deleted acting until Apply, and said so; the line naming
  the Intrusion Detection's interfaces, and its warning when none of them is internal;
- **IPS on the plain OPNsense** - in IPS mode on the guests' interface, the firewall's web GUI, SSH, DNS and
  a DHCP lease and its renewal still answered from that network, and YouTube's TLS handshake to the
  internet was dropped by Suricata within a second, before any window was judged. With the Intrusion
  Detection on WAN alone, the firewall's own DNS and NTP answered and nothing alerted on its own addresses;
- **the Intrusion Detection's own controls** (the second XGS 3300) - a line of the file switched off there
  stays off, keeping its sid, after another rule is deleted and applied; and a policy of the Intrusion
  Detection's whose action is drop takes an Alert rule's lines too - they were installed as drop (recorded);
- **part of a source that cannot be read** (an alias gone, the second XGS 3300) - pf and the file act on the
  rest, and the last error says so;
- **the hand-back** (the second XGS 3300) - what two rules dropped in hardware recorded with each rule; at
  Apply, the deleted rule's row let go - its flow already gone from hardware with the filter reload, as on
  that appliance it goes - and the other rule's row kept;
- **its cost** (the second XGS 3300) - a rule of AmazonAWS wrote 8 lines (the fix round had counted 4,896);
  Apply's write with Suricata's test 0.4 s and the reload 0.2 s; Suricata's resident memory 84,316 KiB
  before and 84,356 KiB after; the classifier, with three alias rules, 0.2% of one core over 120 s; a
  refresh with nothing changed 0.6 s, 0.21 s of processor and 23,444 KiB at its peak;
- **the boot** (the second XGS 3300) - after a reboot, the classifier's start wrote `suricata.json` and the
  rules file, and `installed_rules.yaml` listed it;
- **the upgrade from the second part** (the second XGS 3300) - its `pre-deinstall` did nothing under
  `PKG_UPGRADE`, the classifier restarted on this part's code, the aliases and tables kept with their
  addresses, the second part's row read as every device's and handed back once YouTube was blocked from a
  rule's source alone;
- **the removal** - a rule switched off taking its lines away; classifying off removing the file;
  `uninstall.sh` leaving no rules file, no pf rule and nothing of the plugin's, Suricata running as before -
  on all three;
- **the page** (the second XGS 3300) - every phrase the pictures show in the installed page (17 of 17).

Not run: an interface group as a source (point 12) - no OpenVPN or WireGuard instance on the lab's boxes to
group; and its page in a browser (the pictures, taken with the others).

The XGS 136's boot (point 17) ran on 2026-11-29, from this plugin's 1.0.0 installed by its `install.sh`,
with the base rule applied: after the reboot `suricata.json` was written again, the rules file was kept as
it was (the same md5), the classifier's start was in the system log and `installed_rules.yaml` listed the
file; 8 minutes after the boot the platform showed no fault.

On 2026-11-20, from the branch of the fourth part, away from an appliance - its checks, run under Python
3.14, PHP 8.5 and node 24:

- **the rules with a gateway** - `tools/test-gateways.py`, 51 checks, os-useridentity's own test on this
  plugin's names, on config.xml written there, `pfctl -v -s rules` and sysctl's lines as FreeBSD writes
  them, and stand-in pfctl and sysctl programs: a rule of Firewall: Rules found in pf by its uuid - in
  force with route-to, loaded without it, not loaded, pf not read - its lines' connections and counts
  summed and a rule without a label between them not counted; a rule switched off, a block and a reject
  rule, IPv4 and IPv6 in one rule - in force by its gateway's half, the other family said - a gateway and
  a group of the other family - a group as OPNsense 26.7 saves it and as before - a gateway of the older
  gateways section and one config.xml does not hold, a table switched off, a table on the other side, a
  gateway switched off, of the other family too, an inverted table, a table among other items; rules that
  are not the plugin's matter left out; the older rules of the filter section, judged by config.xml
  alone; pf's order - several interfaces, an interface group by its sequence, one interface, the older
  rules after those of Firewall: Rules - and the interfaces by their names; the counts; the drivers'
  counts of a rule's gateway on the XGS 3300 and the XGS 136, a driver without them and none; the
  programs' answers and failures, and the script run whole, printing JSON and exiting 0, and asked for
  the hardware alone;
- **the page's script for them** - `tools/test-gateways-page.js`, 14 checks under node: each state and
  problem in its words, IPv4 and IPv6 in one rule among them, the tables, the rule linked, a group said,
  and the line under the grid - a driver that keeps a rule's gateway with its counts, one that does not
  warned in full, none silent;
- **the page's API** - `tools/test-mvc.php`, 35 checks now: the grid of the rules with a gateway, each
  rule linked to Firewall: Rules by a uuid alone, its interfaces by their names, a state or a problem
  not known not passed on, no answer; the hardware alone, asked of sysctl alone;
- **the strings** - `tools/check-strings.py`: 23 strings new to `source.json`, 16 of them waiting then for
  their Arabic in opnsense-arabic; since then, each of the 266 strings the GUI shows has its Arabic there
  (the checks on main of 2026-12-21);
- **the rest** - the other checks as on 2026-11-20 above, each passing, and `php -l`, `py_compile` and
  pyflakes, `sh -n`, XML and JSON, nothing private, no Arabic in the code, the copyright line, and the
  page kit.

On the appliances on 2026-11-22, from the branch of the fourth part before the fix below, with
os-useridentity's third part, as a user meets it - both plugins installed by their `install/install.sh` on
a box without them, a gateway added for the lab and the lab's own hosts on the LAN bridge (a client, the
main route's next hop and the gateway's), each box put back as found after it:

- **the install** - `install.sh` exiting 0 with nDPI brought by it, `configctl appcontrol gateways` giving
  JSON, the hardware line alone - the driver of each keeping a rule's gateway - and the page compiled with
  its phrases - on the second XGS 3300 and the XGS 136;
- **a rule any to `appcontrol_Zoom` by the lab's gateway** - in force, its interface by its name, route-to
  on its label in pf - on both; the table in the source said (the second XGS 3300);
- **traffic by an application's gateway, at pf's level** - on the second XGS 3300, a client on the bench
  network sent a ClientHello naming zoom.us: its server joined `appcontrol_Zoom` 44 s after it (16 s a
  second time), a connection opened before kept the main route (62,520 bytes more by it, none by the
  gateway), a new one went by the gateway (208,400 bytes), and nothing was cut. On the XGS 136, the table
  filled by pfctl in the classifier's stead: an open connection kept the main route, a new one went by
  the gateway (208,400 bytes), the grid gave 1 state and 386 packets, and with the address taken out a
  new connection took the main route;
- **the page's API** - the grid in pf's order, the interfaces by their names, the states and problems as
  configd gives them, 1 state and 400 packets after a connection (the second XGS 3300);
- **the removal** - `uninstall.sh` exiting 0 on both, nDPI removed by it, nothing of the plugin's left.

Not passed that day: the classifier never put the server in the table on the XGS 136, nor on the second
XGS 3300 with the gateway on the clients' own network - nDPI only guessed TLS; and on the XGS 136 a rule
the default LAN rule shadowed was said in force. Both are fixed below.

Found by the lab of 2026-11-22 on the second XGS 3300 and fixed in that branch: a connection routed back
out of the interface it came in on - to a gateway on the clients' own network - was read twice by the
capture, so nDPI only guessed a ClientHello in two segments and its server joined no table
([above](#how-a-connection-is-named)). `tools/test-classify.py`, 297 checks now, 5 of them new: such a
connection over IPv4 and IPv6 kept and counted as when captured once, its ClientHello read; a packet sent
again with the TTL it had, and a copy later than 10 ms, the connection's own.

On the appliances on 2026-11-29, from that branch with that fix and before the fixes below, with
os-useridentity's third part and os-xgs-npu 0.2.0-alpha.1.3 as XGS: Updates installs it, as a user meets
it - the installs of 2026-11-22 removed by their own `uninstall.sh` first, each box put back as found
after it, os-xgs-npu's `verify.sh` as at the start (10 passed, 0 failed, 1 worth a look on the second XGS
3300; 15, 0 and 1 on the XGS 136):

- **in hardware** (the second XGS 3300, the client on the bench network, the far end beyond the box on
  the XGS 136) - a rule any to `appcontrol_Zoom` by the box's gateway to the XGS 136, in force. A 60 s
  connection opened before the server was in the table kept the main route to its end (887.2 Mbit/s,
  all of it on the main route's link). A ClientHello naming zoom.us put the server in the table 30 s
  after it; the next 20 s connection went by the gateway at 919.2 Mbit/s - 2,403,706,304 bytes on the
  gateway's link at the far end, none on the main route's - its 2 flows in hardware and the driver's
  count of connections by a rule's next hop 2 more. Nothing was cut; the table in the source said;
- **a name a device wrote, on the XGS 136's LAN bridge** (the lab's hosts, pf's level) - a ClientHello
  naming zoom.us to a server that sent no ServerHello put it in `appcontrol_Zoom` 8 s after it, named
  and not guessed, with the echoes counted (21, then 36): the case that failed there on 2026-11-22. With
  the classifier filling the table, a connection opened before kept the main route, also a minute later,
  nothing cut; a new one went by the gateway (208,560 bytes, 160 by the main route), the grid giving 1
  state, 400 packets and 324,800 bytes; with the server taken out, a new one took the main route;
- **the removal** - `uninstall.sh` exiting 0 on both, nDPI removed by it; on the second XGS 3300 a table
  was left in pf (below).

Found by the lab of 2026-11-29 and fixed in that branch, checked away from an appliance:

- **a table a replaced rule still holds** - on the second XGS 3300 `appcontrol_Zoom` stayed in pf with its
  address after `uninstall.sh`: a gateway rule taken out a minute before still held it, past the 30
  seconds the removal waited. pf keeps a rule the filter reload replaced while a connection it made is
  open. The removal, the package's `post-deinstall.sh` and Apply's `tables.py flush-gone` now kill every
  table of the plugin's whose alias is gone, held or not, and wait for nothing: on FreeBSD 15.1 a kill
  empties such a table at once, and pf drops it 15 to 20 seconds after the rule's last connection ends.
  `tools/test-install.py` 47 checks; `tools/test-classify.py` the held table killed, pf read once;
- **the interfaces at Apply** - the classifier followed an interface chosen in Settings only at the next
  window's close, 31 seconds after the Apply there; it follows it at Apply now. `tools/test-classify.py`,
  299 checks, one new: the capture moved before any window closed;
- **a rule shadowed** - on the XGS 136 the page said a gateway rule was in force while the default LAN
  rule, which pf held before it, took its connections by the main route, as on 2026-11-22; the page now
  says so and links that rule ([above](#a-rules-gateway-by-application)). `tools/test-gateways.py` 61
  checks, 10 of them new; `tools/test-gateways-page.js` 29; `tools/test-mvc.php` 36; one string new to
  `source.json`, its Arabic in opnsense-arabic.

On the second XGS 3300 on 2026-11-30, from that branch after those fixes, with os-useridentity's, as a
user meets it - the lab's own hosts on the LAN bridge as the far end, the box put back as found after it,
`verify.sh` 10 passed, 0 failed, 1 worth a look as at the start:

- **the interfaces at Apply** - status.json went from the 9 interfaces read with no settings to the one
  chosen 0.4 s after Apply's reload, 33.1 s before the next window would have closed; a ClientHello
  naming zoom.us then put its server in `appcontrol_Zoom` 42 s later, named and not guessed;
- **a rule shadowed** - four rules, two of each plugin's, on the LAN and on the bench network, put below
  their interface's broad pass rule: configd and the page's API both said each in force with the problem
  shadowed, that rule's description and its link; moved above it, none;
- **Apply with a table held** - two connections still held `appcontrol_Zoom` by a gateway rule taken out;
  with Zoom no longer chosen, Apply's `configctl appcontrol flush` killed the table, and `pfctl -s Tables`
  no longer listed it while the connections went on;
- **the removal with tables held** - four connections, two under each of two rules taken out, one rule
  of each plugin's: `uninstall.sh` took 5.0 s (35 s on 2026-11-29) and left no table of the plugin's in `pfctl -s Tables`;
  the held ones left pf once their connections ended.

On the XGS 136 on 2026-11-30, from that branch after those fixes, with os-useridentity's, as a user meets
it - the installs found on the box removed by their own `uninstall.sh` first (4 s each, nothing left),
the lab's own hosts on the LAN bridge, the box put back as found after it, `verify.sh` 15 passed, 0 failed,
1 worth a look as at the start; run twice the same day, the second time after a fix to the lab's own
steps, with the same results:

- **the install** - `install.sh` exiting 0 in 7 s, the page compiled with its phrases, a rule any to
  `appcontrol_Zoom` by the lab's gateway in force with one IPv4 route-to line;
- **the interfaces at Apply** - the capture moved to the one interface chosen 0.4 s after Apply's reload
  (0.6 s the second time), before the next window closed; a ClientHello naming zoom.us then put its
  server in `appcontrol_Zoom` 26 s later (36 s), named and not guessed, the echoes counted;
- **a rule shadowed** - a rule of each plugin's below the default LAN rule: configd and the page's API
  both said each in force with the problem shadowed, that rule's description and its link, and a new
  connection to each table went by the main route (208,400 bytes, none by the gateway) under the default
  rule's label. Above it, none said, and a new connection went by the gateway under the lab rule's own
  label (208,442 and 208,400 bytes). At the default rule's own sequence pf held one lab rule before it
  and the other after it: the page said shadowed for the second alone, and the connections went so;
- **the removal with tables held** - four connections, two under each of two rules taken out, one rule
  of each plugin's: `uninstall.sh` took 4.7 s (4.4 s) and left no table of the plugin's in
  `pfctl -s Tables`; the held ones left pf within 90 s, once their connections ended.

Not run for the fourth part: a connection in hardware through the XGS 136 by a rule's gateway - it needs a
second test address on the lab's link to the XGS 136; the install and removal on a plain OPNsense - its
lab VM was not started; and the page in a browser (the pictures, taken with the others).

Tested by the checks against stand-ins for OPNsense, pf and Suricata (2026-12-27), and most of it on two
firewalls since (below): what an Apply says of a filter reload that did not load, of a reload of the Intrusion Detection that failed
and of a call that failed itself (`tools/test-mvc.php`, `tools/test-page.js`, new: the page's whole script
under node); a reload of the Intrusion Detection due until it was done, and one at a time
(`tools/test-suricata.py`, `tools/test-classify.py`); the Suricata rules where nDPI's list is not there, or
holds no name (`tools/test-suricata.py`); a setting another page saves while Apply writes the
aliases (`tools/test-aliases.php`); the connections a cut gives back where pf's states could not be read
(`tools/test-cut.py`); an application chosen that nDPI's list does not hold (`tools/test-model.php`, and
OPNsense 26.7.11's own field classes); a blocked application's table left as it is after an error that ended the
classifier, and a capture that waits to be started again while the clock is set back (`tools/test-classify.py`);
and what an installation says of a filter reload that did not finish, and a removal of the rules it leaves in pf
or in the Intrusion Detection (`tools/test-install.py`).

On an XGS 3300 with OPNsense 26.7.11, on 2026-12-28, beside 1.0.3 and with the page's own buttons, one
application blocked in Settings and one by a rule of the Rules tab: an Apply whose rules pf refused said so in red
while the three rules of before stayed; three minutes after an error had ended the classifier the blocked
application's table was as before, where 1.0.3 had emptied it; with nDPI's list away, and with an `ndpiReader` that
answered nothing, the application stayed chosen and all 80 Suricata lines stayed through an Apply, where 1.0.3 lost
both; a reload of the Intrusion Detection that failed was said, and done by itself within six minutes, nothing
pressed; what another page saved while an Apply wrote the aliases was kept; and the removal while both refused named
the three rules left in pf and the Suricata rules still installed, and exited 1. On an XGS 136 the same day: the
refused rules, the classifier's error, the page, and what the block and the cut rely on in pf
(`tests/behaviour/`). Not run on a firewall: pf's states that cannot be read; a clock set back while a capture
waits; two reloads of the Intrusion Detection at once; configd coming back late.

config.xml while OPNsense saves it - emptied first, written when the new text is built - in the checks, not on
a firewall: `tools/test-config-read.py` asks each script that reads it with a save under way, with a file that
stays without its end and with none; `tools/test-aliases.php` finds what names an alias in the configuration
OPNsense holds, never in the file; and `tools/test-install.py` has both removals wait for a config.xml that has
its end before they take a table for one whose alias is gone.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-appcontrol`. Its releases,
each with its package, are under [Releases](https://github.com/AbdelmonemAwad/os-appcontrol/releases).

**From a checkout** of this repository, on the firewall, as root:

```sh
sh install/install.sh
```

It checks the PHP with `php -l` and the Python with `py_compile` before anything is copied, installs
the package `ndpi` when it is not there (it needs the package mirror), copies `src/` onto `/usr/local`,
puts the page in the menu (`place-menu.sh`: XGS with os-xgs-npu, Firewall without), writes the aliases,
reloads the filter and cron - a filter reload that did not finish is said - writes the Suricata rules of the
Rules tab (`ids reload` when they changed, or when one is still due), starts the classifier, and records the
commit for the self-update. Safe to run again: the settings in config.xml are kept, and where the disk has no
room for the new files, the ones before stay as they were.

`sh install/uninstall.sh` stops the classifier, takes the plugin's aliases out of Firewall: Aliases
(switched off instead where a rule or a setting still names one) - and with them its block rules -
hands back from hardware what a cut dropped there, takes its Suricata rules out of the Intrusion
Detection's (`ids reload`), takes down the tmpfs of its window files, removes its files and its state,
takes the tables of the aliases gone out of pf, and removes the package `ndpi` only when `install.sh`
installed it and no other package needs it. Where the filter reload does not load, or the Intrusion
Detection's does not finish, its rules stay in pf, or its Suricata rules there, until one does: it says which,
and exits 1. The settings - the rules of the Rules tab among them - stay in config.xml.

**From a package**, attached to each release: `tools/make-package.sh` builds it on a firewall, and
`release.yml` in a FreeBSD virtual machine for each release, as os-blocklists does. The package depends on
`ndpi`. Its installation and its removal say what the scripts above say of a reload that did not load.

## Updates

As os-blocklists: taken by hand, to this repository's **releases** - from **XGS: Updates**, its *Plugins*
tab, where an os-xgs-npu that lists this plugin is installed (0.2.0-alpha.1 or later), or by running
`/usr/local/opnsense/scripts/appcontrol/self-update.py` (`check` to ask). A release is installed only as
signed with the project's release key (`release.json` and its Ed25519 signature, the public key in
`release-keys/`), only forward, by the `install/install.sh` it carries. No cron entry runs it.

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates**, its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue. It installs the same on a plain OPNsense, where pf alone holds the tables and the page says so.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, Application Control looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl appcontrol selfcheck` runs it by
hand). Where something of a part no longer holds, that part alone is switched off - the rest of the plugin
and the traffic go on - and OPNsense's status, the bell in its header, names it, where it is in use, until a
later check passes again: within the hour, at the next boot or after the next update. Each part in use that is
switched off is an error line in the system log under `appcontrol`, which os-xgs-npu's problem reporter sends,
keeps or leaves as its owner chose.

| Part | Switched off | What it looks at |
|---|---|---|
| Application blocks | No block rule is registered and no connection is cut, a cut under way stopping there; those the coprocessor dropped for a block are handed back to the host. The page says that the blocks are off. A Block rule of the Rules tab goes on in the Intrusion Detection, which drops in IPS mode what Suricata itself names. The classifier goes on naming the applications, unless nDPI itself is missing. The table of a blocked application takes no address meanwhile and empties as its addresses expire. A connection opened meanwhile, or of an application chosen to be blocked meanwhile, is not cut later. | The block rules as OPNsense's own classes write them (each a quick block that still matches its application's table), nDPI's CSV read as the classifier reads it - a capture of a DNS question named DNS - and the firewall class the rules are registered with. |

Also looked at, each a warning in the system log that switches nothing off: nDPI's catalogue read as the
classifier reads it (`ndpi-catalogue`), by which only the tables of the categories are filled; what an Apply uses
of OPNsense's, its alias class and the filter's reload among it; while classifying is on, the
classifier running (`classifier`); the programs its configd actions, the self-check's cron entry and hooks and
rc.d/appcontrol run - each there and executable, with the interpreter its first line names (`own-commands`);
and its own files: the firewall hook, the classifier's rc.d script and the modules the classifier imports
(`own-files`).

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is, on or off,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-appcontrol/selfcheck.json`. It cannot see what no file and no command shows - how OPNsense
behaves with real traffic - which os-xgs-npu's behaviour tests look at on a lab appliance before a release
reaches anyone.

<!-- selfcheck: end -->

## Licence

BSD 2-Clause - see [LICENSE](LICENSE).
