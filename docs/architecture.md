linkd architecture
==================

For anyone reading or changing daemon internals. `README.md` describes what
linkd does for operators; the command grammars are in `docs/ip-command.md` and
`docs/route-command.md`.

Data flow
---------

linkd has one write path to the kernel (`src/netlink/rtnl.c`) and one read path
back from it (`src/netlink/netlink.c`, the mirror).

    config files  ->  config core  ->  model        (daemon only)
    kernel        ->  mirror       ->  events       (daemon)
    events        ->  configure/teardown -> rtnl -> kernel
    ifup/ifdown, ip, route, ifquery -> rtnl -> kernel   (direct tools)
    ifreload, linkctl -> control socket -> reload   (daemon)

The daemon is the only component that reads the configuration files. It parses
them into a model, watches kernel state through the mirror, and runs
configure/teardown when a configured interface changes state.

The command tools reach the kernel through the same `rtnl.c` and never read
configuration or contact the daemon; the daemon learns of their changes as
mirror events. Only `ifreload` and `linkctl` connect to the daemon, to submit a
`reload`. Because every write shares `rtnl.c` and every read is a mirror event,
the daemon's view of the machine and the kernel's agree by construction.


Process shape
-------------

The daemon runs single-threaded and cooperatively. Each component is a task on
`finwo/scheduler`, a stackful coroutine scheduler: task code reads straight-line
and blocks on `sched_fd_await`, `sched_delay` or a semaphore, and switches
context only at those calls. `sched_main()` runs the task set and returns when
no task is live. There are no threads and no `poll()` fan-out of our own.

Task stacks are sized per task, not defaulted. The scheduler's POSIX default is
32 KiB, which parson's recursive-descent parsing and netlink dump buffers can
exceed on real configs; each task's peak depth is measured and its stack set
via `sched_create` with explicit `stack_size`, grown where the measurement
demands it and left small where it doesn't.

Tasks:

- mirror task: awaits the netlink socket, reads events, reconciles the model,
  and runs configure or teardown inline. Handling one interface to completion
  before the next is what keeps hook execution sequential.
- control task: awaits the unix listener; each accepted connection gets a
  handler task that answers JSON-RPC requests until the peer disconnects.
- dhcp task: awaits a `SIGCHLD` self-pipe semaphore, matches exited pids to
  interfaces, and applies the restart policy. Restarted clients run on a parked
  task each; a stop cancels it.
- signal task: awaits the self-pipes for `SIGHUP`/`SIGINT`/`SIGTERM`; a stop
  signal removes the tasks, which unwinds `sched_main()`.

Accepted connections must be blocking. The listener is non-blocking so it can
wait in `sched_fd_await`, but a non-blocking accepted fd makes a read return
`EAGAIN`, stdio report EOF, and the request reader see an empty stream.
`SO_RCVTIMEO` and `SO_SNDTIMEO` bound the wait instead.


Startup order
-------------

The order matters, so it is fixed:

    load config -> load interfaces -> open rtnl socket -> dump kernel state
    -> reconcile (configure what is already up; bring up `auto` interfaces)
    -> full resync -> publish ready file -> spawn tasks -> sched_main()

Reconcile runs the same configure procedure the event loop runs later, so boot
and runtime share one path. The rtnl socket opens before anything is applied so
the daemon's own writes come back through the mirror like any other change. The
ready file is written only after a successful resync; a supervisor restarts the
daemon otherwise. Downstream services gate on that file.


Configuration pipeline
----------------------

`src/util/config.c` is the shared parser core; `src/config/daemon.c` and
`src/config/ifaces.c` define the grammars on top of it. Only the daemon uses
this core.

- `finwo/cnfparse` tokenizes: one directive per line, a name plus argv,
  whitespace-separated, `"double quoted"` with escapes, `'single quoted'`
  literal, `#` comments.
- Dispatch uses the cnfparse registry: each namespace is a case-insensitive
  name-to-handler table. A handler consumes its directive, may read more
  directives from the stream for a stanza, and returns the first directive it
  does not claim so the parent dispatches it.
- Namespaces are interned by name: `linkd` for `/etc/linkd.cnf`, `interfaces`
  for `/etc/network/interfaces`.
- `source <glob>...` resolves relative patterns against the directory of the
  file being parsed, so nested sources keep working. A pattern that matches
  nothing is allowed.
- `source-directory <dir>` is `source <dir>/*` filtered by the run-parts name
  rule from `interfaces(5)`: only names of letters, digits, `_` and `-` are
  sourced. This skips editor backups and package leftovers. Because the rule
  also excludes `foo.cnf`, shipped configs use an explicit
  `source <dir>/*.cnf` instead, which is not filtered.
- Errors report through `cfg_error` (`config: ...` on stderr) and the library's
  `cnf_errno`/`cnf_errmsg`, and fail the parse. Parsing does not abort, so bad
  configuration fails with a message and leaves applied state in place.
- The library's per-directive budgets (`cnf_max_argc`, `cnf_max_arg_len`,
  `cnf_max_octets`) are set at startup, so corrupt input fails with `E2BIG`
  rather than allocating without bound.

The `interfaces` grammar (`src/config/ifaces.c`) targets 1:1 compatibility
with Debian ifupdown: an `/etc/network/interfaces` written for ifupdown
should work unmodified on linkd. Option families therefore follow the
conventions established by ifupdown and its companion packages
(`vlan-raw-device` from ifupdown, `bridge-*` from bridge-utils, `bond-*`
from ifupdown's bonding support, `vxlan-*` from ifupdown2), and where
ifupdown maps an option to a kernel attribute, linkd maps the same option
to the same attribute through netlink. The lists below are the supported
surface under that rule.

- `auto <if>...`, `allow-auto` and `allow-hotplug <if>...` mark interfaces for
  the daemon to bring up when they appear; `iface` stanzas describe them.
- `iface <name>` (bare) or `iface <name> inet|inet6 <method>`. Sub-directives
  belong to the stanza: `address` (repeatable, IPv4 and IPv6), `netmask`,
  `broadcast`, `gateway`, `mtu`, `hwaddress`, `vlan-id`, `vlan-raw-device`,
  `bridge-ports`, `bridge-stp`, `bridge-vlan-aware`, `vrf`, `vrf-table`, the
  ifupdown2 `vxlan-id`, `vxlan-local-tunnelip`, `vxlan-svcnodeip`,
  `vxlan-svcnodeip6`, `vxlan-mcastgrp`, `vxlan-mcastgrp6`, `vxlan-physdev`,
  `vxlan-port`, `vxlan-learning`, `vxlan-ttl`, `vxlan-tos`, `vxlan-ageing`,
  `vxlan-udp-csum`, the
  Debian/Cumulus-style `bond-mode`, `bond-slaves`, `bond-primary`,
  `bond-miimon` and the rest of the `bond-*` family under the same-named
  kernel bonding attributes, the legacy slave-side `bond-master`, the
  ifupdown2 link-addon `link-type`, and the hooks `pre-up`, `post-up`,
  `pre-down`, `post-down`, `up`, `down`.
- Dot notation implies a VLAN: `eth0.100` gets `vlan_id 100` without an explicit
  `vlan-raw-device`.
- `iface <name> [inet|inet6 [method]] inherits <template>` extends an earlier
  stanza (interface templates, interfaces(5)). The template must be a stanza
  that appears before the stanza inheriting from it; an unknown or not yet
  defined name is a parse error. The parent's options occupy the merged list
  first, as in ifupdown 0.8.41 (config.c `copy_variables`, execute.c
  `get_var`): repeated options (`address` lines, hooks, `IF_*` env entries)
  then apply in parent-then-child order, and options consumed once (`mtu`,
  `hwaddress`, the `vxlan-*` and `bond-*` scalars) take the parent's value
  where both set the same option. This makes a template strong, not a weak
  default: a child option duplicating a parent option is shadowed and unused.
  A parent option with an empty value shadows a set child value as an unset
  option (get_var returns the first entry's NULL); in linkd typed options
  without their argument are a parse error instead, so only bagged options
  can hit that case, where shadowing is identical. `family` and `method` fall
  back to the parent only where the child iface line leaves them unset. A
  template is otherwise an ordinary stanza: if its name matches a real
  interface it is applied like any other.
- `rename CUR=NEW ...` renames interfaces when a bring-up runs, before any
  procedure work, as in ifupdown 0.8.41 (main.c `do_rename`): entries whose
  `CUR` is absent are skipped, `CUR=NEW` with equal names is inert, a failed
  rename aborts that interface's bring-up, matching runs against a device
  snapshot taken before the pass, so with `rename a=b` and `rename b=c` the
  second entry stays inert until another bring-up sees `b`. A bring-up
  addressed by the old name continues under the new name. Linkd divergences:
  `CUR` is a literal name (interface-selection patterns are unsupported
  throughout linkd), a malformed argument is a parse error here rather than
  an error at the next ifup, a rename failure fails only that interface's
  bring-up instead of the whole ifup run, and applied-state bookkeeping
  tracks the renamed name (upstream keeps rename entries in the ifup state
  file, which linkd has no equivalent of).
- `no-auto-down <if>...` keeps those interfaces out of `ifdown -a`
  (interfaces(5); ifupdown 0.8.41 main.c): explicit ifdown by name still
  applies. `no-scripts <if>...` is accepted and inert: upstream uses it to
  skip `/etc/network/if-*.d` run-parts (execute.c:176), a subsystem linkd
  does not have; stanza hooks are unaffected, as upstream. The Cumulus-lineage
  keyword `logwire` is not Debian ifupdown and is rejected as an unknown
  keyword.
- Unknown and misplaced top-level keywords are a fatal parse error, as
  upstream (ifupdown 0.8.41 config.c read_interfaces_defn: a non-keyword
  first word outside a stanza is a "misplaced option" and fails the load).
  `mapping` stanzas and their `script`/`map`/`weight`/`regex` bodies are
  rejected loudly: shell map scripts have no linkd equivalent (`mapping`
  names the reason; the bodies fail as unknown keywords). `source` and
  `source-directory` load files as upstream does.
- The static procedure follows the ifupdown 0.8.41 inet/inet6 defns
  (inet.defn, inet6.defn): pre-up hooks run first and may bring the device
  into existence (slattach-style stanzas; ifup does not resolve the device
  before pre-up, verified against the real /usr/bin/ifup). Addresses apply
  with `ip addr add` semantics: broadcast defaults to the `+` derivation
  from the netmask, and explicit `+`/`-` follow compute_v4_broadcast
  (archcommon.c); `pointopoint` pairs IFA_ADDRESS against IFA_LOCAL (IPv4,
  as the inet6 defns carry no pointopoint); `scope` takes iproute2's name
  set or numbers; MTU and `hwaddress` are applied after addressing for inet
  and before it for inet6, `hwaddress` supporting `random` and dropping the
  deprecated `<class>` prefix (archcommon.c:82-113); `gateway` installs a
  default route carrying `metric` and onlink, as upstream.
- Repeating an option within a stanza: ifupdown 0.8.41 (config.c:744-757)
  joins non-hook duplicates of an option into one value separated by
  newlines, and a consumer receives the whole joined multi-line value: a
  typed consumer such as inet_pton (archcommon.c:208) fails on it, so
  upstream silently applies neither duplicate and reports no error; hook
  options stay one command per occurrence. linkd keeps the last value
  instead, for typed options and the `IF_*` bag alike: parsed values are
  validated scalars that cannot hold a multi-line value. Hooks run once per
  occurrence in stanza order, parents first under inheritance.
- A stanza with `vxlan-id` describes a VXLAN device. The configure procedure
  creates it through the kernel when the interface comes up, from the same
  attributes `ip link add type vxlan` takes (see `docs/ip-command.md`): VNI
  from `vxlan-id`, source address `vxlan-local-tunnelip`, a BUM group from
  either `vxlan-svcnodeip`/`vxlan-svcnodeip6` or
  `vxlan-mcastgrp`/`vxlan-mcastgrp6` (mutually exclusive), underlay device
  `vxlan-physdev`, UDP `vxlan-port` (default 4789), `vxlan-learning` yes/no,
  `vxlan-ttl` 0-255 or `auto`, `vxlan-tos` 0-255 or `inherit`,
  `vxlan-ageing`, `vxlan-udp-csum`; options the stanza leaves out keep their
  kernel defaults. The per-station forms `vxlan-remoteip`,
  `vxlan-mcastgrp-map`, `vxlan-remoteip-map`, `vxlan-vnifilter`,
  `vxlan-purge-remotes` and `vxlan-vni` need the bridge fdb/vni subsystems
  and are rejected at parse time. A VXLAN named by `auto` or `allow-hotplug`
  is created when the daemon brings it up, like any other device the config
  declares.
- A stanza with `bond-*` options describes a bonding master. The configure
  procedure creates the device if it is absent (type `bond`, the options as
  kind data) and otherwise applies the options to the live bond, then enslaves
  the `bond-slaves` members; `bond-mode`, `bond-miimon`, `bond-primary` and
  the remaining `bond-*` options name their kernel bonding attributes
  directly, and attribute names treat `-` and `_` as equivalent. An unknown
  bonding option or an invalid value fails the parse with a message.
  `bond-master <bond>` is the legacy slave-side form: the interface joins the
  named bond when it comes up. A bond named by `auto` or `allow-hotplug` is
  brought up like any other declared device, and members come up under it.
- `vrf-table auto` allocates a free table id; reserved ids (default, main,
  local) are rejected.
- `link-type dummy` (the ifupdown2 `link` addon directive) describes a dummy
  device, created through the kernel when the interface comes up. `link-type`
  takes `dummy` only: every other kind keeps its own option family, so
  `link-type bond` is a configuration error rather than a second spelling of
  `bond-mode`. ifupdown2 also lists `veth`, which needs a peer name the daemon
  does not read yet.


Configure and teardown
----------------------

One procedure each, driven by link-state events. Both are idempotent
reconciliations, so boot, reload and hotplug share them.

Up event for an interface named in the config:

    pre-up hooks -> create the device if the stanza declares one (vlan,
    bridge, vrf, dummy, bond with its slaves, vxlan) -> addresses, broadcast,
    gateway
    -> method: static completes; dhcp hands off to supervision
    -> post-up hooks

Down event:

    pre-down hooks -> stop dhcp client -> link down, which flushes the
    addresses and routes in the kernel -> delete the device of a kind stanza
    (a bond releases its slaves first; deleting a bridge, vrf, vlan, vxlan or
    dummy is enough, the kernel releases what hangs off it) -> post-down hooks

The same device policy covers a reload that drops a stanza. Ownership is the
stanza, not the kernel: only an explicit kind directive owns a device -
`bridge-ports` or another `bridge-*` option, `bond-*`, `vxlan-id`,
`vlan-id`/`vlan-raw-device` (dot notation counts, it states the VLAN),
`vrf-table` or `link-type`. A name that merely matches the `br` prefix is a
bridge for configuration and for creation, and is never deleted. Physical NICs,
loopback, stanzas carrying nothing but addressing, and any device no stanza
declares are brought down and left in place. Deleting a bond releases its
slaves and deleting a bridge releases its ports.

Reload:

    detach the model -> re-read both config layers -> remove the devices of
    the kind stanzas the new config lacks -> apply the new model -> free the
    detached model

A dropped stanza takes its device with it: the slaves or ports are released
first, dependents go before the devices they are built on, and an already-absent
device is not an error. A kind device that already existed when its stanza was
first read is owned in the same way. A configuration that fails to load removes
nothing. The initial apply at boot is not a reload: nothing counts as dropped
there.

`ifup`/`ifdown` reach these paths through the kernel: they set the link's admin
state, and the event loop does the rest. A hook is `execve`'d with argv from the
directive; no shell is involved. `up` and `down` are shorthand appended to
`pre-up` and `post-down`. A failing hook reports and stops the procedure for that
interface; other interfaces are unaffected.


Command tools
-------------

The tools run in the multicall binary and call `rtnl.c` directly. They do not
read configuration and do not contact the daemon.

- `ifup` and `ifdown` set or clear `IFF_UP` on one link and exit.
- `ip` and `route` implement the documented object grammar over `rtnl.c`. IPv4
  and IPv6 are both supported.
- `ifquery` reads interface state from the kernel.
- `ifreload` and `linkctl` send one JSON-RPC request to the control socket;
  they are the only tools that connect to the daemon.

`src/cli/registry.c` maps command names to entry points, registered from
constructors. `src/main.c` dispatches on `basename(argv[0])` and falls back to
`argv[1]` when the name is not a command.

Because the tools and the daemon share `src/netlink/rtnl.c`, the netlink
requests they send are the same code.


Control socket
--------------

A unix socket at `/var/run/linkd.sock` speaking JSON-RPC 2.0 over
newline-delimited messages, parsed with kgabis/parson. A connection carries any
number of requests; every request is answered with a response of the matching
id, notifications (no id) are answered with nothing. Requests, responses and
batch arrays all follow the JSON-RPC 2.0 spec. There is no handshake and no
session state: a connection is just a pipe to the same daemon.

Exposed methods live in a registry: each method is one self-contained file
under `src/ctl/` registering a `struct ctl_method` descriptor from a
constructor (`ctl_register`), the same shape as the multicall command
registry in `src/cli/registry.c`. Deleting a method's file removes it from
the socket and from `server/discover` with no other edits.

Methods are root JSON-RPC methods, called directly - there is no
`tools/call` proxy. The shape otherwise follows MCP conventions so an MCP
layer can be built on top later:

    {"jsonrpc":"2.0","id":1,"method":"reload"}
    {"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}

Errors are JSON-RPC error objects: -32600 invalid request, -32601 unknown
method, -32602 invalid params, -32000 execution failure with the reason as
message. A `params` object including `_meta` is accepted and ignored by
methods that take no input, for forward compatibility.

`server/discover` answers an MCP-style discovery result. The capability
unit here is `methods` (linkd has no tools/resources concept):

    {
      "resultType": "complete",
      "supportedVersions": ["1"],
      "capabilities": {"methods": {}},
      "methods": [
        {"name": "reload",
         "title": "Reload configuration",
         "description": "Re-read all configuration and reconfigure every interface toward it.",
         "inputSchema": {"type": "object"}},
        {"name": "server/discover",
         "description": "List versions, capabilities and methods.",
         "inputSchema": {"type": "object"}}
      ],
      "_meta": {"io.modelcontextprotocol/serverInfo":
                  {"name": "linkd", "version": "1"}},
      "instructions": "linkd control socket: newline-delimited JSON-RPC 2.0; peer must hold CAP_NET_ADMIN.",
      "ttlMs": 3600000,
      "cacheScope": "private"
    }

Each `methods` entry is built from its registry descriptor: `name`,
optional `title`, `description`, and a REQUIRED real `inputSchema` (JSON
Schema describing `params` exactly, MCP tool shape: `type: "object"`,
`properties` per argument with `type`/`description`, `required` list,
`additionalProperties: false`; a method taking no arguments declares
`{"type":"object","properties":{},"additionalProperties":false}`). There
is no schema default: a descriptor without one fails registration loudly.

Dispatch validates incoming `params` against the descriptor schema -
unknown properties, wrong types and missing required members are rejected
with -32602 - so discovery output and accepted calls cannot diverge.

`reload` re-reads all configuration and reconfigures every interface toward
it, answering `{"resultType":"complete"}` on success and a JSON-RPC error
object on failure; the daemon logs the same.

`linkctl <method> [params-json]` sends one request, prints the matching
response and closes. `ifreload` is `linkctl reload` packaged for operators,
exiting non-zero on an error response.

Access: a connection is accepted only if the requesting process holds
CAP_NET_ADMIN. The daemon resolves the peer with `SO_PEERPIDFD` (race-free
handle), reads its effective capability set from `/proc/<pid>/status`, and
verifies the bit; uid 0 always passes. A capability-granted service (systemd
`AmbientCapabilities=CAP_NET_ADMIN`) therefore reaches `reload` without
running as root. There is no password layer.


Kernel interface
----------------

`src/netlink/` is the only code that touches the kernel.

- `rtnl.c` builds requests (links, addresses, neighbours, routes, across
  tables), sends them, and waits for the kernel's ack, so an error returns the
  kernel's errno. No retry loop is needed.
- `netlink.c` is the mirror: an initial dump of links, addresses, neighbours and
  routes, then subscriptions to the RTM multicast groups. Interfaces appearing,
  disappearing, and carrier or link-state changes arrive as events. `nl_resync()`
  rebuilds the whole view; a failed resync is fatal at startup, per the readiness
  rule.
- `filter.c` decides what the mirror tracks: a set of tables, minus a
  management-VRF exclusion. The dump path and the event path call the same
  functions, so there is one copy of the policy. Table tracking follows
  VRF-master links as they appear and disappear.


DHCP supervision
----------------

`src/dhcp/client.c` runs one client per interface from the `dhcp_client`
template, substituting `{{interface}}` per argv element. Spawn is triggered by
the up event of an interface whose method is dhcp; teardown by the down event. A
client must stay in the foreground so a stop can reach it; a detached client
would keep renewing a lease on an interface meant to be down. A client that dies
is noticed through the `SIGCHLD` self-pipe and reported at once, then restarted
with a bounded backoff: up to three restarts at 1 s, 2 s, 4 s; past that it
gives up with one logged error and waits for the next up event. A client that
lived 60 s or more resets the budget; a down/up cycle, `ifreload`, or interface
reappearance starts a fresh client with the budget reset. A stop or a down
event cancels a pending restart.

The client's script applies the lease; the result enters the model through the
mirror.


File map
--------

| File                              | Role                                                             |
| --------------------------------- | ---------------------------------------------------------------- |
| `src/main.c`                      | multicall dispatch on `basename(argv[0])`, fallback to `argv[1]` |
| `src/cli/registry.[ch]`           | command name to entry-point table                                |
| `src/cli/linkd.c`                 | the daemon: startup order, task set                              |
| `src/cli/ifup.c`, `ifdown.c`      | set or clear a link's `IFF_UP` over `rtnl.c`                     |
| `src/cli/ifquery.c`               | read interface state from the kernel                             |
| `src/cli/ifreload.c`, `linkctl.c` | control-socket JSON-RPC request senders                          |
| `src/cli/ip.c`, `route.c`         | iproute2 / route(8) tools over `rtnl.c`                          |
| `src/config/daemon.[ch]`          | `/etc/linkd.cnf` grammar and defaults                            |
| `src/config/ifaces.[ch]`          | `/etc/network/interfaces` grammar and model                      |
| `src/util/config.[ch]`            | namespaces, registry dispatch, source handling, errors           |
| `src/configure.[ch]`              | configure/teardown procedures run from events                    |
| `src/ctl.[ch]`                    | control socket: listener and JSON-RPC handler (parson)           |
| `src/dhcp/client.[ch]`            | client supervision                                               |
| `src/netlink/rtnl.[ch]`           | synchronous kernel operations                                    |
| `src/netlink/netlink.[ch]`        | mirror: dump, subscriptions, events                              |
| `src/netlink/filter.[ch]`         | single policy point for tracked tables                           |
