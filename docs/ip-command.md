linkd `ip`
==========

`ip` is part of the linkd multicall binary: an `ip` symlink, or `linkd ip ...`.
It programs the kernel directly through `src/netlink/rtnl.c`. It does not read
configuration or contact the daemon, and it works whether or not the daemon is
running. The daemon picks up every change through its mirror.

The compatibility target is scripts: the grammar and the machine-readable output
shapes (`-o`) that ifupdown `up`/`down` lines, monitoring scripts and
provisioning tools use. This is a subset of iproute2. An object that is not
implemented returns an error naming it rather than being ignored.


Conventions
-----------

    ip [ OPTIONS ] OBJECT COMMAND [ ARGUMENTS ]

Options:

| Option           | Meaning                                      |
| ---------------- | -------------------------------------------- |
| `-4`, `-f inet`  | address family inet                          |
| `-6`, `-f inet6` | address family inet6                         |
| `-f link`        | link layer only, for `link`                  |
| `-o`             | one record per line, iproute2 oneline format |

IPv4 and IPv6 are both supported: every object command below exists in both
families with the same capability (`ip -6 addr`, `ip -6 route`, `ip -6 neigh`).
An IPv6 literal selects inet6 on its own; `-6`/`-4` set the family otherwise.
Where iproute2 has a family default for compatibility (`ip route show` printing
inet), the same default holds and the other family is one flag away.

Exit codes:

| Code | Meaning                                               |
| ---- | ----------------------------------------------------- |
| 0    | success                                               |
| 1    | operation failed; the kernel errno is named on stderr |
| 2    | usage error; nothing was sent to the kernel           |

Requests are acked synchronously, so on exit 0 the kernel has applied the
change. Errors carry the kernel's cause (`EEXIST`, `ESRCH`, `EINVAL`,
`ENETUNREACH`).


`ip link`
---------

    ip link show [dev IF]
    ip link add [link IF] [name] NAME type TYPE [ ARGS ]
    ip link del NAME
    ip link set dev IF up
    ip link set dev IF down
    ip link set dev IF mtu N
    ip link set dev IF address LLADDR
    ip link set dev IF name NEWNAME
    ip link set dev IF master MASTER
    ip link set dev IF nomaster

`show` lists interfaces with state, mtu, mac and master relationship. With `-o`
each interface is one line, fields ordered as iproute2 emits them. `dev IF`
narrows to one interface. `dev` is optional in `set`.

`add`/`del` create and remove devices through the kernel, so the types are the
ones the kernel implements over rtnl:

| Type            | Key arguments                                                |
| --------------- | ------------------------------------------------------------ |
| `dummy`         | -                                                            |
| `veth`          | `peer name PEER`                                             |
| `bridge`        | `vlan_filtering N`                                           |
| `vlan`          | `link IF id VID`                                             |
| `macvlan`       | `link IF mode MODE`                                          |
| `vrf`           | `table T`                                                    |
| `bond`          | `mode MODE` (`balance-rr`, `active-backup`, `802.3ad`, ...)  |
| `vxlan`         | `id VNI` [`remote IP`] [`local IP`] [`dev IF`] [`dstport N`] |
| `gre`, `gretap` | [`link IF`] [`remote IP`] [`local IP`]                       |

Bridge ports, bond members and VLAN parent links all attach the same way:
`ip link set dev IF master MASTER`. Device creation uses the same kernel path the
daemon uses when it brings up a configured bridge or VLAN, so a device made with
`ip` is indistinguishable to the kernel from one made from configuration.


`ip addr`
---------

    ip addr add IFADDR dev IF [label L] [scope S]
    ip addr del IFADDR dev IF
    ip addr show [dev] IF
    ip addr flush dev IF

`IFADDR` is `address[/prefixlen]`; `add` requires the prefix length. `show`
names its device with or without `dev`, matching iproute2; the object alone
(`ip addr IFNAME`) is not a form iproute2 accepts, and is not accepted here
either. `label` and
`scope` (`global`, `site`, `link`, `host`) pass through to the kernel. `flush`
removes every address on `dev`; `dev` is required, and there is no system-wide
flush.


`ip route`
----------

    ip route add DEST [via [inet|inet6] GW] [dev IF] [src ADDR] [metric N] [table T]
    ip route del DEST [table T] [via GW] [dev IF]
    ip route replace DEST [via [inet|inet6] GW] [dev IF] [metric N] [table T]
    ip route change DEST [...]
    ip route add DEST nexthop [via [inet|inet6] GW] [dev IF] [weight N] ...
    ip route show [table T]
    ip route get DEST [from SRC]

    ip -6 route add default via fe80::1 dev eth0
    ip -6 route del default
    ip -6 route show

`DEST` is `default` or a CIDR block, in either family. The route family is
`-4`/`-6` if given, otherwise the destination literal, otherwise the first
gateway literal. `table` takes a number or `main`/`local`; the default for
add/del/show is `main`. A gateway literal that contradicts the route family exits
1 with iproute2's `inet`/`inet6 address is expected`; `via inet` on an inet6
route has no on-wire form and exits 2 (`RTA_VIA` exists only for inet routes).
`show` prints one route per line with `via`, `dev` and `metric` in iproute2
order; `get` prints the kernel's resolution. Multipath `nexthop` blocks are
accepted on input and printed in iproute2's indented form. An inet6 link-local
gateway (`fe80::`) requires `dev`, which the kernel enforces.

Routes added here live in the kernel routing table.


`ip neigh`
----------

    ip neigh add ADDR [lladdr LLADDR] dev IF [state STATE]
    ip neigh del ADDR dev IF
    ip neigh replace ADDR [lladdr LLADDR] dev IF [state STATE]
    ip neigh show [dev IF]

`STATE` is `permanent`, `reachable`, `stale` or `none`; the default for
`add`/`replace` is `permanent`.


`ip maddress`
-------------

Alias: `ip maddr`.

    ip maddress add LLADDR [dev IF]
    ip maddress del LLADDR [dev IF]
    ip maddress show [dev IF]

Multicast group memberships joined on links, held in the kernel's own address
records: link multicast joins, and bridge multicast database entries.

`ip rule`
---------

    ip rule add SELECTOR [table T | blackhole | unreachable | prohibit] [priority N]
    ip rule del SELECTOR [priority N]
    ip rule show

Policy routing: `from`, `to`, `iif`, `oif` selectors choose which table the
kernel consults. The tables named here are the same tables `ip route ... table
T` writes, and the VRF tables the interfaces config allocates. The rules are a
kernel object of their own (`RTM_NEWRULE`/`RTM_DELRULE`).


Coverage
--------

`ip` covers the objects the kernel manages over rtnetlink: links (bridge, vlan,
vrf, bond, vxlan, gre and other device types), addresses, routes, neighbours,
policy rules, and multicast memberships.

Objects outside plain rtnetlink are out of scope and return an `unsupported
object` error:

| Object        | Reason                                        |
| ------------- | --------------------------------------------- |
| `tc`          | queueing discipline subsystem, not addressing |
| `xfrm`        | IPsec, a separate netlink protocol            |
| `netns`       | setns and bind mounts, not an rtnl object     |
| `userns`      | setns, not an rtnl object                     |
| `tuntap`      | /dev/net/tun ioctl, not an rtnl request       |
