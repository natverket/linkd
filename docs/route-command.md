linkd `route`
=============

`route` is part of the linkd multicall binary: a `route` symlink, or
`linkd route ...`. It is the BSD route(8) that ifupdown `up`/`down` lines call.
It programs the kernel directly through `src/netlink/rtnl.c`, reads no
configuration, contacts no daemon, and works whether or not the daemon is
running. The daemon picks up its changes through the mirror.

The grammar follows busybox and Debian route(8) as used by network scripts, so
`route add -net ... netmask ... gw ...` and `route add default gw ...` keep
working.


Synopsis
--------

    route [-n]
    route add [-net|-host] DEST [netmask NM] [gw GW] [dev IF] [GATEWAY]
    route del [-net|-host] DEST [netmask NM] [gw GW] [dev IF]
    route get DEST

`DEST`:

| Form                      | Meaning                                    |
| ------------------------- | ------------------------------------------ |
| `default`                 | the default route (`0.0.0.0/0`)            |
| `A.B.C.D/nn`              | a network in CIDR form                     |
| `A.B.C.D netmask M.M.M.M` | a network in classic form                  |
| `A.B.C.D`                 | host interpretation when the mask is `/32` |

`-net` and `-host` force the interpretation; without either, the destination and
its prefix or mask decide it. The family is inferred from the destination, and
IPv6 destinations use CIDR form.

The positional `GATEWAY` after `DEST` (old BSD order, `route add -net 10/8
10.0.0.1`) and the `gw` keyword mean the same thing. `dev` pins the route to an
interface.

A bare `route`, with or without `-n`, prints the kernel routing table:

    Kernel IP routing table
    Destination     Gateway         Genmask         Flags Metric Ref    Use Iface

`route get DEST` prints the kernel's resolution for one destination: the
interface, gateway and chosen source address.

Behavior:

- Output is numeric only; `route` performs no DNS, so `-n` is accepted and
  changes nothing.
- Exit codes: 0 success, 1 failure with the kernel errno on stderr, 2 usage
  error. On exit 0 the kernel has applied the change.
- Adding an existing route fails with `EEXIST` rather than replacing it. Use
  `route del` first, or `ip route replace`.

For multipath, table, or metric control use `ip route`; `route` covers the
default-gateway and network cases scripts use.


Examples
--------

    route add default gw 10.0.0.1
    route add default gw 10.0.0.1 dev eth0
    route add -net 10.30.0.0 netmask 255.255.0.0 gw 10.0.0.1
    route del -net 10.30.0.0 netmask 255.255.0.0
    route get 8.8.8.8
