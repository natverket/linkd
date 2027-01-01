linkd
=====

A network interface management daemon and an `ifupdown` replacement. It reads
`/etc/network/interfaces` and `/etc/network/interfaces.d/*` and applies that
configuration to the kernel. Those files are ifupdown-compatible: an
interfaces config written for Debian ifupdown works unmodified.

linkd also replaces `iproute2`: the `ip` and `route` tools are built in and
program the kernel directly. The daemon watches kernel events (interfaces
appearing, disappearing, or changing state) and supervises helpers such as DHCP
clients. It reconciles every change, whatever caused it, so `ifquery` describes
the machine as it is rather than as the configuration intended.

`linkd` is a single binary that dispatches on `basename(argv[0])`. The package
ships `ifup`, `ifdown`, `ifquery`, `ifreload`, `linkctl`, `ip` and `route` as
symlinks to it.

This repository contains the binary and its tests. Packaging and OS images
belong to whatever OS consumes it. For the internals, see
`docs/architecture.md`; for command details, `docs/ip-command.md` and
`docs/route-command.md`.


Behavior
--------

linkd talks to the kernel directly and never runs external commands such as
`ip`. It needs nothing on `PATH`, and it returns only after the kernel has
acknowledged a change, so a script does not have to sleep and retry to wait for
state to settle.

The kernel is the source of truth. The daemon reconciles every change whoever
made it: `ifup`, `ip`, a DHCP client's script, or a hotplug event. So bringing
an interface up with any of them configures it the same way, and `ifquery`
reports what the kernel actually holds.

The command tools do not require the daemon. `ifup`, `ifdown`, `ifquery`, `ip`
and `route` act on the kernel directly over netlink and work while the daemon is
stopped. The daemon exposes one thing: a control socket that accepts a `reload`
instruction, which tells it to re-read configuration and reconfigure every
interface toward it.


Configuration
-------------

`/etc/linkd.cnf`, using the same grammar everywhere:

    config_iface  /etc/network/interfaces /etc/network/interfaces.d/*.cnf
    dhcp_client   udhcpc -f -i {{interface}}

A missing file is not an error; the defaults above apply. Patterns are expanded
by `source`, so a pattern that matches nothing is fine, since a system with no
drop-ins is normal. A missing include directory is empty: patterns may name
directories that do not exist. A directory that exists but cannot be read is a
named failure.

When `/etc/linkd.cnf` does not exist, `/etc/linkd/*.cnf` is read instead. This
lets a package configure linkd for a component it ships without owning the main
config file. It is a fallback, not a merge: an explicit `--config`, or an
existing `/etc/linkd.cnf`, is the whole configuration.

`ip` and `route` read no configuration. `ifup`, `ifdown` and `ifquery` operate
only on the kernel; the interfaces files are the daemon's input, not theirs.

The interfaces files use the Debian ifupdown grammar, so an
`/etc/network/interfaces` written for ifupdown works unmodified. Besides
addressing, these option families declare devices the daemon creates and
reconciles through the kernel: `vlan-id`/`vlan-raw-device` (implied by dot
notation), `bridge-*`, `vrf`/`vrf-table`, the `vxlan-*` family, the
`bond-*` family, and the ifupdown2 link-addon directive `link-type dummy`:

    auto bond0
    iface bond0
        address 10.40.0.1/24
        bond-mode 802.3ad
        bond-slaves eth1 eth2
        bond-miimon 100

    auto vxlan0
    iface vxlan0
        address 10.41.0.1/24
        vxlan-id 4242
        vxlan-local-tunnelip 10.30.0.1
        vxlan-svcnodeip 10.30.0.2
        vxlan-physdev eth1

    auto dummy0
    iface dummy0
        link-type dummy

`bond-slaves` enslaves the listed members; bringing the interface down releases
and removes the device the stanza created. `link-type` creates a `dummy` device;
every other kind keeps its own option family, so `link-type bond` is a
configuration error rather than a second spelling of `bond-mode`.
`docs/architecture.md` lists every option and its kernel attribute.


Interface commands
------------------

`ifup` and `ifdown` set the administrative state of a link and nothing else.
They are equivalent to `ip link set <if> up|down`, need `CAP_NET_ADMIN`, and
work whether or not the daemon is running. The daemon does the rest: it sees the
link change, looks the interface up in `/etc/network/interfaces`, and applies
hooks, addresses and routes, or starts the `dhcp` client on an up and stops it
on a down. An interface that appears and is named by `auto` or `allow-hotplug`
is brought up by the daemon and configured the same way.

On a down the daemon also removes the device a kind stanza created. That is the
operator-visible result in Debian: ifupdown2 deletes the link of every kind its
addons manage, and classic ifupdown does the same for a bridge or a VLAN through
the `bridge-utils` and `vlan` post-down hooks. Ownership follows the directive,
never the name: a stanza naming a `br`-prefixed device it did not create is
configured and brought down, and the device is left in place. Interfaces the
configuration only addresses - physical NICs, `lo`, a stanza with nothing but
`address` lines - are likewise brought down and never removed, and so is any
device no stanza declares.

    ifup eth0
    ifdown eth0
    ifquery lo -a

`ifquery` is read-only: it reports the current state of an interface as the
kernel holds it, and does not consult the daemon.

`ifreload` asks the running daemon to re-read all configuration and reconfigure
every interface toward it. Kinds the configuration dropped lose their devices:
a `bridge-*`, `bond-*`, `vxlan-*`, `vlan-id`, `vrf` or `link-type` stanza owns
the device it creates, so removing the stanza releases the device's members and
removes it. Interfaces the configuration only addresses keep their kernel
state, as do devices no stanza declares. `ifreload` reports the outcome: a
failed reload exits non-zero.

    ifreload

The control socket is a unix socket at `/var/run/linkd.sock` speaking
JSON-RPC 2.0 over newline-delimited messages: a connection can carry any number
of requests and every request gets its response, so `socat`/`jq` scripts can
drive it directly. Only a peer holding `CAP_NET_ADMIN` is accepted (root
always passes), so a service granted the capability can drive the daemon
without running as root. There is no password to configure.
`server/discover` lists the methods the daemon exposes, and `linkctl` is the
generic client:

    linkctl server/discover
    linkctl reload


ip and route
------------

Both tools program the kernel directly and work whether or not the daemon is
running; the daemon picks up their changes as events.

    ip link show
    ip addr add 10.20.0.1/24 dev br0
    ip route add default via 10.20.0.254
    route add -net 10.30.0.0 netmask 255.255.0.0 gw 10.20.0.254
    route add default gw 10.20.0.254

The compatibility target is scripts: the output shapes and grammar used by
ifupdown `up`/`down` lines, monitoring scripts and provisioning tools keep
working. The full grammar, output formats and exit codes are in
`docs/ip-command.md` and `docs/route-command.md`.


DHCP
----

`iface eth0 inet dhcp` names an interface, not a process. When the kernel
reports such an interface up, the daemon spawns the `dhcp_client` command for it
and stops it when the interface goes down, whoever brought the interface up. No
client is known by name: the package that ships one ships the config naming it.
On UNOS that is busybox, which drops `/etc/linkd/udhcpc.cnf`.

`{{interface}}` is substituted in each argv element, as many times as it
appears, with the name exactly as written in `/etc/network/interfaces`. The
substitution is per element, so no shell ever sees the name.

The command must stay in the foreground: `-f` for udhcpc and sdhcp, `-B` for
dhcpcd. A client that forks leaves the supervisor holding a pid that has already
exited, so a stop cannot reach it and the detached client keeps renewing a lease
on an interface meant to be down. A client that dies is reported at once and
restarted with a bounded backoff (up to three restarts, 1s, 2s, 4s, then giving
up until the interface is next brought up).

linkd does not apply the lease. The client or its script does, and linkd
observes the result through its view of kernel state. For udhcpc that script is
`/usr/share/udhcpc/default.script`; without it a lease is obtained and nothing
is configured.


Building
--------

    make                  # build for linux-glibc-amd64
    make targets          # list available target triples
    make clean

Requires [`dep`](https://github.com/finwo/dep) on `PATH` and network access to
`git.finwo.net`.

The build runs with all compiler warnings enabled and produces the binary only
from a warning-free compile. Third-party libraries outside the project's own
orgs may mute individual warnings per source file; blanket suppression is not
used.

The top-level `Makefile` is an assembler, not a compiler. It stages a
self-contained tree by layering three things into `build/<triple>/`:

    src/              ->  build/<triple>/src      the daemon sources
    target/common/    ->  build/<triple>/         the real Makefile + .dep
    target/<triple>/  ->  build/<triple>/         per-triple overlay

then runs `dep install` inside it and builds there. `target/<triple>/` is an
extension point for a `Makefile.target`, which `target/common/Makefile` picks up
with `-include`; the one existing triple has none, so it is currently empty.
`build/` is generated and gitignored in full.

### Dependencies

`target/common/.dep` declares five libraries: `cofyc/argparse`,
`finwo/cnfparse`, `finwo/scheduler`, `kgabis/parson` and `rxi/log`. A sixth,
`finwo/buf`, arrives transitively through cnfparse's manifest. All are compiled
from source into the binary, so the result has no shared-library dependencies
and nothing is loaded at runtime.

They are fetched from branch tips rather than tags and are not checksummed, so a
build is not reproducible across upstream changes, and a checksum on a source
tarball of this repository pins its own code but not the libraries compiled into
the binary. The fix (tagging those repositories) is upstream.


Testing
-------

    ./tests/run.sh                    # unit suite: fast, never boots anything
    ./tests/run.sh --all              # unit suite, then the VM scenarios
    ./tests/integration/run.sh        # VM scenarios only
    ./tests/integration/run.sh --only 03   # one scenario by name fragment

Unit tests build the daemon and exercise it directly. Integration tests boot a
real kernel under qemu/kvm in throwaway VMs (host kernel, RAM root, no disks)
and cover what unit tests cannot reach: bring-up from a cold boot, DHCP with a
real client, interface add and remove through the qemu monitor, reload
semantics, and bridge/VLAN/VXLAN lifecycle. They assert on what the kernel
reports inside the VM.

The scenarios need a Linux host with qemu (`qemu-system-x86_64` or
`qemu-system-aarch64`, picked to match the host), a bootable kernel image, a
static busybox, `cpio`, and `modprobe`; anything missing is reported as a skip
with its reason. Both architectures run the same scenario set: x86_64 boots
q35 with e1000 NICs, aarch64 boots virt with virtio-net NICs, and on aarch64
the binaries under test come from the native `make TARGET=linux-glibc-arm64`
build.

Host specifics are parameters, never hard-coded paths:

| Variable               | Purpose                                         | Default                      |
| ---------------------- | ----------------------------------------------- | ---------------------------- |
| `LINKD_INTEG_QEMU`     | qemu system binary                              | matches host arch            |
| `LINKD_INTEG_KERNEL`   | kernel image for the VMs                        | `/boot/vmlinuz-$(uname -r)`  |
| `LINKD_INTEG_BUSYBOX`  | guest userland, a static busybox build          | first static busybox found   |
| `LINKD_INTEG_MODULES`  | module tree matching the kernel image           | `/lib/modules/$(uname -r)`   |
| `LINKD_INTEG_DNSMASQ`  | in-VM DHCP server binary for the lease test     | `dnsmasq` from standard dirs |
| `LINKD_INTEG_WORK_DIR` | parent for the scratch directories              | system temp                  |
| `LINKD_INTEG_MEM`      | guest memory MiB                                | 384                          |
| `LINKD_INTEG_SMP`      | guest vCPUs                                     | 1                            |
| `LINKD_INTEG_TIMEOUT`  | serial-console budget per VM, seconds           | 120 with kvm, 600 without    |
| `LINKD_INTEG_KEEP`     | 1: leave the scratch dir and console log behind | delete on exit               |

Each scenario prints `PASS:`/`FAIL:` assertion lines replayed from the guest's
serial console, plus an aggregate line per scenario.

