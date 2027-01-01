#!/bin/sh
# 05-kinds.sh - bridge/vlan/vxlan through the daemon config path at VM scale:
# boot creation with member enslavement, then down-event teardown per the
# device policy (kind devices go, members and underlays are released, physical
# interfaces and stanza-less state survive). Complements the netns oracle
# tests, which prove attribute-level parity; this proves the event path.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
. "${HERE}/../lib.sh"

integ_setup kinds || { integ_skip_report "$INTEG_SKIP"; exit 2; }

W=$INTEG_WORK
vm_new "$W"
vm_install /bin/linkd "$INTEG_BIN"
for t in ip route ifup ifdown ifquery ifreload linkctl; do ln -sf linkd "$INTEG_ROOT/bin/$t"; done
vm_modules "$INTEG_NIC_MOD" bridge 8021q vxlan

cat > "$INTEG_ROOT/etc/linkd.cnf" <<'EOF'
config_iface /etc/network/interfaces
EOF

cat > "$INTEG_ROOT/etc/network/interfaces" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8

auto eth0
iface eth0 inet static
    address 10.95.0.1/24

auto eth1
iface eth1 inet static
    address 10.95.1.1/24

auto br0
iface br0
    address 10.95.9.1/24
    bridge-ports eth0 eth1

auto eth0.200
iface eth0.200 inet static
    vlan-id 200
    vlan-raw-device eth0
    address 10.95.200.1/24

auto vxlan0
iface vxlan0 inet static
    address 10.95.77.1/24
    vxlan-id 900
    vxlan-physdev eth0
    vxlan-local-tunnelip 10.95.0.1
EOF

vm_guest "$W" <<'EOF'
waitfor '[ -d /sys/class/net/eth1 ]' 100 || ng "second nic never probed"
linkd --ready-file /var/run/linkd.ready > /var/log-linkd.txt 2>&1 &
waitfor '[ -f /var/run/linkd.ready ]' 150 || ng "no ready file"

if waitfor 'ip -o addr show dev br0 | grep -qF "10.95.9.1/24"' 100; then
  ok "bridge stanza created br0 with its address"
else
  ng "br0 missing"
fi
ip -o link show dev eth0 | grep -q 'master br0' \
  && ip -o link show dev eth1 | grep -q 'master br0' \
  && ok "bridge-ports list enslaved both members" || ng "bridge members not enslaved"
ip -o addr show dev eth0.200 | grep -qF '10.95.200.1/24' \
  && ok "explicit vlan-id/vlan-raw-device stanza created the device" || ng "eth0.200 missing"
if waitfor 'ip -o addr show dev vxlan0 | grep -qF "10.95.77.1/24"' 100; then
  ok "vxlan stanza created vxlan0 over its underlay"
else
  ng "vxlan0 missing"
fi

ifdown br0
if waitfor '! ip -o link show br0 >/dev/null 2>&1' 50; then
  ok "down event removed the kind device br0"
else
  ng "br0 survived ifdown"
fi
ip -o link show dev eth0 >/dev/null 2>&1 && ip -o link show dev eth1 >/dev/null 2>&1 \
  && ok "released members still exist" || ng "a member was destroyed"
ip -o link show dev eth0 | grep -q 'master' \
  && ng "eth0 kept its stale master" || ok "eth0 released from the bridge"
ip -o link show dev eth1 | grep -q 'master' \
  && ng "eth1 kept its stale master" || ok "eth1 released from the bridge"

ifdown eth0.200
waitfor '! ip -o link show eth0.200 >/dev/null 2>&1' 50 \
  && ok "down event removed the vlan device" || ng "eth0.200 survived"
ifdown vxlan0
waitfor '! ip -o link show vxlan0 >/dev/null 2>&1' 50 \
  && ok "down event removed the vxlan device" || ng "vxlan0 survived"

ifdown eth0
ip -o link show dev eth0 >/dev/null 2>&1 \
  && ok "non-kind interface downed but never deleted" || ng "eth0 was deleted"
ip -o link show dev eth0 | grep -q "LOWER_UP" \
  && ng "eth0 still reports carrier" || ok "eth0 admin state is down"
ifup eth0
if waitfor 'ip -o addr show dev eth0 | grep -qF "10.95.0.1/24"' 50; then
  ok "up event reconciles addressing from the event path"
else
  ng "eth0 not reconfigured after ifup"
fi
ip -o addr show dev lo | grep -qF '127.0.0.1/8' && ok "lo untouched throughout" || ng "lo lost its address"
grep -B2 -A0 'ERROR' /var/log-linkd.txt | head -12 | sed 's/^/NOTE: /' >&3
grep -qE 'ERROR' /var/log-linkd.txt && ng "daemon logged errors" || ok "no ERROR lines in daemon log"
vmexit
EOF

vm_run "$W" -device "$INTEG_NIC" -device "$INTEG_NIC"
