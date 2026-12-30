#!/bin/sh
# 04-reload.sh - reload semantics at VM scale: dropped explicit-kind stanzas
# lose their devices, dropped name-fallback (br*) stanzas keep theirs, devices
# no stanza declares are untouched, and a reload whose config fails to load
# removes nothing while the daemon stays alive.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
. "${HERE}/../lib.sh"

integ_setup reload || { integ_skip_report "$INTEG_SKIP"; exit 2; }

W=$INTEG_WORK
vm_new "$W"
vm_install /bin/linkd "$INTEG_BIN"
for t in ip route ifup ifdown ifquery ifreload linkctl; do ln -sf linkd "$INTEG_ROOT/bin/$t"; done
vm_modules e1000 dummy bridge 8021q vxlan

cat > "$INTEG_ROOT/etc/linkd.cnf" <<'EOF'
config_iface /etc/network/interfaces
EOF

# v1: explicit kinds (br0 ports, dot-vlan, dummy) + name-fallback br7
cat > "$INTEG_ROOT/etc/network/interfaces" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8

auto eth0
iface eth0 inet static
    address 10.96.0.1/24

auto br0
iface br0
    address 10.96.1.1/24
    bridge-ports eth0
    bridge-stp off

auto eth0.100
iface eth0.100 inet static
    address 10.96.100.1/24

auto dummy0
iface dummy0
    link-type dummy
    address 10.96.9.1/24

auto br7
iface br7 inet static
    address 10.96.7.1/24
EOF

# v2: kind stanzas dummy0/eth0.100 dropped, fallback br7 dropped, vxlan0 added
cat > "$INTEG_ROOT/tmp/interfaces.v2" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8

auto eth0
iface eth0 inet static
    address 10.96.0.1/24

auto br0
iface br0
    address 10.96.1.1/24
    bridge-ports eth0
    bridge-stp off

auto vxlan0
iface vxlan0 inet static
    address 10.96.77.1/24
    vxlan-id 555
    vxlan-local-addr 10.96.0.1
    vxlan-dev eth0
EOF

vm_guest "$W" <<'EOF'
waitfor '[ -d /sys/class/net/eth0 ]' 100 || ng "e1000 never probed"
linkd --ready-file /var/run/linkd.ready > /var/log-linkd.txt 2>&1 &
waitfor '[ -f /var/run/linkd.ready ]' 150

waitfor 'ip -o link show dummy0 >/dev/null 2>&1' 50
ip -o link show dev eth0 | grep -q 'master br0' \
  && ok "eth0 enslaved by bridge-ports stanza" || ng "eth0 not a bridge port"
ip -o addr show dev br0 | grep -qF '10.96.1.1/24' && ok "br0 created and addressed" || ng "br0"
ip -o addr show dev eth0.100 | grep -qF '10.96.100.1/24' && ok "dot-vlan created and addressed" || ng "eth0.100"
ip -o addr show dev dummy0 | grep -qF '10.96.9.1/24' && ok "dummy stanza device addressed" || ng "dummy0"
ip -o addr show dev br7 | grep -qF '10.96.7.1/24' && ok "br* name fallback created br7" || ng "br7"

# device no stanza declares, created through the ip tool
ip link add stray0 type dummy && ip addr add 10.96.66.1/24 dev stray0 \
  && ok "unmanaged stray0 created" || ng "stray0 creation failed"

cp /etc/network/interfaces /tmp/interfaces.v1
cp /tmp/interfaces.v2 /etc/network/interfaces
ifreload; rc=$?
[ "$rc" = 0 ] && ok "ifreload of valid config exits 0" || ng "ifreload rc=$rc"

waitfor '! ip -o link show dummy0 >/dev/null 2>&1' 50 \
  && ok "dropped kind stanza (link-type) removed its device" || ng "dummy0 survived drop"
ip -o link show eth0.100 >/dev/null 2>&1 \
  && ng "eth0.100 survived drop" || ok "dropped dot-vlan stanza removed its device"
ip -o link show br7 >/dev/null 2>&1 \
  && ok "dropped br* fallback stanza kept the device (no kind directive, no deletion right)" \
  || ng "br7 was removed without a kind directive"
ip -o addr show dev br7 | grep -qF '10.96.7.1/24' \
  && ok "fallback br7 keeps its addressing" || ng "br7 lost its address"
if waitfor 'ip -o addr show dev vxlan0 2>/dev/null | grep -qF "10.96.77.1/24"' 50; then
  ok "new vxlan stanza created its device and address"
else
  ng "vxlan0 missing after reload"
fi
ip -o link show dev eth0 | grep -q 'master br0' && ok "kept br0 still carries eth0" || ng "br0 membership lost"
ip -o addr show dev eth0 | grep -qF '10.96.0.1/24' && ok "eth0 untouched by reload" || ng "eth0 changed"
ip -o addr show dev stray0 | grep -qF '10.96.66.1/24' && ok "unmanaged device untouched by reload" || ng "stray0 changed"

cat > /etc/network/interfaces <<'BAD'
auto eth9
iface eth9
    frobnicate yes
BAD
ifreload; rc=$?
[ "$rc" != 0 ] && ok "failed reload exits non-zero" || ng "bad config accepted"
linkctl server/discover > /tmp/disc.txt 2>&1 \
  && ok "daemon alive after failed reload" || ng "daemon dead after failed reload"
ip -o link show vxlan0 >/dev/null 2>&1 && ip -o link show br0 >/dev/null 2>&1 \
  && ip -o link show stray0 >/dev/null 2>&1 \
  && ok "failed reload removed nothing" || ng "state lost on failed reload"
cp /tmp/interfaces.v1 /etc/network/interfaces
vmexit
EOF

vm_run "$W" -device e1000
