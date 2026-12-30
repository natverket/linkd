#!/bin/sh
# 01-boot.sh - boot-time bring-up: linkd runs as the init child with the
# config baked into the initramfs; lo, a NIC stanza, and a kind stanza must
# reach kernel state without any operator command.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
. "${HERE}/../lib.sh"

integ_setup boot || { integ_skip_report "$INTEG_SKIP"; exit 2; }

W=$INTEG_WORK
vm_new "$W"
vm_install /bin/linkd "$INTEG_BIN"
for t in ip route ifup ifdown ifquery ifreload linkctl; do ln -sf linkd "$INTEG_ROOT/bin/$t"; done
vm_modules "$INTEG_NIC_MOD" dummy

cat > "$INTEG_ROOT/etc/network/interfaces" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8
    address ::1/128

auto eth0
iface eth0 inet static
    address 10.97.0.1/24
    address fdae:1::1/64

auto dummy0
iface dummy0
    link-type dummy
    address 10.97.9.1/24
EOF

cat > "$INTEG_ROOT/etc/linkd.cnf" <<'EOF'
config_iface /etc/network/interfaces
EOF

vm_guest "$W" <<'EOF'
# driver probe is async; boot bring-up covers interfaces present when the
# daemon starts, so wait for the NIC first
waitfor '[ -d /sys/class/net/eth0 ]' 100 || ng "nic never probed"
linkd --ready-file /var/run/linkd.ready > /var/log-linkd.txt 2>&1 &
if waitfor '[ -f /var/run/linkd.ready ]' 150; then
  ok "ready file published after reconcile+resync"
else
  ng "ready file never appeared"
  note "linkd log: $(head -20 /var/log-linkd.txt)"
fi
waitfor 'ip -o link show dummy0 >/dev/null 2>&1' 50

grep -q 'loaded 3 interfaces' /var/log-linkd.txt \
  && ok "config loaded 3 stanzas" || ng "config load line missing"
ifquery eth0 | grep -q 'state up' \
  && ok "eth0 up via boot reconcile" || ng "eth0 not up"
ip -o addr show dev eth0 | grep -qF '10.97.0.1/24' \
  && ok "eth0 v4 address applied" || ng "eth0 v4 address missing"
ip -o addr show dev eth0 | grep -q 'fdae:1::1/64' \
  && ok "eth0 v6 address applied" || ng "eth0 v6 address missing"
ip -o link show dummy0 >/dev/null 2>&1 \
  && ok "dummy0 stanza created the device" || ng "dummy0 missing"
ip -o addr show dev dummy0 | grep -qF '10.97.9.1/24' \
  && ok "dummy0 address applied" || ng "dummy0 address missing"
ip -o addr show dev lo | grep -qF '127.0.0.1/8' \
  && ok "lo addressed from stanza" || ng "lo address missing"
ip -o addr show dev lo | grep -q '::1/128' \
  && ok "lo v6 addressed from stanza" || ng "lo v6 missing"

# ifquery is kernel-truth: it must report what the kernel holds
ifquery eth0 | grep -qF '10.97.0.1/24' && ifquery lo | grep -qF '127.0.0.1/8' \
  && ok "ifquery mirrors kernel state" || ng "ifquery diverges from kernel"

# idempotent re-apply: ifup on an already-configured link is a no-op
ifup eth0; rc=$?
n=$(ip -o addr show dev eth0 | grep -c 'inet ')
[ "$rc" = 0 ] && [ "$n" = 1 ] \
  && ok "repeat ifup is idempotent ($n v4 addrs)" || ng "repeat ifup changed state (rc=$rc n=$n)"

if grep -q 'ERROR' /var/log-linkd.txt; then
  ng "linkd logged errors"
  grep 'ERROR' /var/log-linkd.txt | head -3 | sed 's/^/NOTE: /' >&3
else
  ok "no ERROR lines in linkd log"
fi
vmexit
EOF

vm_run "$W" -device "$INTEG_NIC"
