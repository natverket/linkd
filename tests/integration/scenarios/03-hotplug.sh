#!/bin/sh
# 03-hotplug.sh - QMP NIC (un)plug through the daemon event path: device_add
# must reach kernel-appears -> auto-flag bring-up -> stanza configure, and
# device_del must reach teardown without disturbing the rest of the machine.
# The host watches serial phase markers and drives QMP between them.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
. "${HERE}/../lib.sh"

integ_setup hotplug || { integ_skip_report "$INTEG_SKIP"; exit 2; }
[ -x "$INTEG_WORK/qmpc" ] || qmpc_build || { integ_skip_report "qmpc does not build"; exit 2; }

W=$INTEG_WORK
vm_new "$W"
vm_install /bin/linkd "$INTEG_BIN"
for t in ip route ifup ifdown ifquery ifreload linkctl; do ln -sf linkd "$INTEG_ROOT/bin/$t"; done
vm_modules "$INTEG_NIC_MOD"

cat > "$INTEG_ROOT/etc/linkd.cnf" <<'EOF'
config_iface /etc/network/interfaces
EOF

cat > "$INTEG_ROOT/etc/network/interfaces" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8

auto eth0
iface eth0 inet static
    address 10.97.0.1/24

allow-hotplug eth1
iface eth1 inet static
    address 10.97.1.1/24
EOF

vm_guest "$W" <<'EOF'
waitfor '[ -d /sys/class/net/eth0 ]' 100 || ng "base nic never probed"
linkd --ready-file /var/run/linkd.ready > /var/log-linkd.txt 2>&1 &
waitfor '[ -f /var/run/linkd.ready ]' 150 || ng "no ready file"
if waitfor 'ip -o addr show dev eth0 | grep -qF "10.97.0.1/24"' 50; then
  ok "base eth0 configured before churn"
else
  ng "base eth0 not configured"
fi
echo "VM: phase=ready" >&3

if waitfor 'ip -o link show eth1 >/dev/null 2>&1' 250; then
  ok "device_add reached the guest"
else
  ng "eth1 never appeared after device_add"
  vmexit
fi
if waitfor 'ip -o addr show dev eth1 | grep -qF "10.97.1.1/24"' 100; then
  ok "appear-event auto-bring-up applied the eth1 stanza"
else
  ng "eth1 not configured by daemon"
fi
ifquery eth1 | grep -q 'state up' && ok "ifquery sees hotplugged iface up" || ng "ifquery eth1"
grep -q 'hotplug eth1 auto-flagged, bringing up' /var/log-linkd.txt \
  && ok "daemon logged the hotplug bring-up" || ng "no hotplug log line"
echo "VM: phase=added" >&3

if waitfor '! ip -o link show eth1 >/dev/null 2>&1' 250; then
  ok "device_del removed the iface"
else
  ng "eth1 survived device_del"
fi
linkctl server/discover > /tmp/disc.txt 2>&1 \
  && ok "daemon healthy after removal" || ng "control socket dead after removal"
ip -o addr show dev eth0 | grep -qF '10.97.0.1/24' \
  && ok "surviving iface untouched by the churn" || ng "eth0 disturbed"
ip -o addr show dev lo | grep -qF '127.0.0.1/8' \
  && ok "lo untouched" || ng "lo disturbed"
grep -E 'ERROR' /var/log-linkd.txt | sed 's/^/NOTE: churn error: /' >&3
grep -E 'ERROR' /var/log-linkd.txt | grep -v eth1 | grep -v 'NLMSGERR' | head -3 | sed 's/^/NOTE: /' >&3
grep -E 'ERROR' /var/log-linkd.txt | grep -v eth1 | grep -v 'NLMSGERR' | grep -q . \
  && ng "errors beyond the churned iface" || ok "errors confined to the churned iface"
vmexit
EOF

vm_start "$W" -device pcie-root-port,id=rp0,bus=pcie.0,chassis=1 -device "$INTEG_NIC"
vm_wait "$W" "VM: phase=ready" 90 || { vm_kill "$W"; exit 1; }
vm_qmp "{\"execute\":\"device_add\",\"arguments\":{\"driver\":\"$INTEG_NIC\",\"id\":\"hot0\",\"bus\":\"rp0\"}}" \
  || { echo "FAIL: device_add rejected" >&2; vm_kill "$W"; exit 1; }
vm_wait "$W" "VM: phase=added" 90 || { vm_kill "$W"; exit 1; }
vm_qmp '{"execute":"device_del","arguments":{"id":"hot0"}}' \
  || { echo "FAIL: device_del rejected" >&2; vm_kill "$W"; exit 1; }
vm_collect "$W"
