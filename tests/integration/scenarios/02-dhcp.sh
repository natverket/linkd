#!/bin/sh
# 02-dhcp.sh - real DHCP end-to-end across two VMs: a server VM runs dnsmasq
# on its NIC; the client VM runs the linkd daemon supervising busybox udhcpc.
# The two NICs are bridged L1 by a qemu stream-netdev unix socket, server side
# bound by the first-started VM. (The earlier failure of an in-process NIC
# pair was our-side readiness misuse: ESTAB on the accept side does not mean
# the receive path is wired; readiness, not existence. Separate qemu
# processes have no such race.) Asserts lease and route application through
# the client script, SIGCHLD reaping of a killed client, stop on link-down,
# respawn on link-up.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
. "${HERE}/../lib.sh"

integ_setup dhcp || { integ_skip_report "$INTEG_SKIP"; exit 2; }

INTEG_DNSMASQ=${LINKD_INTEG_DNSMASQ:-}
if [ -z "$INTEG_DNSMASQ" ]; then
  for c in /usr/bin/dnsmasq /usr/sbin/dnsmasq; do
    [ -x "$c" ] && { INTEG_DNSMASQ=$c; break; }
  done
fi
[ -x "$INTEG_DNSMASQ" ] || { integ_skip_report "dnsmasq not found (LINKD_INTEG_DNSMASQ)"; exit 2; }
"$INTEG_BUSYBOX" --list | grep -qx udhcpc || { integ_skip_report "busybox lacks udhcpc"; exit 2; }

W=$INTEG_WORK
SOCK="$W/dhcp.sock"
SRV="$W/srv"
CLI="$W/cli"

# --- server VM: dnsmasq on eth0 ---
vm_new "$SRV"
vm_install /bin/linkd "$INTEG_BIN"
for t in ip route ifup ifdown ifquery; do ln -sf linkd "$INTEG_ROOT/bin/$t"; done
vm_install /usr/bin/dnsmasq "$INTEG_DNSMASQ"
vm_modules "$INTEG_NIC_MOD"

vm_guest "$SRV" <<'EOF'
waitfor '[ -d /sys/class/net/eth0 ]' 150 || ng "server nic never probed"
ip link set dev eth0 up
ip addr add 10.99.0.1/24 dev eth0
ip -o addr show dev eth0 | grep -qF '10.99.0.1/24' \
  && ok "server address applied" || ng "server address failed"
dnsmasq --port=0 --no-resolv --user=root --log-dhcp --log-facility=/tmp/dnsmasq.log \
  --pid-file=/tmp/dns.pid --dhcp-leasefile=/tmp/dnsmasq.leases \
  --interface=eth0 --dhcp-range=10.99.0.10,10.99.0.50,255.255.255.0,1h \
  > /tmp/dnsmasq.log 2>&1 &
if waitfor 'grep -q "DHCP, IP range" /tmp/dnsmasq.log' 50; then
  ok "dnsmasq bound dhcp range"
else
  note "dnsmasq-log: $(cat /tmp/dnsmasq.log)"
fi
echo "VM: phase=ready" >&3
while true; do sleep 5; done
EOF

# --- client VM: linkd + udhcpc on eth0 ---
vm_new "$CLI"
vm_install /bin/linkd "$INTEG_BIN"
for t in ip route ifup ifdown ifquery ifreload linkctl; do ln -sf linkd "$INTEG_ROOT/bin/$t"; done
vm_modules "$INTEG_NIC_MOD" af_packet

cat > "$INTEG_ROOT/etc/network/interfaces" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8

auto eth0
iface eth0 inet dhcp
EOF

cat > "$INTEG_ROOT/etc/linkd.cnf" <<'EOF'
config_iface /etc/network/interfaces
dhcp_client udhcpc -v -f -i {{interface}} -s /usr/share/udhcpc/default.script
EOF

cat > "$INTEG_ROOT/usr/share/udhcpc/default.script" <<'EOF'
#!/bin/sh
case "$1" in
  bound|renew)
    prefix=24
    case "$subnet" in
      255.255.255.0) prefix=24 ;;
      255.255.0.0)   prefix=16 ;;
      255.0.0.0)     prefix=8 ;;
    esac
    ip addr flush dev $interface
    ip addr add $ip/$prefix dev $interface
    for gw in $router; do ip route add default via $gw dev $interface; done
    ;;
esac
EOF
chmod +x "$INTEG_ROOT/usr/share/udhcpc/default.script"

vm_guest "$CLI" <<'EOF'
waitfor '[ -d /sys/class/net/eth0 ]' 150 || ng "client nic never probed"
grep -qi packet /proc/net/protocols \
  && ok "AF_PACKET present for raw sockets" || ng "AF_PACKET unavailable"
linkd --ready-file /var/run/linkd.ready > /var/log-linkd.txt 2>&1 &
waitfor '[ -f /var/run/linkd.ready ]' 150 || ng "no ready file"
grep -q 'dhcp: eth0: started' /var/log-linkd.txt \
  && ok "daemon spawned the configured client" || ng "no client spawn in log"
if waitfor 'LEASE=$(ip -o addr show dev eth0 2>/dev/null | grep -o "10\\.99\\.0\\.[0-9]*/24" | head -1); [ -n "$LEASE" ]' 250; then
  ok "lease $LEASE applied by real DHCP exchange"
  ip -o route show | grep -q 'default via 10.99.0.1' \
    && ok "default route from DHCP option" || ng "default route missing"
else
  ng "no lease"
  note "client-verbose: $(grep 'udhcpc:' /var/log-linkd.txt | tail -8)"
  note "reap: $(grep -m1 'exited (status' /var/log-linkd.txt)"
  awk '/eth/ {print "NOTE: rx-tx " $1 $2 $3}' /proc/net/dev >&3
  note "carrier: eth0=$(cat /sys/class/net/eth0/carrier 2>/dev/null)"
  note "operstate: eth0=$(cat /sys/class/net/eth0/operstate 2>/dev/null)"
  note "arp: $(ip neigh show 2>/dev/null | head -2)"
fi
pidof udhcpc > /tmp/ud.pid && ok "client stays foreground-supervised" || ng "client not running"
c1=$(grep -c 'dhcp: eth0: started' /var/log-linkd.txt)

# bounded restart chain: kill -> armed warn -> respawn, attempts 1..3, then
# exhausted; each client lives < 60 s so the budget must not reset
kill "$(cat /tmp/ud.pid)"
if ! waitfor 'grep -q "restart 1 in 1s" /var/log-linkd.txt' 30; then
  ng "restart 1 not armed"
  note "post-kill: $(grep -E 'exited|restart|stopping|udhcpc:' /var/log-linkd.txt | tail -8 | tr '\n' '|')"
  note "pids: $(pidof udhcpc) linkd: $(pidof linkd)"
else
  ok "death reported, restart 1 armed at 1s"
fi
waitfor '[ "$(grep -c "dhcp: eth0: started" /var/log-linkd.txt)" = "$((c1 + 1))" ]' 30 \
  && ok "restart 1 respawned the client" || ng "no respawn after restart 1"
c=$((c1 + 1))
kill "$(pidof udhcpc)"
waitfor 'grep -q "restart 2 in 2s" /var/log-linkd.txt' 30 \
  && ok "restart 2 armed at 2s" || ng "restart 2 not armed"
waitfor '[ "$(grep -c "dhcp: eth0: started" /var/log-linkd.txt)" = "$((c + 1))" ]' 30 \
  && ok "restart 2 respawned" || ng "no respawn after restart 2"
c=$((c + 1))
kill "$(pidof udhcpc)"
waitfor 'grep -q "restart 3 in 4s" /var/log-linkd.txt' 30 \
  && ok "restart 3 armed at 4s" || ng "restart 3 not armed"
waitfor '[ "$(grep -c "dhcp: eth0: started" /var/log-linkd.txt)" = "$((c + 1))" ]' 30 \
  && ok "restart 3 respawned" || ng "no respawn after restart 3"
c=$((c + 1))
kill "$(pidof udhcpc)"
waitfor 'grep -q "restarts exhausted, lease will not be renewed" /var/log-linkd.txt' 30 \
  && ok "gives up after three restarts" || ng "no exhaustion report"
sleep 6
[ "$(grep -c 'dhcp: eth0: started' /var/log-linkd.txt)" = "$c" ] \
  && ok "no spawns past the bound" || ng "spawned past exhaustion"

# a down/up cycle restarts the client and resets the budget
ifdown eth0
waitfor '! ip -o link show eth0 | grep -q "UP,LOWER_UP"' 30 \
  || ng "eth0 did not go down"
ifup eth0
if waitfor '[ "$(grep -c "dhcp: eth0: started" /var/log-linkd.txt)" = "$((c + 1))" ]' 100; then
  ok "up cycle starts a client again after exhaustion"
else
  ng "up cycle did not restart the client"
fi
kill "$(pidof udhcpc)"
waitfor '[ "$(grep -c "restart 1 in 1s" /var/log-linkd.txt)" = 2 ]' 30 \
  && ok "budget reset: fresh attempt sequence starts at 1s again" || ng "budget did not reset"

# stop ends restarts: ifdown cancels the pending respawn and kills any live one
ifdown eth0
if waitfor '! pidof udhcpc' 50; then ok "client process gone after ifdown"; else ng "client alive after ifdown"; fi
c2=$(grep -c 'dhcp: eth0: started' /var/log-linkd.txt)
sleep 6
c3=$(grep -c 'dhcp: eth0: started' /var/log-linkd.txt)
[ "$c3" = "$c2" ] \
  && ok "ifdown ends the restart schedule" || ng "restart survived ifdown"
vmexit
EOF

# server first: its qemu binds the stream socket before the client connects
vm_start "$SRV" \
  -netdev "stream,id=n0,server=on,addr.type=unix,addr.path=$SOCK" -device "$INTEG_NIC,netdev=n0"
vm_wait "$SRV" "VM: phase=ready" 90 || { vm_kill "$SRV"; exit 1; }
grep -E '^(PASS|FAIL|NOTE|VM): ' "$SRV/console.log" 2>/dev/null || true
if grep -q '^FAIL: ' "$SRV/console.log" 2>/dev/null; then
  vm_kill "$SRV"
  exit 1
fi
vm_start "$CLI" \
  -netdev "stream,id=n1,addr.type=unix,addr.path=$SOCK" -device "$INTEG_NIC,netdev=n1"
status=0
vm_collect "$CLI" || status=1
vm_kill "$SRV"
exit $status
