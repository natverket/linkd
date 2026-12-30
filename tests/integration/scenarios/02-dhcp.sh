#!/bin/sh
# 02-dhcp.sh - real DHCP end-to-end in one VM: linkd supervises busybox
# udhcpc against an in-VM dnsmasq served through a second NIC; the NIC pair is
# relayed L1 over a qemu stream-netdev unix socket (qemu >= 11 has no udp
# socket pairs). Asserts lease application, route application, SIGCHLD reaping
# of a killed client, and client stop on link-down.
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
vm_new "$W"
vm_install /bin/linkd "$INTEG_BIN"
for t in ip route ifup ifdown ifquery ifreload linkctl; do ln -sf linkd "$INTEG_ROOT/bin/$t"; done
vm_install /usr/bin/dnsmasq "$INTEG_DNSMASQ"
vm_modules "$INTEG_NIC_MOD" af_packet

cat > "$INTEG_ROOT/etc/network/interfaces" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8

auto eth0
iface eth0 inet static
    address 10.99.0.1/24

auto eth1
iface eth1 inet dhcp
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

vm_guest "$W" <<'EOF'
waitfor '[ -d /sys/class/net/eth1 ]' 100 || ng "nic pair never probed"
grep -qi packet /proc/net/protocols \
  && ok "AF_PACKET present for raw sockets" || ng "AF_PACKET unavailable"
linkd --ready-file /var/run/linkd.ready > /var/log-linkd.txt 2>&1 &
waitfor '[ -f /var/run/linkd.ready ]' 150
ip -o addr show dev eth0 | grep -qF '10.99.0.1/24' \
  && ok "server iface eth0 configured by daemon" || ng "server iface missing address"
dnsmasq --port=0 --no-resolv --user=root --log-dhcp --pid-file=/tmp/dns.pid \
  --dhcp-leasefile=/tmp/dnsmasq.leases \
  --interface=eth0 --dhcp-range=10.99.0.10,10.99.0.50,255.255.255.0,1h \
  > /tmp/dnsmasq.log 2>&1 &
grep -q 'dhcp: eth1: started' /var/log-linkd.txt \
  && ok "daemon spawned the configured client" || ng "no client spawn in log"
if waitfor 'LEASE=$(ip -o addr show dev eth1 2>/dev/null | grep -o "10\\.99\\.0\\.[0-9]*/24" | head -1); [ -n "$LEASE" ]' 250; then
  ok "lease $LEASE applied by real DHCP exchange"
  ip -o route show | grep -q 'default via 10.99.0.1' \
    && ok "default route from DHCP option" || ng "default route missing"
else
  ng "no lease"
  note "dnsmasq: $(tail -3 /tmp/dnsmasq.log)"
  note "client-verbose: $(grep 'udhcpc:' /var/log-linkd.txt | tail -8)"
  note "reap: $(grep -m1 'exited (status' /var/log-linkd.txt)"
  udhcpc -v -f -i eth1 -s /usr/share/udhcpc/default.script > /tmp/ud-man.txt 2>&1 &
  UDM=$!
  sleep 5
  note "manual: $(head -6 /tmp/ud-man.txt | tr '\n' '|')"
  kill "$UDM" 2>/dev/null
fi
pidof udhcpc > /tmp/ud.pid && ok "client stays foreground-supervised" || ng "client not running"
kill "$(cat /tmp/ud.pid)"
if waitfor 'grep -q "lease will not be renewed" /var/log-linkd.txt' 50; then
  ok "killed client reaped via SIGCHLD and reported"
else
  ng "no reap report"
fi
ifdown eth1
if waitfor '[ "$(grep -c "dhcp: eth1: started" /var/log-linkd.txt)" = 1 ]' 50; then ok "ifdown left no supervised client"; else ng "unexpected restart after ifdown"; fi
ifup eth1
if waitfor '[ "$(grep -c "dhcp: eth1: started" /var/log-linkd.txt)" = 2 ]' 100; then
  ok "up event respawns the client"
else
  ng "no respawn on ifup"
fi
ifdown eth1
grep -q 'eth1: stopping pid' /var/log-linkd.txt \
  && ok "down event stops the supervised client" || ng "no stop log on ifdown"
if waitfor '! pidof udhcpc' 50; then ok "client process gone after ifdown"; else ng "client alive after ifdown"; fi
vmexit
EOF

SOCK="$W/s1.sock"
vm_run "$W" \
  -netdev "stream,id=n0,server=on,addr.type=unix,addr.path=$SOCK" -device "$INTEG_NIC,netdev=n0" \
  -netdev "stream,id=n1,addr.type=unix,addr.path=$SOCK" -device "$INTEG_NIC,netdev=n1"
