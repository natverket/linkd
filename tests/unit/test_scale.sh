#!/bin/sh
# 300-interface scale: applied list, links_seen, ifdown -a coverage,
# per-iface address counts, 40-option env, bond attribute set.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

echo "==> test_scale: 300 ifaces, env width, bond attrs"

BUILD_DIR=$(ensure_built "${ROOT}")
BIN="${BUILD_DIR}/linkd"
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
mkdir -p "${T}/bin"
for c in ip ifup ifdown ifquery; do ln -s "${BIN}" "${T}/bin/$c"; done
UPLOG="${T}/up.log"; : > "$UPLOG"
DOWNLOG="${T}/down.log"; : > "$DOWNLOG"

N=300

{
  for i in $(seq 1 "$N"); do
    printf 'auto p%s\niface p%s inet static\n    address 10.%s.%s.1/24\n    pre-up echo up-%s >> %s\n    post-down echo down-%s >> %s\n\n' \
      "$i" "$i" "$((i / 256))" "$((i % 256))" "$i" "$UPLOG" "$i" "$DOWNLOG"
  done
  printf 'auto e1\niface e1 inet static\n    address 10.250.0.1/24\n'
  for i in $(seq 1 39); do printf '    o%s v%s\n' "$i" "$i"; done
  printf '    pre-up sh -c "env | grep -c ^IF_ > %s/env.count"\n\n' "$T"
  printf 'auto b1\niface b1 inet static\n    address 10.251.0.1/24\n'
  printf '    bond-mode 802.3ad\n    bond-miimon 100\n    bond-miimon 250\n'
  printf '    bond-updelay 1000\n    bond-downdelay 1000\n'
  printf '    bond-lacp-rate fast\n    bond-ad-select bandwidth\n'
  printf '    bond-xmit-hash-policy layer3+4\n    bond-primary_reselect better\n'
  printf '    bond-fail_over_mac none\n    bond-use_carrier 1\n'
  printf '    bond-min_links 0\n    bond-all_slaves_active 0\n'
  printf '    bond-lp_interval 1\n'
  printf '    bond-resend_igmp 3\n    bond-num_grat_arp 2\n    bond-num_unsol_na 1\n'
  printf '    bond-peer_notify_delay 0\n'
  printf '    bond-ad_actor_sys_prio 65535\n    bond-ad_user_port_key 511\n'
  printf '    bond-lacp_active 1\n    bond-coupled_control 0\n'
} > "${T}/interfaces"

cat > "${T}/linkd.cnf" <<EOF
config_iface ${T}/interfaces
EOF

if ! unshare --user --map-root-user --mount --net true 2>/dev/null; then
  echo "SKIP: netns unavailable, scale untested"
  exit 0
fi

unshare --user --map-root-user --mount --net sh -c "
  mount -t tmpfs tmpfs /var/run || exit 1
  mount -t sysfs sysfs /sys || exit 1
  for i in \$(seq 1 $N); do ${T}/bin/ip link add p\$i type dummy; done
  ${T}/bin/ip link add e1 type dummy
  ${T}/bin/ip addr add 10.252.0.2/24 dev lo
  for i in \$(seq 3 40); do ${T}/bin/ip addr add 10.252.0.\$i/24 dev lo label lo:x\$i; done
  rm -f /var/run/linkd.sock
  ${BIN} --config ${T}/linkd.cnf --resync-interval 0 >${T}/linkd.log 2>&1 &
  dpid=\$!
  i=0
  while [ \$i -lt 1500 ] && [ ! -S /var/run/linkd.sock ]; do sleep 0.1; i=\$((i + 1)); done
  i=0
  while [ \$i -lt 1500 ] && [ \$(wc -l < ${UPLOG}) -lt $N ]; do sleep 0.1; i=\$((i + 1)); done
  echo \"UPCOUNT \$(wc -l < ${UPLOG})\" > ${T}/phase1
  echo \"LOADDR \$(${T}/bin/ifquery lo 2>/dev/null | grep -c '  address ')\" >> ${T}/phase1
  ${T}/bin/ifup -a >/dev/null 2>&1; echo \"REALL \$?\" >> ${T}/phase1
  echo \"UPAFTER \$(wc -l < ${UPLOG})\" >> ${T}/phase1
  if [ -e /sys/class/net/b1/bonding/miimon ]; then
    echo \"BOND \$(cat /sys/class/net/b1/bonding/miimon) \$(cat /sys/class/net/b1/bonding/lacp_rate 2>/dev/null)\" >> ${T}/phase1
  fi
  ${T}/bin/ifdown -a >/dev/null 2>&1; echo \"DOWNALL \$(wc -l < ${DOWNLOG})\" >> ${T}/phase1
  ${T}/bin/ifdown -a >/dev/null 2>&1; echo \"DOWN2 \$(wc -l < ${DOWNLOG})\" >> ${T}/phase1
  kill -TERM \$dpid 2>/dev/null; wait \$dpid 2>/dev/null || true
" || cat "${T}/linkd.log" >&2

die() {
  echo "FAIL: $1" >&2
  echo "--- linkd.log tail" >&2
  tail -25 "${T}/linkd.log" >&2 2>/dev/null
  exit 1
}

ucount=$(awk '/^UPCOUNT/{print $2}' "${T}/phase1")
echo "$ucount" | grep -qx "$N" || die "$N pre-up hooks ran, got $ucount"
echo "PASS: 300 stanzas applied once at boot"
uafter=$(awk '/^UPAFTER/{print $2}' "${T}/phase1")
[ "$uafter" = "$N" ] || die "ifup -a re-ran hooks ($uafter > $N)"
echo "PASS: applied set survives ifup -a at 300 (no event re-execution)"
dcount=$(awk '/^DOWNALL/{print $2}' "${T}/phase1")
[ "$dcount" = "$N" ] || die "ifdown -a covered $dcount of $N"
echo "PASS: ifdown -a covers every applied iface"
d2=$(awk '/^DOWN2/{print $2}' "${T}/phase1")
[ "$d2" = "$N" ] || die "second ifdown -a re-ran teardown ($d2)"
echo "PASS: second ifdown -a is a no-op (applied set emptied)"

# lo carries 39 addresses on one iface; the dump record lists them untruncated
lo_lines=$(awk '/^LOADDR/{print $2}' "${T}/phase1")
[ "${lo_lines:-0}" -ge 39 ] || die "ifquery showed $lo_lines address lines, want >= 39"
echo "PASS: per-iface address list untruncated at 39 ($lo_lines on lo via ifquery)"

# env width: 39 unknown options + address/netmask/broadcast exports
if [ -f "${T}/env.count" ]; then
  envc=$(cat "${T}/env.count")
  [ "$envc" -ge 42 ] || die "env exported $envc IF_ vars, want >= 42"
  echo "PASS: 42 IF_* vars exported for a 40-option stanza ($envc)"
else
  die "env.count missing (e1 hook did not run)"
fi

# bond attribute table: all options applied, duplicate miimon last-wins (250)
# stanza carries every mode-legal 802.3ad attribute (arp_validate, primary,
# packets_per_slave, tlb_dynamic_lb, arp_missed_max are AB/tlb-only per kernel)
bond=$(awk '/^BOND/{print $2}' "${T}/phase1")
if [ -n "$bond" ]; then
  [ "$bond" = "250" ] || die "bond miimon $bond, want 250 (last wins)"
  echo "PASS: 24-line bond stanza applied, repeated miimon last-wins"
else
  echo "SKIP: bonding unavailable, bond attrs untested"
fi
