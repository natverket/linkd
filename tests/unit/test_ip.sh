#!/bin/sh
# ip and route tools against a real kernel, in an isolated net namespace.
# Devices are created by the daemon path (bridge) and iproute2 (veth, dummy);
# the tools under test never create devices themselves. Skips gracefully when
# namespaces are unavailable.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

if [ "${LINKD_TEST_INSIDE:-0}" != 1 ]; then
  echo "==> test_ip: ip/route tools in netns"
fi

BUILD_DIR=$(ensure_built "${ROOT}")
BIN="${BUILD_DIR}/linkd"

T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT

mkdir -p "${T}/varrun"
ln -s "${BIN}" "${T}/ip"
ln -s "${BIN}" "${T}/route"

cat > "${T}/interfaces" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8

auto br0
iface br0
    address 10.30.0.1/24
    bridge-ports v0
EOF
cat > "${T}/linkd.cnf" <<EOF
config_iface ${T}/interfaces
EOF

fail() { echo "FAIL: $*" >&2; exit 1; }

# want_rc ipx <rc> args...   capture combined output in $out
ipx() {
  want=$1; shift
  rc=0
  out=$("${T}/ip" "$@" 2>&1) || rc=$?
  if [ "${rc}" != "${want}" ]; then
    echo "last output: ${out}" >&2
    fail "ip $*: rc want ${want} got ${rc}"
  fi
  echo "PASS: ip $* -> rc ${rc}"
}
rtx() {
  want=$1; shift
  rc=0
  out=$("${T}/route" "$@" 2>&1) || rc=$?
  if [ "${rc}" != "${want}" ]; then
    echo "last output: ${out}" >&2
    fail "route $*: rc want ${want} got ${rc}"
  fi
  echo "PASS: route $* -> rc ${rc}"
}
expect_out() { assert_contains "${out}" "$1" "$2"; }

scenario() {
  dpid=''
  if [ "${LINKD_TEST_INSIDE:-0}" = 1 ]; then
    mount --bind "${T}/varrun" /var/run
  fi
  chmod 755 "${T}"

  command -v ip >/dev/null 2>&1 || { echo "SKIP: iproute2 absent, cannot seed devices"; return 0; }

  # seed devices: veth pair + dummy, then the daemon creates and addresses br0
  ip link add v0 type veth peer name v1
  ip link add d0 type dummy

  timeout 60 "${BIN}" --config "${T}/linkd.cnf" --resync-interval 0 \
    >"${T}/linkd.log" 2>&1 &
  dpid=$!
  i=0
  while [ ! -S /var/run/linkd.sock ] && [ "${i}" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  [ -S /var/run/linkd.sock ] || { cat "${T}/linkd.log" >&2; fail "daemon socket absent"; }

  # --- ip link ---
  ipx 0 link show
  expect_out "br0" "link show lists the daemon-created bridge"
  out=""
  ipx 0 -o link
  printf '%s\n' "${out}" | grep -qE 'v1@v0' \
    || fail "-o link: veth peer suffix missing: ${out}"
  printf '%s\n' "${out}" | grep -qE 'v0@v1: <[A-Z0-9,_-]*M-DOWN' \
    || fail "-o link: M-DOWN missing on the side whose peer is down"
  echo "PASS: -o link shows name@peer and M-DOWN"
  printf '%s\n' "${out}" | grep -qE 'master br0' \
    || fail "-o link: bridge enslavement not shown"
  echo "PASS: -o link shows master"
  printf '%s\n' "${out}" | grep -qE '^[0-9]+: d0: <[A-Z0-9,_-]+> mtu [0-9]+ qdisc [a-z0-9]+ state [A-Z]+ mode [A-Z]+ group (default|[0-9]+) qlen [0-9]+\\' \
    || fail "-o link: iproute2 field order not matched"
  echo "PASS: -o link field order"

  ipx 0 link set dev d0 up
  ipx 0 link set d0 mtu 1450
  out=""
  ipx 0 link show dev d0
  expect_out "mtu 1450" "mtu change visible"
  ipx 0 link set dev d0 address 02:00:00:00:aa:bb
  out=""
  ipx 0 -o link show dev d0
  expect_out "02:00:00:00:aa:bb" "hwaddr change visible"
  ipx 0 link set dev d0 name d9
  ipx 1 link show dev d0
  ipx 0 link show dev d9
  ipx 0 link set dev d9 name d0
  ipx 0 link set dev d0 down
  ipx 1 link show dev nosuchif
  ipx 2 link foo
  ipx 1 link add d1 type dummy
  ipx 2 link set dev d0 bogusflag
  ipx 0 link set dev d0 up

  # --- ip addr ---
  ipx 0 addr add 10.0.0.1/24 dev d0
  ipx 1 addr add 10.0.0.1/24 dev d0        # duplicate: EEXIST, strict ack
  expect_out "File exists" "addr add duplicate names EEXIST"
  ipx 0 addr show dev d0
  expect_out "inet 10.0.0.1/24 scope global d0" "addr show v4 line shape"
  ipx 0 addr add 10.9.9.9/32 dev d0 label d0:99 scope host
  out=""
  ipx 0 -o addr show dev d0
  expect_out "inet 10.9.9.9/32 scope host d0:99" "label and scope passthrough"
  ipx 2 addr add 10.5.5.5 dev d0           # no prefixlen on add
  ipx 0 addr del 10.9.9.9/32 dev d0
  ipx 1 addr del 10.9.9.9/32 dev d0        # already gone
  ipx 0 -6 addr add 2001:db8:1::1/64 dev d0
  out=""
  ipx 0 -6 addr show dev d0
  expect_out "inet6 2001:db8:1::1/64 scope global" "addr show v6"
  out=""
  ipx 0 -6 addr show
  if printf '%s\n' "${out}" | grep -q "qdisc"; then
    fail "-6 addr header must omit qdisc (iproute2 brief link shape)"
  fi
  echo "PASS: -6 addr show uses the brief header"
  ipx 2 addr flush
  ipx 0 addr flush dev d0
  out=""
  ipx 0 addr show dev d0
  if printf '%s\n' "${out}" | grep -qE 'inet '; then
    fail "addr flush left addresses behind: ${out}"
  fi
  echo "PASS: addr flush removed both families"

  # --- ip route ---
  ipx 0 addr add 10.0.0.1/24 dev d0       # gateway reachability for route tests
  ipx 0 route add 10.1.0.0/16 via 10.0.0.254 dev d0 metric 100 src 10.0.0.1
  ipx 0 route show
  expect_out "10.1.0.0/16 via 10.0.0.254 dev d0 src 10.0.0.1 metric 100" \
    "route show field order"
  ipx 1 route add 10.1.0.0/16 via 10.0.0.254 dev d0 metric 100 src 10.0.0.1
  expect_out "File exists" "route add duplicate names EEXIST"
  ipx 0 route replace 10.1.0.0/16 via 10.0.0.254 dev d0 metric 100 src 10.0.0.1
  ipx 0 route change 10.1.0.0/16 via 10.0.0.254 dev d0 metric 100 src 10.0.0.1
  out=""
  ipx 0 route show table main
  n=$(printf '%s\n' "${out}" | grep -c '^10\.1\.0\.0/16' || true)
  [ "${n}" = "1" ] || fail "replace/change must leave one prefix entry, found ${n}"
  echo "PASS: replace and change keep a single route"
  ipx 0 route add 10.2.0.0/16 dev d0 table 100
  out=""
  ipx 0 route show table 100
  expect_out "10.2.0.0/16 dev d0" "route show table 100"
  if printf '%s\n' "${out}" | grep -q '^default'; then
    fail "table 100 print leaked main"
  fi
  out=""
  ipx 0 route show table main
  expect_out "10.1.0.0/16" "route show table main"
  ipx 0 route get 10.1.5.5
  expect_out "via 10.0.0.254 dev d0" "route get resolution"
  ipx 1 route get 8.8.8.8
  expect_out "Network is unreachable" "route get unreachable names errno"
  ipx 0 route del 10.2.0.0/16 table 100
  ipx 0 route del 10.1.0.0/16
  ipx 1 route del 10.1.0.0/16
  expect_out "No such process" "route del missing names ESRCH"
  ipx 2 route add
  ipx 2 route add 10.3.0.0/16 via
  ipx 0 -6 route add default via fe80::1 dev d0
  out=""
  ipx 0 -6 route show
  expect_out "default via fe80::1 dev d0" "v6 default route shown"
  ipx 2 route add default via fe80::1 dev d0
  echo "PASS: v4 add rejects v6 gateway"
  ipx 0 -6 route del default
  ipx 0 route add local 10.9.9.0/24 dev lo table local
  out=""
  ipx 0 route show table local
  expect_out "local 10.9.9.0/24 dev lo" "local type printed"
  ipx 0 route del local 10.9.9.0/24 table local

  # --- ip neigh ---
  ipx 0 neigh add 10.0.0.9 lladdr 02:00:00:00:00:09 dev d0
  out=""
  ipx 0 neigh show
  expect_out "10.0.0.9 dev d0 lladdr 02:00:00:00:00:09 PERMANENT" "neigh add+show"
  ipx 0 neigh replace 10.0.0.9 lladdr 02:00:00:00:00:10 dev d0
  out=""
  ipx 0 neigh show dev d0
  expect_out "lladdr 02:00:00:00:00:10" "neigh replace updates lladdr"
  ipx 0 neigh del 10.0.0.9 dev d0
  ipx 0 -6 neigh add 2001:db8:1::9 lladdr 02:00:00:00:00:19 dev d0 state permanent
  out=""
  ipx 0 -6 neigh show
  expect_out "2001:db8:1::9 dev d0 lladdr 02:00:00:00:00:19 PERMANENT" "v6 neigh"
  ipx 0 -6 neigh del 2001:db8:1::9 dev d0

  # --- unsupported objects (Wave E / out of scope) ---
  for o in rule maddress maddr tc xfrm netns userns tuntap monitor; do
    out=""
    ipx 1 "${o}" show
    expect_out "unsupported object" "unsupported object message for ${o}"
  done
  out=""
  ipx 1 bogus-object
  expect_out "unsupported object" "unknown object named"

  # --- route(8) ---
  rtx 0 add -net 10.50.0.0 netmask 255.255.0.0 gw 10.0.0.254
  out=""
  rtx 0
  expect_out "Kernel IP routing table" "bare route header"
  expect_out "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface" "route table column header"
  case "${out}" in
    *"10.50.0.0       10.0.0.254      255.255.0.0     UG    0      0        0 d0"*)
      echo "PASS: route table row classic columns" ;;
    *) fail "route row shape: ${out}" ;;
  esac
  rtx 1 add -net 10.50.0.0 netmask 255.255.0.0 gw 10.0.0.254
  expect_out "File exists" "route add duplicate names EEXIST"
  rtx 0 del -net 10.50.0.0 netmask 255.255.0.0
  rtx 0 add 10.60.0.1 -host gw 10.0.0.254
  out=""
  rtx 0
  case "${out}" in
    *"10.60.0.1       10.0.0.254      255.255.255.255 UGH   0      0        0 d0"*)
      echo "PASS: -host row shape" ;;
    *) fail "-host row shape: ${out}" ;;
  esac
  rtx 0 del -host 10.60.0.1
  rtx 0 add -net 172.16.0.0 10.0.0.254     # positional gateway, classful B
  out=""
  rtx 0
  expect_out "172.16.0.0      10.0.0.254      255.255.0.0     UG" "classful -net + positional gw"
  rtx 0 del -net 172.16.0.0 netmask 255.255.0.0
  rtx 0 add default gw 10.0.0.254 dev d0
  rtx 0 get 10.99.99.99
  expect_out "dev d0" "route get shows dev"
  expect_out "gw 10.0.0.254" "route get shows gw"
  rtx 0 del default gw 10.0.0.254
  rtx 0 -n
  rtx 2 add -net 10.0.0.0/8 netmask 255.0.0.0
  rtx 2 addz foo
  out=""
  rtx 0 -6
  expect_out "Kernel IPv6 routing table" "route -6 inet6 table"
  rtx 0 add 2001:db8:77::/64 gw fe80::254 dev d0
  out=""
  rtx 0 -6
  expect_out "2001:db8:77::/64" "route -6 shows added route"
  rtx 0 -6 del 2001:db8:77::/64
  rtx 1 add 2001:db8:88::/64 gw 10.0.0.254
  echo "PASS: v6 dest rejects v4 gateway"

  kill "${dpid}" 2>/dev/null || true
  wait "${dpid}" 2>/dev/null || true
  dpid=''
}

if [ "${LINKD_TEST_INSIDE:-0}" = 1 ]; then
  scenario
elif unshare --mount --net true 2>/dev/null; then
  LINKD_TEST_INSIDE=1 unshare --mount --net sh "$0"
elif unshare --user --map-root-user --net --mount true 2>/dev/null; then
  LINKD_TEST_INSIDE=1 unshare --user --map-root-user --net --mount sh "$0"
else
  echo "SKIP: no net namespace capability, ip/route behavior untested"
  exit 0
fi

if [ "${LINKD_TEST_INSIDE:-0}" != 1 ]; then
  echo "==> test_ip done"
fi
