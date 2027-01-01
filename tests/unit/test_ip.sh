#!/bin/sh
# ip/route tools vs a real kernel, isolated netns
# seeds: bridge via the daemon path, veth/dummy via iproute2
# oracle: iproute2 and net-tools output in the same netns
# unloadable kinds / no netns: explicit SKIP with reason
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
ln -s "${BIN}" "${T}/ifdown"
ln -s "${BIN}" "${T}/ifreload"

cat > "${T}/interfaces" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8

auto br0
iface br0
    address 10.30.0.1/24
    bridge-ports v0

auto br0.10
iface br0.10
    vlan-raw-device br0
    vlan-id 10

auto br9
iface br9
    bridge-ports w0

auto dm0
iface dm0
    link-type dummy

auto stp0
iface stp0
    bridge-stp on

auto brX
iface brX
    address 10.45.0.1/24

auto s0
iface s0
    address 10.42.0.1/24
EOF
cat > "${T}/linkd.cnf" <<EOF
config_iface ${T}/interfaces
EOF

fail() { echo "FAIL: $*" >&2; exit 1; }

# ipx/rtx <want-rc> args...; combined output captured in $out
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
# gone DEV: poll for the device removal the daemon drives from the down event
gone() {
  i=0
  while [ "${i}" -lt 50 ] && ip link show "$1" >/dev/null 2>&1; do
    sleep 0.1
    i=$((i + 1))
  done
  if ip link show "$1" >/dev/null 2>&1; then fail "device $1 still present"; fi
}
# stay DEV: survive the settled event window (deletion is event-driven)
stay() {
  i=0
  while [ "${i}" -lt 10 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  if ! ip link show "$1" >/dev/null 2>&1; then fail "device $1 was removed"; fi
}
# reloadx <want-rc>; multicall ifreload -> daemon reload over the control socket
reloadx() {
  want=$1
  rc=0
  out=$("${T}/ifreload" 2>&1) || rc=$?
  if [ "${rc}" != "${want}" ]; then
    echo "last output: ${out}" >&2
    fail "ifreload: rc want ${want} got ${rc}"
  fi
  echo "PASS: ifreload -> rc ${rc}"
}
# ifdx <want-rc> IF; multicall ifdown -> daemon intent (iface.down)
ifdx() {
  want=$1; shift
  rc=0
  out=$("${T}/ifdown" "$@" 2>&1) || rc=$?
  if [ "${rc}" != "${want}" ]; then
    echo "last output: ${out}" >&2
    fail "ifdown $*: rc want ${want} got ${rc}"
  fi
  echo "PASS: ifdown $* -> rc ${rc}"
}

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
  ip link add s0 type dummy
  ip link add w0 type dummy
  # pre-existing br*-named device, stanza carries addressing only
  ip link add brX type dummy

  # stanza devices need their modules; absent = skip with the kernel's reason
  bond_ok=1
  vxlan_ok=1
  if ! err=$(ip link add _chk_b type bond 2>&1); then
    bond_ok=0
    echo "SKIP: bond stanza untested: ip link add type bond: ${err}"
  else
    ip link del _chk_b
    ip link add b1 type dummy
    ip link add b2 type dummy
    cat >> "${T}/interfaces" <<'EOF'
auto bond0
iface bond0
    address 10.40.0.1/24
    bond-mode active-backup
    bond-slaves b1 b2
    bond-miimon 100
    bond-primary b1
EOF
  fi
  if ! err=$(ip link add _chk_v type vxlan id 1 2>&1); then
    vxlan_ok=0
    echo "SKIP: vxlan stanza untested: ip link add type vxlan: ${err}"
  else
    ip link del _chk_v
    cat >> "${T}/interfaces" <<'EOF'
auto vxlan0
iface vxlan0
    address 10.41.0.1/24
    vxlan-id 4242
    vxlan-local-tunnelip 10.30.0.1
    vxlan-svcnodeip 10.30.0.2
    vxlan-physdev br0
    vxlan-port 4789
    vxlan-learning off
    vxlan-ttl 64
EOF
  fi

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

  # --- daemon config stanza devices, asserted against the oracle ---
  if [ "${bond_ok}" = 1 ]; then
    o=$(ip -d -o link show bond0 2>&1) || fail "daemon did not create bond0: ${o}"
    for want in "bond mode active-backup" "miimon 100" "primary b1"; do
      printf '%s\n' "${o}" | grep -qF "${want}" || fail "bond0 -d snapshot missing \"${want}\": ${o}"
    done
    ip -o link show b1 | grep -qE 'SLAVE.*master bond0' \
      || fail "b1 not enslaved: $(ip -o link show b1)"
    ip -o link show b2 | grep -q 'master bond0' \
      || fail "b2 not enslaved: $(ip -o link show b2)"
    ip -o addr show dev bond0 | grep -qF '10.40.0.1/24' \
      || fail "bond0 address missing: $(ip -o addr show dev bond0)"
    echo "PASS: daemon bond0 stanza applied (mode, miimon, primary, slaves, addr)"
  fi
  if [ "${vxlan_ok}" = 1 ]; then
    o=$(ip -d -o link show vxlan0 2>&1) || fail "daemon did not create vxlan0: ${o}"
    for want in "vxlan id 4242" "remote 10.30.0.2" "local 10.30.0.1" "dev br0" \
                "dstport 4789" "ttl 64" "nolearning"; do
      printf '%s\n' "${o}" | grep -qF "${want}" || fail "vxlan0 -d snapshot missing \"${want}\": ${o}"
    done
    ip -o addr show dev vxlan0 | grep -qF '10.41.0.1/24' \
      || fail "vxlan0 address missing: $(ip -o addr show dev vxlan0)"
    echo "PASS: daemon vxlan0 stanza applied (id, local, remote, dev, port, ttl, learning)"
  fi
  o=$(ip -d -o link show dm0 2>&1) || fail "daemon did not create dm0: ${o}"
  printf '%s\n' "${o}" | grep -qF ' dummy ' || fail "dm0 -d snapshot has no dummy kind: ${o}"
  echo "PASS: daemon created dm0 from link-type dummy (oracle kind token)"
  o=$(ip -d -o link show stp0 2>&1) || fail "daemon did not create stp0: ${o}"
  printf '%s\n' "${o}" | grep -qF ' bridge ' || fail "stp0 -d snapshot has no bridge kind: ${o}"
  printf '%s\n' "${o}" | grep -qF 'stp_state 1' \
    || fail "bridge-stp on did not flip stp_state on stp0: ${o}"
  echo "PASS: daemon bridge-stp on flipped stp_state to 1 on stp0"
  o=$(ip -d -o link show br0 2>&1) || fail "daemon did not create br0: ${o}"
  printf '%s\n' "${o}" | grep -qF 'stp_state 0' \
    || fail "stp_state not 0 on br0 without a bridge-stp option: ${o}"
  echo "PASS: br0 (no bridge-stp) keeps stp_state 0, so the flip is the stanza's doing"
  ip -o addr show dev brX | grep -qF '10.45.0.1/24' \
    || fail "brX stanza not applied to the pre-existing device: $(ip -o addr show dev brX)"
  echo "PASS: addressing-only brX stanza applied, device kept as seeded"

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
  ipx 0 link add d1 type dummy
  ipx 1 link add d1 type dummy      # duplicate: EEXIST, strict ack
  expect_out "File exists" "link add duplicate names EEXIST"
  ipx 0 link del d1
  ipx 1 link del d1                 # already gone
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
  # positional dev: form confirmed against the oracle in-netns
  norm_idx() { sed -E 's/^[0-9]+: /N: /'; }
  ip addr show d0 | norm_idx >"${T}/pos_a"
  "${T}/ip" addr show d0 | norm_idx >"${T}/pos_b"
  if diff -u "${T}/pos_a" "${T}/pos_b" >"${T}/pos_d"; then
    echo "PASS: addr show IF matches the oracle byte-for-byte"
  else
    cat "${T}/pos_d" >&2
    fail "addr show positional dev differs from the oracle"
  fi
  ip -o addr show d0 >"${T}/pos_c"
  "${T}/ip" -o addr show d0 >"${T}/pos_e"
  if diff -u "${T}/pos_c" "${T}/pos_e" >"${T}/pos_d"; then
    echo "PASS: -o addr show IF matches the oracle byte-for-byte"
  else
    cat "${T}/pos_d" >&2
    fail "-o addr show positional differs from the oracle"
  fi
  if "${T}/ip" addr d0 >"${T}/pos_f" 2>&1; then
    fail "ip addr IFNAME accepted; iproute2 has no such form"
  fi
  grep -q "unknown command" "${T}/pos_f" \
    || fail "bare-object rejection message: $(cat "${T}/pos_f")"
  echo "PASS: ip addr IFNAME rejected, matching iproute2 grammar"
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
  ipx 0 route add default via fe80::1 dev d0      # oracle: family resolves from the v6 gateway literal
  out=""
  ipx 0 -6 route show
  expect_out "default via fe80::1 dev d0" "v6 default route shown"
  ipx 1 route add default via fe80::1 dev d0      # same route again
  expect_out "File exists" "duplicate v6 default names EEXIST"
  ipx 1 route add default via inet6 fe80::1 dev d0
  ipx 1 route add 10.61.0.0/16 via fe80::1 dev d0 # oracle rc 1, "inet address is expected"
  expect_out "inet address is expected" "v4 dest rejects v6 gateway"
  ipx 1 route add 10.62.0.0/16 via inet6 10.60.0.254 dev d0 # token vs literal family conflict
  expect_out "inet6 address is expected" "gateway token must match its literal"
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

  # --- ip link add/del kinds, oracle-shaped ---
  norm_link() {
    sed -E "s/^[0-9]+: [^:]+: /N: D: /; s/([0-9a-f]{2}:){5}[0-9a-f]{2}/[MAC]/g"
  }
  kind_check() { # kind_check DESC OPTS NAME ARGS...; OPTS go to the oracle
    # show call, EXPECT (optional) is asserted against linkd's own output
    desc=$1; opts=$2; name=$3; shift 3
    if ! err=$(ip link add "${name}" "$@" 2>&1); then
      echo "SKIP: kind unavailable: ip link add ${name} $*: ${err}"
      return 0
    fi
    # shellcheck disable=SC2086
    ip ${opts} -o link show "${name}" | norm_link > "${T}/cmp_a"
    ip link del "${name}"
    if ! "${T}/ip" link add "${name}" "$@" >"${T}/cmp_err" 2>&1; then
      cat "${T}/cmp_err" >&2
      fail "${desc}: linkd ip link add failed"
    fi
    # shellcheck disable=SC2086
    ip ${opts} -o link show "${name}" | norm_link > "${T}/cmp_b"
    if diff "${T}/cmp_a" "${T}/cmp_b" > "${T}/cmp_diff"; then
      echo "PASS: ${desc} kernel state matches oracle input"
    else
      cat "${T}/cmp_diff" >&2
      fail "${desc}: netlink input differs from iproute2"
    fi
    "${T}/ip" -o link show "${name}" | norm_link > "${T}/cmp_c"
    ip -o link show "${name}" | norm_link > "${T}/cmp_r"
    if diff "${T}/cmp_c" "${T}/cmp_r" > "${T}/cmp_diff"; then
      echo "PASS: ${desc} rendering matches iproute2"
    else
      cat "${T}/cmp_diff" >&2
      fail "${desc}: rendering differs from iproute2"
    fi
    if [ -n "${EXPECT:-}" ]; then
      out=""
      ipx 0 -o link show "${name}"
      expect_out "${EXPECT}" "${desc} parent reference"
    fi
    ipx 0 link del "${name}"
    ipx 1 link show dev "${name}"
  }

  kind_check dummy "" k_dmy type dummy
  kind_check veth "" k_ve type veth peer name k_vp
  ipx 1 link show dev k_vp           # deleting one end of the pair removes the peer
  kind_check bridge -d k_br type bridge vlan_filtering 1

  EXPECT="k_vlan@d0" kind_check vlan -d k_vlan link d0 type vlan id 10
  EXPECT=
  kind_check macvlan -d k_mvv link d0 type macvlan mode bridge
  kind_check vrf -d k_vrf type vrf table 1040
  kind_check bond -d k_bnd type bond mode 802.3ad miimon 100 updelay 50 \
    downdelay 50 xmit_hash_policy layer3+4 lacp_rate fast min_links 1
  kind_check vxlan -d k_vx type vxlan id 42 remote 10.0.0.2 local 10.0.0.1 \
    dev d0 dstport 4789 ttl 64 nolearning
  EXPECT="k_gr@d0" kind_check gre -d k_gr type gre remote 10.0.0.2 local 10.0.0.1 dev d0
  EXPECT=
  EXPECT="@NONE" kind_check gretap "" k_gt type gretap remote 10.0.0.2 local 10.0.0.1
  EXPECT=

  # --- master/nomaster round trip (the kernel refuses to enslave in-use devices) ---
  ipx 0 link add c_s type dummy
  ipx 0 link add c_m type bridge
  ipx 0 link set dev c_s master c_m
  if ip -o link show c_s | grep -q 'master c_m'; then
    echo "PASS: master enslavement visible to iproute2"
  else
    fail "master: $(ip -o link show c_s)"
  fi
  out=""
  ipx 0 -o link show c_s
  expect_out "master c_m" "master shown by linkd ip"
  ipx 0 link set dev c_s nomaster
  if ip -o link show c_s | grep -q master; then
    fail "nomaster left master: $(ip -o link show c_s)"
  fi
  echo "PASS: nomaster released the port"
  ipx 1 link set dev c_s master nosuchdev
  ipx 0 link del c_s
  ipx 0 link del c_m

  # --- ip maddress ---
  ipx 0 maddress add 01:00:5e:00:00:77 dev d0
  ipx 0 maddress add 01:00:5e:00:00:77 dev d0      # re-join is not an error
  out=""
  ipx 0 maddress show dev d0
  if [ "${out}" != "$(ip maddress show dev d0)" ]; then
    fail "maddress show differs from oracle: ${out}"
  fi
  echo "PASS: maddress show matches iproute2"
  expect_out "01:00:5e:00:00:77" "joined group listed"
  out=""
  ipx 0 maddress show
  if [ "${out}" != "$(ip maddress show)" ]; then
    fail "maddress show (all) differs from oracle"
  fi
  echo "PASS: maddress show (all devices) matches iproute2"
  out=""
  ipx 0 -4 maddress show dev d0
  if printf '%s\n' "${out}" | grep -q "inet6"; then
    fail "-4 maddress show must list inet only"
  fi
  echo "PASS: -4 maddress show filters to inet"
  ipx 0 maddress del 01:00:5e:00:00:77 dev d0
  out=""
  ipx 0 maddress show dev d0
  if printf '%s\n' "${out}" | grep -q "01:00:5e:00:00:77"; then
    fail "maddress del left the join behind"
  fi
  echo "PASS: maddress del removed the join"
  ipx 1 maddress del 01:00:5e:00:01:02 dev d0      # never joined
  expect_out "No such file or directory" "maddress del missing names ENOENT"
  ipx 2 maddress add 01:00:5e:00:00:77
  ipx 1 maddress add 01:00:5e:00:00 dev d0         # short lladdr

  # --- ip rule ---
  ipx 0 rule add from 10.40.0.0/16 table 100 priority 1040
  ipx 0 rule add to 10.41.0.0/24 iif d0 table 101 priority 1041
  ipx 0 rule add blackhole priority 1042
  ipx 0 -6 rule add from 2001:db8:40::/64 table 100 priority 1043
  out=""
  ipx 0 rule show
  if [ "${out}" != "$(ip rule show)" ]; then
    fail "rule show differs from oracle: ${out}"
  fi
  echo "PASS: rule show matches iproute2"
  out=""
  ipx 0 -6 rule show
  if [ "${out}" != "$(ip -6 rule show)" ]; then
    fail "-6 rule show differs from oracle"
  fi
  echo "PASS: -6 rule show matches iproute2"
  if printf '%s\n' "${out}" | grep -qF "$(printf '1043:\tfrom 2001:db8:40::/64 lookup 100')"; then
    echo "PASS: v6 rule line shape"
  else
    fail "v6 rule line: ${out}"
  fi
  out=""
  ipx 0 rule show priority 1040
  if [ "${out}" != "$(printf '1040:\tfrom 10.40.0.0/16 lookup 100')" ]; then
    fail "rule show priority filter: ${out}"
  fi
  echo "PASS: rule show priority filter"
  ipx 0 rule del priority 1040
  ipx 0 rule del priority 1041
  ipx 0 rule del priority 1042
  ipx 0 -6 rule del priority 1043
  ipx 1 rule del priority 1040                     # already gone
  out=""
  ipx 0 rule show
  if [ "${out}" != "$(ip rule show)" ]; then
    fail "rule show after del differs from oracle"
  fi
  echo "PASS: rule del restored the oracle view"

  # --- multipath and cross-family via ---
  ipx 0 route add 10.44.0.0/16 nexthop via 10.0.0.2 dev d0 weight 2 nexthop via 10.0.0.3 dev d0 onlink
  ipx 0 link add c_x1 type dummy
  ipx 0 link set c_x1 up
  ipx 0 -6 addr add 2001:db8:45::1/64 dev c_x1
  ipx 0 route add 10.45.0.0/16 via inet6 2001:db8:45::2 dev c_x1
  ipx 0 route add 10.46.0.0/16 nexthop via 10.0.0.2 dev d0 nexthop via inet6 2001:db8:45::3 dev c_x1
  out=""
  ipx 0 -o route show
  if [ "${out}" != "$(ip -o -4 route show)" ]; then
    fail "multipath/via rendering differs from oracle: ${out}"
  fi
  echo "PASS: -o route matches iproute2 with multipath and RTA_VIA"
  out=""
  ipx 0 route show
  if [ "${out}" != "$(ip -4 route show)" ]; then
    fail "indented multipath rendering differs from oracle"
  fi
  echo "PASS: indented nexthop block matches iproute2"
  # oracle messages: an inet gateway on an inet6 route has no RTA_VIA form (rc 2);
  # a gateway literal contradicting the route family exits 1
  ipx 2 route add 2001:db8:77::/64 via inet 10.0.0.2 dev d0
  expect_out "does not support RTA_VIA" "inet gateway on inet6 route exits 2"
  ipx 1 route add 2001:db8:78::/64 via 10.0.0.2 dev d0
  expect_out "inet6 address is expected" "v4 gateway on inet6 route exits 1"
  ipx 0 route add 2001:db8:76::/64 via inet6 2001:db8:45::2 dev c_x1
  out=""
  ipx 0 -6 route show
  expect_out "2001:db8:76::/64 via 2001:db8:45::2 dev c_x1" "same-family gateway prints bare"
  ipx 0 -6 route del 2001:db8:76::/64
  ipx 0 route del 10.44.0.0/16
  ipx 0 route del 10.45.0.0/16
  ipx 0 route del 10.46.0.0/16
  ipx 0 link del c_x1
  ipx 2 route add 10.47.0.0/16 nexthop foo

  # --- unsupported objects (out of scope) ---
  for o in tc xfrm netns userns tuntap monitor; do
    out=""
    ipx 1 "${o}" show
    expect_out "unsupported object" "unsupported object message for ${o}"
  done
  out=""
  ipx 1 bogus-object
  expect_out "unsupported object" "unknown object named"

  # --- route(8) ---
  # v4 table: columns and per-row rendering (flags, numeric default, reject
  # "-") derived from the net-tools route(8) binary; byte-compared below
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

  # diff the v4 table against the net-tools binary (not our printer): exercise
  # unicast, host, default and reject rows
  # order-insensitive: net-tools sorts, kernel dump order here
  if command -v route >/dev/null 2>&1; then
    ip route add 10.70.0.0/16 via 10.0.0.254 dev d0
    ip route add 10.70.0.1 via 10.0.0.254 dev d0
    ip route add unreachable 10.71.0.0/16
    ip route add default via 10.0.0.254 dev d0
    route -n | tail -n +3 | sort > "${T}/nt.out" 2>&1 || true
    "${T}/route" -n | tail -n +3 | sort > "${T}/lk.out" 2>&1 || true
    if [ "$(cat "${T}/nt.out")" = "$(cat "${T}/lk.out")" ]; then
      echo "PASS: route(8) v4 rows byte-identical to net-tools route -n"
    else
      diff "${T}/nt.out" "${T}/lk.out" >&2 || true
      fail "route(8) v4 rows differ from net-tools"
    fi
    ip route del 10.70.0.0/16 2>/dev/null || true
    ip route del 10.70.0.1 2>/dev/null || true
    ip route del unreachable 10.71.0.0/16 2>/dev/null || true
    ip route del default 2>/dev/null || true
  else
    echo "SKIP: net-tools route absent, route(8) table not byte-compared"
  fi

  # --- ifdown per kind: the stanza's device goes with it ---
  ifdx 0 dm0
  gone dm0
  echo "PASS: ifdown dm0 -> dummy removed"
  ifdx 0 stp0
  gone stp0
  echo "PASS: ifdown stp0 -> bridge removed (explicit bridge-stp)"
  ifdx 0 br0.10
  gone br0.10
  echo "PASS: ifdown br0.10 -> vlan removed"
  if [ "${vxlan_ok}" = 1 ]; then
    # system ip, not the ifdown tool: the mirror event alone must remove it
    ip link set vxlan0 down
    gone vxlan0
    echo "PASS: vxlan0 removed by an external link-down event"
  fi
  if [ "${bond_ok}" = 1 ]; then
    ifdx 0 bond0
    gone bond0
    for s in b1 b2; do
      if ip -o link show "${s}" | grep -q 'master bond0'; then
        fail "ifdown bond0 left ${s} enslaved"
      fi
    done
    echo "PASS: ifdown bond0 -> bond removed, b1/b2 released"
    ifdx 0 bond0 # defined, not configured: ifdown exits 0 (observed 0.8.37)
    if ip link show bond0 >/dev/null 2>&1; then
      fail "ifdown bond0 twice: device reappeared"
    fi
  fi
  ifdx 0 br0
  gone br0
  ip link show v0 >/dev/null 2>&1 || fail "ifdown br0 removed its port v0"
  if ip -o link show v0 | grep -q 'master '; then fail "ifdown br0 left v0 enslaved"; fi
  echo "PASS: ifdown br0 -> bridge removed, port v0 released and kept"
  # not a kind stanza: down only, never deleted
  ifdx 0 s0
  stay s0
  if ip -o link show s0 | grep -qE '^[0-9]+: s0: <[^>]*[,<]UP'; then
    fail "ifdown left s0 admin-up: $(ip -o link show s0)"
  fi
  echo "PASS: ifdown s0 -> non-kind stanza, device kept, down only"
  # br* name fallback on a device linkd never created: configured, not owned
  ifdx 0 brX
  stay brX
  if ip -o link show brX | grep -qE '^[0-9]+: brX: <[^>]*[,<]UP'; then
    fail "ifdown left brX admin-up: $(ip -o link show brX)"
  fi
  echo "PASS: ifdown brX -> name-matched stanza, device kept, down only"
  ip link set v1 down
  stay v1
  echo "PASS: stanza-less device survives a link-down event (v1)"

  # --- reload: dropped stanzas, ownership rule ---
  # stanzas retained, devices deleted: reload recreates
  reloadx 0
  for dev in br0 br0.10 br9 dm0 stp0 brX; do
    ip link show "${dev}" >/dev/null 2>&1 || fail "reload did not re-create ${dev}"
  done
  if ! ip -o link show v0 | grep -q 'master br0'; then
    fail "reload did not re-port v0: $(ip -o link show v0)"
  fi
  if ! ip -o addr show dev s0 | grep -qF '10.42.0.1/24'; then
    fail "reload did not re-address s0: $(ip -o addr show dev s0)"
  fi
  if ! ip -o addr show dev brX | grep -qF '10.45.0.1/24'; then
    fail "reload did not re-address brX: $(ip -o addr show dev brX)"
  fi
  echo "PASS: reload recreated the retained kind stanzas and their members"
  if [ "${bond_ok}" = 1 ]; then
    ip link show bond0 >/dev/null 2>&1 || fail "reload did not re-create bond0"
    if ! ip -o link show b1 | grep -q 'master bond0'; then
      fail "reload did not re-enslave b1: $(ip -o link show b1)"
    fi
    echo "PASS: reload recreated bond0 and re-enslaved b1"
  fi
  if [ "${vxlan_ok}" = 1 ]; then
    ip link show vxlan0 >/dev/null 2>&1 || fail "reload did not re-create vxlan0"
    echo "PASS: reload recreated vxlan0"
  fi

  # devices no stanza ever declared: never linkd-owned
  ip link add m0 type dummy
  outb=0
  if [ "${bond_ok}" = 1 ]; then
    ip link add outb type bond || outb=1
  fi

  # dropped: bond0, vxlan0, br0, br0.10, dm0, stp0, s0, brX; retained: lo, br9
  cat > "${T}/interfaces" <<'EOF'
auto lo
iface lo
    address 127.0.0.1/8

auto br9
iface br9
    bridge-ports w0
EOF
  reloadx 0
  for dev in bond0 vxlan0 br0 br0.10 dm0 stp0; do
    if [ "${dev}" = bond0 ] && [ "${bond_ok}" != 1 ]; then continue; fi
    if [ "${dev}" = vxlan0 ] && [ "${vxlan_ok}" != 1 ]; then continue; fi
    if ip link show "${dev}" >/dev/null 2>&1; then
      fail "reload kept ${dev} after its stanza was dropped"
    fi
  done
  echo "PASS: reload removed the devices of the dropped kind stanzas"
  ip link show brX >/dev/null 2>&1 \
    || fail "reload deleted brX after its name-matched stanza was dropped"
  if ! ip -o addr show dev brX | grep -qF '10.45.0.1/24'; then
    fail "reload touched brX addressing: $(ip -o addr show dev brX)"
  fi
  echo "PASS: dropped name-matched stanza left brX and its address alone"

  # removal order from the daemon log: dependent before underlay
  seq=$(sed -n 's/.*reload: \([^ ]*\) stanza dropped.*/\1/p' "${T}/linkd.log" | tr '\n' ' ')
  pos_a=$(printf '%s\n' "${seq}" | tr ' ' '\n' | grep -nxF br0.10 | cut -d: -f1)
  pos_b=$(printf '%s\n' "${seq}" | tr ' ' '\n' | grep -nxF br0 | cut -d: -f1)
  if [ -z "${pos_a}" ] || [ -z "${pos_b}" ] || [ "${pos_a}" -ge "${pos_b}" ]; then
    fail "removal order, dependent before underlay: ${seq}"
  fi
  echo "PASS: reload removed br0.10 before its underlay br0"

  # released members survive, unenslaved
  released=v0
  if [ "${bond_ok}" = 1 ]; then released="b1 b2 ${released}"; fi
  for m in ${released}; do
    ip link show "${m}" >/dev/null 2>&1 || fail "reload removed the released member ${m}"
    if ip -o link show "${m}" | grep -q 'master '; then
      fail "${m} still enslaved after its master's stanza was dropped"
    fi
  done
  echo "PASS: released slaves and bridge ports survive, no master left"

  # s0: addressing-only stanza dropped; interface and address untouched
  ip -o addr show dev s0 | grep -qF '10.42.0.1/24' \
    || fail "dropped non-kind stanza touched s0: $(ip -o addr show dev s0)"
  echo "PASS: dropped non-kind stanza left s0 addressing untouched"

  # no stanza: untouched devices survive; retained stanza keeps its device
  ip link show m0 >/dev/null 2>&1 || fail "reload removed m0 (no stanza)"
  if [ "${outb}" = 0 ]; then
    ip link show outb >/dev/null 2>&1 || fail "reload removed outb (bond, no stanza)"
    echo "PASS: stanza-less devices survive reload (m0 dummy, outb bond)"
  else
    echo "PASS: stanza-less dummy survives reload (m0; bond module absent)"
  fi
  ip -o addr show dev lo | grep -qF '127.0.0.1/8' || fail "retained stanza lost lo's address"
  ip -o link show w0 | grep -q 'master br9' || fail "retained bridge stanza lost its port: $(ip -o link show w0)"
  echo "PASS: retained stanzas kept lo addressing and br9's port"

  # unparseable config: reload answers the error, removes nothing
  cat > "${T}/interfaces" <<'EOF'
auto lo
iface lo
    bond-nosuchopt 1
EOF
  reloadx 1
  ip link show br9 >/dev/null 2>&1 || fail "failed reload removed br9"
  echo "PASS: failed reload removed no devices"

  kill -0 "${dpid}" 2>/dev/null || fail "daemon died during stanza teardown"
  echo "PASS: daemon survived stanza teardown (both removal paths)"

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
