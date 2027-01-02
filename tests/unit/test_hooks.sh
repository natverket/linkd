#!/bin/sh
# Hook runtime matrix against the live daemon (netns).
#
# interfaces(5): PHASE per list; up/down alias onto post-up/pre-down.
# ifup(8): pre-up runs before bring-up, up commands after.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

echo "==> test_hooks: runtime hook matrix"

BUILD_DIR=$(ensure_built "${ROOT}")
BIN="${BUILD_DIR}/linkd"
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
mkdir -p "${T}/bin"
for c in ip ifup ifdown ifquery ifreload linkctl; do ln -s "${BIN}" "${T}/bin/$c"; done
LOG="${T}/hooks.log"
: > "${LOG}"

cat > "${T}/interfaces" <<EOF
auto hk1
iface hk1 inet static
    address 10.60.0.1/24
    pre-up echo "U \$PHASE \$MODE \$IFACE \$IF_ADDRESS \$IF_NETMASK \$IF_BROADCAST \$IF_H2A_MARK" >> ${LOG}
    pre-up echo "U2 \$PHASE" >> ${LOG}
    up echo "A1 \$PHASE" >> ${LOG}
    post-up echo "B1 \$PHASE" >> ${LOG}
    up echo "C1 \$PHASE" >> ${LOG}
    h2a-mark odd!value

auto hk2
iface hk2 inet static
    address 10.60.1.1/24
    post-up echo "K2 \$PHASE" >> ${LOG}
    pre-down echo "D1 \$PHASE \$MODE" >> ${LOG}
    down echo "D2 \$PHASE" >> ${LOG}
    pre-down echo "D3 \$PHASE" >> ${LOG}
    post-down echo "D4 \$PHASE" >> ${LOG}

auto g1
iface g1 inet static
    address 10.60.2.1/24
    pre-up exit 3
    post-up echo "G1-NEVER" >> ${LOG}

auto g2
iface g2 inet static
    address 10.60.3.1/24
    post-up echo "G2-OK" >> ${LOG}
    post-up exit 7
    post-up echo "G2-AFTER" >> ${LOG}

auto a1
iface a1 inet static
    address 10.64.1.1/24

no-auto-down a1

allow-hotplug h1
iface h1 inet static
    address 10.64.2.1/24

allow-hotplug h2
iface h2 inet static
    address 10.64.3.1/24

iface m1 inet static
    address 10.64.4.1/24

auto vxb
iface vxb inet static
    address 10.65.0.1/24
    vxlan-id 7
    vxlan-physdev nosuchunder

auto bm1
iface bm1 inet static
    address 10.65.1.1/24
    bond-master nosuchbond
EOF

cat > "${T}/linkd.cnf" <<EOF
config_iface ${T}/interfaces
EOF

if ! unshare --user --map-root-user --net true 2>/dev/null; then
  echo "SKIP: netns unavailable, hooks untested"
  exit 0
fi

unshare --user --map-root-user --net sh -c "
  ${T}/bin/ip link add hk1 type dummy
  ${T}/bin/ip link add hk2 type dummy
  ${T}/bin/ip link add g1 type dummy
  ${T}/bin/ip link add g2 type dummy
  ${T}/bin/ip link add a1 type dummy
  ${T}/bin/ip link add h1 type dummy
  ${T}/bin/ip link add m1 type dummy
  ${T}/bin/ip link add bm1 type dummy
  ${BIN} --config ${T}/linkd.cnf --resync-interval 0 --ready-file ${T}/ready >${T}/linkd.log 2>&1 &
  dpid=\$!
  i=0
  while [ \$i -lt 150 ] && [ ! -f ${T}/ready ]; do sleep 0.1; i=\$((i + 1)); done
  i=0
  while [ \$i -lt 150 ] && ! grep -q '^K2 ' ${LOG}; do sleep 0.1; i=\$((i + 1)); done
  # g1/g2 settled before status
  sleep 1
  {
    echo \"G1FLAGS \$(ip -o link show g1 | sed -n 's/.*g1: <\([^>]*\)>.*/\1/p')\"
    echo \"G1ADDR \$(ip -o addr show dev g1 | grep -c 'inet ')\"
    echo \"G2FLAGS \$(ip -o link show g2 | sed -n 's/.*g2: <\([^>]*\)>.*/\1/p')\"
    echo \"G2ADDR \$(ip -o addr show dev g2 | grep -c 'inet ')\"
    echo \"A1 \$(ip -o addr show dev a1 | grep -c 10.64)\"
    echo \"H1 \$(ip -o addr show dev h1 | grep -c 10.64)\"
    echo \"M0 \$(ip -o link show m1 | grep -c 'UP,LOWER_UP')\"
    echo \"VB \$(ip -o link show vxb 2>/dev/null | grep -c ': vxb')\"
    echo \"BMF \$(ip -o link show bm1 | sed -n 's/.*bm1: <\([^>]*\)>.*/\1/p')\"
    echo \"BMA \$(ip -o addr show dev bm1 | grep -c 'inet ')\"
    echo \"U1 \$(grep -c '^U ' ${LOG})\"
  } > ${T}/status
  ${T}/bin/ip link add h2 type dummy
  ${T}/bin/ip link set m1 up
  i=0
  while [ \$i -lt 100 ] && [ \$(ip -o addr show dev h2 | grep -c 10.64) = 0 ]; do sleep 0.1; i=\$((i + 1)); done
  sleep 1
  {
    echo \"H2 \$(ip -o addr show dev h2 | grep -c 10.64)\"
    echo \"M1 \$(ip -o addr show dev m1 | grep -c 10.64)\"
  } >> ${T}/status
  ${T}/bin/ifdown hk2
  i=0
  while [ \$i -lt 150 ] && ! grep -q '^D4 ' ${LOG}; do sleep 0.1; i=\$((i + 1)); done
  # intent: manual configures via ifup only; applied ifup is a no-op (ifup(8))
  ${T}/bin/ifup m1
  ${T}/bin/ifup hk1
  {
    echo \"M2 \$(ip -o addr show dev m1 | grep -c 10.64)\"
    ${T}/bin/ifup >/dev/null 2>&1; echo \"USGR \$?\"
    ${T}/bin/ifup --bogus x >/dev/null 2>&1; echo \"UBOGUS \$?\"
    ${T}/bin/ifdown undefined-if >/dev/null 2>&1; echo \"UDEF \$?\"
    ${T}/bin/ifreload >/dev/null 2>&1; echo \"IRELOAD \$?\"
  } >> ${T}/status
  ${T}/bin/ifup -a >/dev/null 2>&1; echo \"UALL \$?\" >> ${T}/status
  ${T}/bin/linkctl server/discover > ${T}/discover.out 2>&1
  echo \"H1B \$(ip -o addr show dev h1 | grep -c 10.64)\" >> ${T}/status
  ${T}/bin/ifdown -a >/dev/null 2>&1; echo \"DALL \$?\" >> ${T}/status
  echo \"A1B \$(ip -o addr show dev a1 | grep -c 10.64)\" >> ${T}/status
  echo \"HK1B \$(ip -o link show hk1 | sed -n 's/.*hk1: <\([^>]*\)>.*/\1/p')\" >> ${T}/status
  ${T}/bin/ifup hk1
  i=0
  while [ \$i -lt 100 ] && [ \$(grep -c '^U ' ${LOG}) -lt 2 ]; do sleep 0.1; i=\$((i + 1)); done
  echo \"U2 \$(grep -c '^U ' ${LOG})\" >> ${T}/status
  ${T}/bin/ip link set g1 up
  sleep 1
  echo \"G1BFLAGS \$(ip -o link show g1 | sed -n 's/.*g1: <\([^>]*\)>.*/\1/p')\" >> ${T}/status
  kill -TERM \$dpid 2>/dev/null
  wait \$dpid 2>/dev/null || true
" || cat "${T}/linkd.log" >&2

# degraded fallback: netns with no daemon
unshare --user --map-root-user --net sh -c "
  ${T}/bin/ip link add t1 type dummy
  ${T}/bin/ifup t1 >${T}/fb.log 2>&1
  echo \"FBRC \$?\"
  echo \"FBWARN \$(grep -c 'not reachable' ${T}/fb.log)\"
  echo \"FBUP \$(ip -o link show t1 | grep -c 'UP,LOWER_UP')\"
  ${T}/bin/ifup -a >>${T}/fb.log 2>&1
  echo \"FBALL \$?\"
" > "${T}/fallback" 2>&1

# --- env contents -------------------------------------------------------------
st() { awk -v k="$1" '$1==k{print $2}' "${T}/status"; }
assert_st() { # assert_st KEY EXPECT DESC
  got=$(st "$1")
  [ "$got" = "$2" ] || { echo "FAIL: $3: got '$got' want '$2'" >&2; exit 1; }
  echo "PASS: $3"
}
assert_file_contains "${LOG}" "U pre-up start hk1 10.60.0.1 255.255.255.0 10.60.0.255 odd!value" \
  "pre-up env: PHASE/MODE/IFACE + IF_ADDRESS/netmask/broadcast + unknown IF_*"

# --- list order ---------------------------------------------------------------
line_of() { grep -n "^$1 " "${LOG}" | head -1 | cut -d: -f1; }
u=$(line_of U); u2=$(line_of U2)
[ -n "$u" ] && [ -n "$u2" ] && [ "$u2" = "$((u + 1))" ] \
  || { echo "FAIL: pre-up repeats not in file order (u=$u u2=$u2)" >&2; exit 1; }
echo "PASS: repeated pre-up lines run in file order"
a=$(line_of A1); b=$(line_of B1); c=$(line_of C1)
[ -n "$a" ] && [ "$b" = "$((a + 1))" ] && [ "$c" = "$((b + 1))" ] \
  || { echo "FAIL: up/post-up not one list in file order (a=$a b=$b c=$c)" >&2; exit 1; }
echo "PASS: up aliases append to the post-up list, file order"
grep '^A1 ' "${LOG}" | grep -q "post-up" \
  || { echo "FAIL: up alias PHASE not post-up" >&2; exit 1; }
echo "PASS: PHASE=post-up for up alias lines (interfaces(5))"
d1=$(line_of D1); d2=$(line_of D2); d3=$(line_of D3); d4=$(line_of D4)
[ -n "$d1" ] && [ "$d2" = "$((d1 + 1))" ] && [ "$d3" = "$((d2 + 1))" ] && [ "$d4" = "$((d3 + 1))" ] \
  || { echo "FAIL: down list order wrong (d1=$d1 d2=$d2 d3=$d3 d4=$d4)" >&2; exit 1; }
echo "PASS: down aliases append to the pre-down list, file order"
grep '^D1 ' "${LOG}" | grep -q "pre-down stop" \
  || { echo "FAIL: pre-down PHASE/MODE wrong" >&2; exit 1; }
grep '^D4 ' "${LOG}" | grep -q "post-down" \
  || { echo "FAIL: post-down PHASE wrong" >&2; exit 1; }
echo "PASS: PHASE pre-down/post-down, MODE=stop on the down side"

grep -q "^C1 " "${LOG}" || { echo "FAIL: post-up list never ran" >&2; exit 1; }
echo "PASS: post-up list ran"

# --- pre-up gating: interfaces(5) pre-up failure -> not configured, link not up
g1f=$(st G1FLAGS)
case "$g1f" in
  *UP*) echo "FAIL: pre-up failure left g1 admin-up: $g1f" >&2; exit 1 ;;
esac
echo "PASS: pre-up failure leaves the link down (interfaces(5))"
assert_st G1ADDR 0 "pre-up failure skips addressing"
grep -q '^G1-NEVER' "${LOG}" && { echo "FAIL: post-up ran after pre-up failure" >&2; exit 1; }
echo "PASS: pre-up failure skips post-up"

# --- post-up failure: link keeps its state, later hooks stop (interfaces(5))
g2f=$(st G2FLAGS)
case "$g2f" in
  *UP,LOWER_UP*) : ;;
  *) echo "FAIL: post-up failure tore g2 down: $g2f" >&2; exit 1 ;;
esac
assert_st G2ADDR 1 "g2 addressing kept past post-up failure"
grep -q '^G2-OK' "${LOG}" || { echo "FAIL: G2-OK missing" >&2; exit 1; }
grep -q '^G2-AFTER' "${LOG}" && { echo "FAIL: post-up list continued past failure" >&2; exit 1; }
echo "PASS: post-up failure keeps link up+addressed, list stops at the failure"

# --- applied-state: procedure runs once, re-arms after down ---
assert_st U1 1 "self-event and no-op ifup do not re-run the procedure"
g1b=$(st G1BFLAGS)
case "$g1b" in
  *UP*) echo "FAIL: external up left g1 up despite failing pre-up: $g1b" >&2; exit 1 ;;
esac
n=$(grep -c 'hook .exit 3. failed' "${T}/linkd.log")
# g1 attempts: boot apply, ifreload, ifup -a, external flip
[ "$n" = "4" ] || { echo "FAIL: pre-up attempts $n, want 4" >&2; exit 1; }
echo "PASS: external up re-runs the procedure (applied cleared by the abort)"

# --- class split: auto=apply, allow-hotplug=appearance, manual=never --------
# ifup(8) --allow=hotplug includes auto stanzas; ifup -a excludes hotplug-only
assert_st A1 1 "auto stanza applies at boot (ifup -a)"
assert_st H1 0 "allow-hotplug-only stanza idle while present at boot"
assert_st H2 1 "allow-hotplug iface configures on NEWLINK appearance"
assert_st M0 0 "daemon never raised the unclassed iface at boot"
assert_st M1 0 "manual iface: external up configures nothing"
echo "PASS: class split per ifup(8) --allow semantics"

# --- failed creation/enslave: no half-configured admin-UP device (ifup(8)) ---
assert_st VB 0 "no device left behind by failed vxlan creation"
grep -q 'vxlan create failed' "${T}/linkd.log" \
  || { echo "FAIL: no vxlan create failure logged" >&2; exit 1; }
bmf=$(st BMF)
case "$bmf" in
  *UP*) echo "FAIL: bm1 admin-up after enslave failure: $bmf" >&2; exit 1 ;;
esac
assert_st BMA 0 "bm1 unaddressed after abort"
echo "PASS: aborted procedures leave no half-configured admin-UP device"

# --- intent channel through the control socket (ifup/ifdown) -----------------
assert_st M2 1 "manual iface configures via ifup intent"
assert_st USGR 1 "ifup without args: usage exit 1 (ifup(8))"
assert_st UBOGUS 1 "unknown ifup flag: exit 1"
assert_st UDEF 1 "ifdown of undefined iface: exit 1 (ifdown(8))"
assert_st IRELOAD 0 "ifreload reaches the daemon"
assert_st UALL 1 "ifup -a continues past failures, reports 1 (ifup(8))"
assert_st H1B 0 "ifup -a leaves hotplug-only untouched"
assert_st DALL 0 "ifdown -a succeeds on the configured set"
assert_st A1B 1 "no-auto-down iface survives ifdown -a (interfaces(5))"
hk1b=$(st HK1B)
case "$hk1b" in
  *UP*) echo "FAIL: ifdown -a left hk1 up: $hk1b" >&2; exit 1 ;;
esac
echo "PASS: ifdown -a tears down the configured set (lo included, observed 0.8.37)"
assert_st U2 2 "ifup after full down re-runs the procedure"

# --- degraded fallback: no daemon ---------------------------------------------
fbget() { awk -v k="$1" '$1==k{print $2}' "${T}/fallback"; }
[ "$(fbget FBRC)" = "0" ] || { echo "FAIL: fallback ifup rc=$(fbget FBRC)" >&2; exit 1; }
[ "$(fbget FBWARN)" = "1" ] || { echo "FAIL: fallback warning missing" >&2; exit 1; }
[ "$(fbget FBUP)" = "1" ] || { echo "FAIL: fallback did not set admin state" >&2; exit 1; }
[ "$(fbget FBALL)" = "1" ] || { echo "FAIL: fallback ifup -a rc=$(fbget FBALL), want 1" >&2; exit 1; }
echo "PASS: no daemon: ifup warns and toggles admin state; -a errors"

# --- discovery lists the intent methods ---------------------------------------
grep -q '"iface.up"' "${T}/discover.out" \
  || { echo "FAIL: iface.up missing from server/discover" >&2; exit 1; }
grep -q '"iface.down"' "${T}/discover.out" \
  || { echo "FAIL: iface.down missing from server/discover" >&2; exit 1; }
echo "PASS: server/discover lists iface.up/iface.down with schemas"
echo "==> test_hooks done"
