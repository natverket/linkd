#!/bin/sh
# Hook runtime semantics against the live daemon (netns): ordered lists,
# aliases, IF_* env, phase values.
#
# interfaces(5) ENVIRONMENT VARIABLES: PHASE distinguishes pre-up/post-up/
# pre-down/post-down; up/down are aliases appending to the post-up/pre-down
# lists. ifup(8): pre-up before bring-up, up commands after.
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
for c in ip ifup ifdown ifquery; do ln -s "${BIN}" "${T}/bin/$c"; done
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
  ${BIN} --config ${T}/linkd.cnf --resync-interval 0 >${T}/linkd.log 2>&1 &
  dpid=\$!
  i=0
  while [ \$i -lt 150 ] && ! grep -q '^K2 ' ${LOG}; do sleep 0.1; i=\$((i + 1)); done
  ${T}/bin/ifdown hk2
  i=0
  while [ \$i -lt 150 ] && ! grep -q '^D4 ' ${LOG}; do sleep 0.1; i=\$((i + 1)); done
  kill -TERM \$dpid 2>/dev/null
  wait \$dpid 2>/dev/null || true
" || cat "${T}/linkd.log" >&2

# --- env contents -------------------------------------------------------------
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

# hooks ran as the daemon's children: state settled
grep -q "^C1 " "${LOG}" || { echo "FAIL: post-up list never ran" >&2; exit 1; }
echo "==> test_hooks done"
