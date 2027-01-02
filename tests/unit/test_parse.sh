#!/bin/sh
# Parse the real config grammar through the real parser objects.
#
# This links the actual ifaces/config objects out of the build tree rather than
# re-implementing the grammar, so it fails when the parser changes behaviour
# rather than when a test fixture drifts.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

echo "==> test_parse: interfaces, source, vlan, bridge, hooks, IPv6"

BUILD_DIR=$(ensure_built "${ROOT}")

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

# Config lives under the temp dir, and the harness is told where via argv.
# The original version hardcoded a fixed /tmp path, which two
# concurrent runs would silently share.
CFGDIR="${TMPDIR}/etc/network"
mkdir -p "${CFGDIR}/interfaces.d"

cat > "${CFGDIR}/interfaces" <<'EOF'
source interfaces.d/*.cnf
auto lo
iface lo
    address 127.0.0.1/8
    address ::1/128

auto br0
iface br0
    address 10.20.0.1/24
    bridge-ports eth0
    bridge-stp off
    pre-up echo pre-up-br0
    post-up echo post-up-br0
    pre-up echo pre-up-br0-second
    up echo up-alias-br0
    h2a-marker yes
    totally-unknown aborts-not

auto eth0.100
iface eth0.100
    address 10.100.0.1/24
    address 2001:db8:100::1/64
    vlan-raw-device eth0

auto bond0
iface bond0
    address 10.40.0.1/24
    bond-mode 802.3ad
    bond-slaves s1 s2
    bond-miimon 100
    bond-xmit-hash-policy layer3+4
    bond_lacp_rate fast

auto vxlan0
iface vxlan0
    address 10.41.0.1/24
    vxlan-id 4242
    vxlan-local-tunnelip 10.30.0.1
    vxlan-svcnodeip 10.30.0.2
    vxlan-physdev br0
    vxlan-port 4789
    vxlan-learning off
    vxlan-ttl auto
    vxlan-tos inherit
    vxlan-ageing 300
    vxlan-udp-csum no

auto dummy0
iface dummy0
    link-type dummy

auto br9
iface br9
    address 10.50.0.1/24

iface tmplt inet static
    mtu 1450
    hwaddress 02:aa:bb:cc:dd:ee
    address 10.77.0.1/24
    pre-up echo T
    h2a-mark tmpl!value
    h2a-empty

iface inh1 inherits tmplt
    address 10.77.1.1/24
    mtu 9000
    pre-up echo C
    h2a-empty child!value
    h2a-dup one
    h2a-dup two

iface inh2 inet inherits tmplt
    hwaddress 02:11:22:33:44:55

rename rsrc=rdst rsrc2=rdst2
no-auto-down na1
no-scripts ns1

iface sem1 inet static
    address 10.78.9.1
    netmask 255.255.255.0
    pointopoint 10.78.9.2
    scope site
    metric 7
    hwaddress ether 02:33:44:55:66:77

iface sem2 inet static
    hwaddress random
EOF

cat > "${CFGDIR}/interfaces.d/dummy.cnf" <<'EOF'
iface dummy1
    address 10.99.0.1/24
    pre-up touch /tmp/pre
    post-up touch /tmp/post
EOF

cat > "${TMPDIR}/test_parse.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "util/config.h"
#include "config/ifaces.h"

/* argv[1] = interfaces file, argv[2] = its directory (for `source`)
   argv[3] = mode: full (default) | sd | fail */
int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: test_parse <file> <dir> [mode]\n"); return 2; }
  const char *mode = argc > 3 ? argv[3] : "full";
  ifaces_register();
  FILE *f = fopen(argv[1], "r");
  if (!f) { fprintf(stderr, "cannot open %s\n", argv[1]); return 2; }
  int rc = cfg_parse(cfg_ns_get("interfaces"), argv[2], f, NULL);
  fclose(f);

  /* fail mode: exit 0 iff parse failed, not crashed */
  if (!strcmp(mode, "fail")) {
    if (rc == 0) { fprintf(stderr, "expected parse failure\n"); return 1; }
    return 0;
  }
  /* ok mode: exit 0 iff parse succeeded, no model checks */
  if (!strcmp(mode, "ok")) {
    if (rc != 0) { fprintf(stderr, "expected parse success\n"); return 1; }
    return 0;
  }
  if (rc != 0) { fprintf(stderr, "cfg_parse rc=%d\n", rc); return 1; }

  /* sd mode: source-directory -> run-parts filter */
  if (!strcmp(mode, "sd")) {
    if (!ifaces_find("sd_in"))  { fprintf(stderr, "run-parts file not sourced\n"); return 1; }
    if (ifaces_find("sd_out"))  { fprintf(stderr, "non-run-parts file sourced\n"); return 1; }
    printf("source-directory filter ok\n");
    return 0;
  }

  /* cont mode: interfaces(5) backslash-newline joins (config.c read_line) */
  if (!strcmp(mode, "cont")) {
    struct linkd_iface *p1 = ifaces_find("p1");
    struct linkd_iface *p2 = ifaces_find("p2");
    if (!p1 || !p2) { fprintf(stderr, "cont: p1/p2 missing\n"); return 1; }
    if (!(p1->auto_flag & IFACE_AUTO) || !(p2->auto_flag & IFACE_AUTO)) {
      fprintf(stderr, "cont: continued auto list flags missing\n"); return 1;
    }
    if (!p1->bond_slaves || strcmp(p1->bond_slaves, "s1 s2 s3")) {
      fprintf(stderr, "cont: bond-slaves join wrong: %s\n", p1->bond_slaves ? p1->bond_slaves : "(null)");
      return 1;
    }
    if (!p1->pre_up || strcmp(p1->pre_up->cmd, "echo one two")) {
      fprintf(stderr, "cont: pre-up join wrong\n"); return 1;
    }
    if (!p1->pre_down || strcmp(p1->pre_down->cmd, "echo pd quoted tail")) {
      fprintf(stderr, "cont: pre-down quote join wrong\n"); return 1;
    }
    printf("continuation joins ok\n");
    return 0;
  }

  struct linkd_iface *lo   = ifaces_find("lo");
  struct linkd_iface *br0  = ifaces_find("br0");
  struct linkd_iface *vlan = ifaces_find("eth0.100");
  struct linkd_iface *dum  = ifaces_find("dummy1");

  if (!lo)          { fprintf(stderr, "lo not found\n"); return 1; }
  if (!lo->addrs)   { fprintf(stderr, "lo addrs missing\n"); return 1; }

  int addrc = 0;
  for (struct iface_addr *addr = lo->addrs; addr; addr = addr->next) addrc++;
  if (addrc < 2) { fprintf(stderr, "lo addrc %d expected 2 (IPv6 first-class)\n", addrc); return 1; }

  if (!br0)                { fprintf(stderr, "br0 not found\n"); return 1; }
  if (!br0->bridge_ports)  { fprintf(stderr, "br0 bridge-ports missing\n"); return 1; }
  int preups = 0, postups = 0;
  for (struct iface_hook *hook = br0->pre_up; hook; hook = hook->next) preups++;
  for (struct iface_hook *hook = br0->post_up; hook; hook = hook->next) postups++;
  if (preups != 2) { fprintf(stderr, "br0 pre-up repeats collapsed: %d\n", preups); return 1; }
  if (postups != 2) { fprintf(stderr, "br0 up alias did not append to post-up: %d\n", postups); return 1; }
  // interfaces(5): lists keep file order
  if (strcmp(br0->post_up->cmd, "echo post-up-br0") || strcmp(br0->post_up->next->cmd, "echo up-alias-br0")) {
    fprintf(stderr, "br0 post-up order wrong: %s | %s\n", br0->post_up->cmd, br0->post_up->next->cmd); return 1;
  }
  int marker = 0;
  for (struct iface_option *opt = br0->options; opt; opt = opt->next) {
    if (!strcasecmp(opt->name, "h2a-marker") && opt->value && !strcmp(opt->value, "yes")) marker = 1;
    if (!strcasecmp(opt->name, "totally-unknown")) marker |= 2;
  }
  if (marker != 3) { fprintf(stderr, "br0 options bag incomplete: %d\n", marker); return 1; }

  if (!vlan || vlan->vlan_id != 100) { fprintf(stderr, "vlan missing or id != 100\n"); return 1; }

  /* proves `source interfaces.d/*.cnf` was followed */
  if (!dum) { fprintf(stderr, "dummy1 not found: source directive did not load interfaces.d\n"); return 1; }

  struct linkd_iface *bnd = ifaces_find("bond0");
  if (!bnd || !iface_is_bond(bnd) || iface_is_bridge(bnd)) {
    fprintf(stderr, "bond0 missing or not flagged as bond master\n"); return 1;
  }
  if (!bnd->bond_mode || strcmp(bnd->bond_mode, "802.3ad")) { fprintf(stderr, "bond-mode wrong\n"); return 1; }
  if (!bnd->bond_slaves || strcmp(bnd->bond_slaves, "s1 s2")) { fprintf(stderr, "bond-slaves wrong\n"); return 1; }
  if (bnd->bond_miimon != 100) { fprintf(stderr, "bond-miimon wrong\n"); return 1; }
  int bopts = 0, xmit = 0, lacp = 0;
  for (struct iface_bond_opt *entry = bnd->bond_opts; entry; entry = entry->next) {
    bopts++;
    if (!strcmp(entry->name, "xmit-hash-policy") && !strcmp(entry->value, "layer3+4")) xmit = 1;
    if (!strcmp(entry->name, "lacp_rate") && !strcmp(entry->value, "fast")) lacp = 1;
  }
  if (bopts != 2 || !xmit || !lacp) {
    fprintf(stderr, "bond remainder opts %d xmit %d lacp %d\n", bopts, xmit, lacp); return 1;
  }

  struct linkd_iface *vx = ifaces_find("vxlan0");
  if (!vx || !iface_is_vxlan(vx) || iface_is_bridge(vx) || iface_is_bond(vx)) {
    fprintf(stderr, "vxlan0 missing or misclassified\n"); return 1;
  }
  if (vx->vxlan_id != 4242) { fprintf(stderr, "vxlan-id wrong\n"); return 1; }
  if (!vx->vxlan_local || strcmp(vx->vxlan_local, "10.30.0.1")) { fprintf(stderr, "vxlan-local-tunnelip wrong\n"); return 1; }
  if (!vx->vxlan_group || strcmp(vx->vxlan_group, "10.30.0.2") || vx->vxlan_group_mcast != 0) {
    fprintf(stderr, "vxlan-svcnodeip wrong\n"); return 1;
  }
  if (!vx->vxlan_physdev || strcmp(vx->vxlan_physdev, "br0")) { fprintf(stderr, "vxlan-physdev wrong\n"); return 1; }
  if (vx->vxlan_port != 4789 || vx->vxlan_learning != 0 || vx->vxlan_ttl != 0) {
    fprintf(stderr, "vxlan port/learning/ttl(auto=0) wrong\n"); return 1;
  }
  if (vx->vxlan_tos != 1 || vx->vxlan_ageing != 300 || vx->vxlan_udp_csum != 0) {
    fprintf(stderr, "vxlan tos(inherit=1)/ageing/udp-csum wrong\n"); return 1;
  }

  struct linkd_iface *dm = ifaces_find("dummy0");

  struct linkd_iface *i1 = ifaces_find("inh1");
  if (!i1) { fprintf(stderr, "inh1 missing\n"); return 1; }
  if (!i1->family || strcmp(i1->family, "inet")) { fprintf(stderr, "inherits family fallback wrong\n"); return 1; }
  if (i1->mtu != 1450) { fprintf(stderr, "inherits parent-wins scalar wrong\n"); return 1; }
  if (!i1->hwaddress || strcmp(i1->hwaddress, "02:aa:bb:cc:dd:ee")) { fprintf(stderr, "inherits hwaddress wrong\n"); return 1; }
  if (!i1->addrs || strcmp(i1->addrs->address, "10.77.0.1/24") ||
      !i1->addrs->next || strcmp(i1->addrs->next->address, "10.77.1.1/24")) {
    fprintf(stderr, "inherits address order parent-first wrong\n"); return 1;
  }
  if (!i1->pre_up || strcmp(i1->pre_up->cmd, "echo T") ||
      !i1->pre_up->next || strcmp(i1->pre_up->next->cmd, "echo C")) {
    fprintf(stderr, "inherits hook order parent-first wrong\n"); return 1;
  }
  if (!i1->options || strcmp(i1->options->name, "mtu") || strcmp(i1->options->value, "1450")) {
    fprintf(stderr, "inherits bag parent-first wrong\n"); return 1;
  }
  // empty parent value shadows a set child value (execute.c get_var first entry)
  for (const struct iface_option *o = i1->options; o; o = o->next) {
    if (!strcmp(o->name, "h2a-empty")) {
      if (o->value[0] != '\0') { fprintf(stderr, "inherits empty-parent shadow wrong\n"); return 1; }
      break;
    }
  }
  struct linkd_iface *i2 = ifaces_find("inh2");
  if (!i2 || !i2->method || strcmp(i2->method, "static")) { fprintf(stderr, "inherits method fallback wrong\n"); return 1; }
  if (!i2->hwaddress || strcmp(i2->hwaddress, "02:aa:bb:cc:dd:ee")) { fprintf(stderr, "inherits hwaddress parent-wins wrong\n"); return 1; }
  // duplicate bag option keeps the last value (config.c newline-join documented as divergence)
  int dup_seen = 0;
  for (const struct iface_option *o = i1->options; o; o = o->next) {
    if (!strcmp(o->name, "h2a-dup")) {
      dup_seen = 1;
      if (strcmp(o->value, "two")) { fprintf(stderr, "duplicate bag option wrong\n"); return 1; }
      break;
    }
  }
  if (!dup_seen) { fprintf(stderr, "duplicate bag option missing\n"); return 1; }

  const struct iface_rename *rn = ifaces_renames();
  if (!rn || strcmp(rn->cur, "rsrc") || strcmp(rn->newname, "rdst") || !rn->next ||
      strcmp(rn->next->cur, "rsrc2") || strcmp(rn->next->newname, "rdst2")) {
    fprintf(stderr, "rename entries wrong\n"); return 1;
  }

  struct linkd_iface *s1 = ifaces_find("sem1");
  if (!s1 || !s1->pointopoint || strcmp(s1->pointopoint, "10.78.9.2")) { fprintf(stderr, "pointopoint wrong\n"); return 1; }
  if (s1->scope != 200) { fprintf(stderr, "scope site wrong\n"); return 1; }
  if (s1->metric != 7) { fprintf(stderr, "metric wrong\n"); return 1; }
  if (!s1->hwaddress || strcmp(s1->hwaddress, "02:33:44:55:66:77")) { fprintf(stderr, "hwaddress class strip wrong\n"); return 1; }
  struct linkd_iface *s2 = ifaces_find("sem2");
  if (!s2 || !s2->hwaddress || strlen(s2->hwaddress) != 17) { fprintf(stderr, "hwaddress random wrong\n"); return 1; }
  unsigned first_octet = 0;
  if (sscanf(s2->hwaddress, "%02x", &first_octet) != 1 || !(first_octet & 0x2) || (first_octet & 0x1)) {
    fprintf(stderr, "hwaddress random not locally-administered unicast\n"); return 1;
  }
  if (!ifaces_no_auto_down("na1") || ifaces_no_auto_down("nb")) {
    fprintf(stderr, "no-auto-down entries wrong\n"); return 1;
  }
  if (!dm || !iface_is_dummy(dm) || !iface_owns_device(dm) || iface_is_bridge(dm)) {
    fprintf(stderr, "dummy0 missing or not a dummy kind device\n"); return 1;
  }
  if (dm->link_type && strcmp(dm->link_type, "dummy")) { fprintf(stderr, "link-type value wrong\n"); return 1; }

  // sourced file has no kind directive: not a device linkd owns
  struct linkd_iface *d1 = ifaces_find("dummy1");
  if (!d1 || iface_owns_device(d1) || iface_is_dummy(d1)) {
    fprintf(stderr, "dummy1 must not be a kind device\n"); return 1;
  }

  struct linkd_iface *br = ifaces_find("br0");
  if (!br || !iface_owns_device(br)) { fprintf(stderr, "br0 (bridge-ports) must be owned\n"); return 1; }

  // br* name fallback: configured and created, never owned
  struct linkd_iface *br9 = ifaces_find("br9");
  if (!br9 || !iface_is_bridge(br9) || iface_owns_device(br9)) {
    fprintf(stderr, "br9 must match by name yet own nothing\n"); return 1;
  }

  printf("parse ok: lo addrs %d, br0 ports %s, vlan %d, sourced dummy1, bond0/vxlan0/dummy0 ok\n",
         addrc, br0->bridge_ports, vlan->vlan_id);
  return 0;
}
C

cc -I"${ROOT}/src" -I"${BUILD_DIR}/lib/.dep/include" -I"${BUILD_DIR}" \
  "${TMPDIR}/test_parse.c" \
  "${BUILD_DIR}/src/config/ifaces.o" \
  "${BUILD_DIR}/src/netlink/rtnl.o" \
  "${BUILD_DIR}/src/util/config.o" \
  "${BUILD_DIR}/lib/finwo/cnfparse/src/cnfparse.o" \
  "${BUILD_DIR}/lib/finwo/cnfparse/src/cnfparse_registry.o" \
  "${BUILD_DIR}/lib/finwo/buf/src/buf.o" \
  "${BUILD_DIR}/lib/rxi/log/src/log.o" \
  -o "${TMPDIR}/test_parse" 2>&1 | head -20

[ -x "${TMPDIR}/test_parse" ] || { echo "FAIL: test_parse compile failed" >&2; exit 1; }

if "${TMPDIR}/test_parse" "${CFGDIR}/interfaces" "${CFGDIR}"; then
  echo "PASS: config parsing, source, vlan, bridge, hooks, IPv6"
else
  echo "FAIL: config parsing" >&2; exit 1
fi

# source-directory: run-parts names sourced, dotted names skipped with a log
mkdir -p "${CFGDIR}/sd"
cat > "${CFGDIR}/sd/01-run" <<'EOF'
iface sd_in
    address 10.77.0.1/24
EOF
cat > "${CFGDIR}/sd/02.skip" <<'EOF'
iface sd_out
    address 10.78.0.1/24
EOF
cat > "${CFGDIR}/sd-interfaces" <<'EOF'
source-directory sd
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/sd-interfaces" "${CFGDIR}" sd > "${TMPDIR}/sd.out" 2> "${TMPDIR}/sd.err"; then
  echo "FAIL: source-directory run-parts filtering" >&2; exit 1
fi
assert_file_contains "${TMPDIR}/sd.err" "skipping \`02.skip\`" "source-directory skips non-run-parts name"

# budgets: 5000-char arg vs cnf_max_arg_len=4096 -> E2BIG, clean failure
awk 'BEGIN { printf "auto "; for (i = 0; i < 5000; i++) printf "a"; print "" }' > "${CFGDIR}/budget"
if ! "${TMPDIR}/test_parse" "${CFGDIR}/budget" "${CFGDIR}" fail 2> "${TMPDIR}/budget.err"; then
  echo "FAIL: budget-busting config did not fail cleanly" >&2; exit 1
fi
assert_file_contains "${TMPDIR}/budget.err" "budget exceeded" "cnf_max_arg_len -> E2BIG"

# top-level unknown: fatal, Debian "misplaced option" (interfaces(5))
cat > "${CFGDIR}/unknown" <<'EOF'
bogus-directive foo
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/unknown" "${CFGDIR}" fail 2> "${TMPDIR}/unknown.err"; then
  echo "FAIL: unknown directive did not fail cleanly" >&2; exit 1
fi
assert_file_contains "${TMPDIR}/unknown.err" "Unknown directive: bogus-directive" "unknown directive message"

# --- input-validation regressions on the source handlers ---
# empty arg: source-directory used to underflow strlen(arg)-1
cat > "${CFGDIR}/sd-empty" <<'EOF'
source-directory ""
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/sd-empty" "${CFGDIR}" fail 2> "${TMPDIR}/sd-empty.err"; then
  echo "FAIL: empty source-directory arg did not fail cleanly" >&2; exit 1
fi
assert_file_contains "${TMPDIR}/sd-empty.err" "argument is empty" "empty source-directory arg rejected"

# missing include directory: empty, no error, no output
cat > "${CFGDIR}/missing-dir" <<'EOF'
source missing.d/*.cnf
source missing.d/deeper/*.cnf
source-directory missing.d
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/missing-dir" "${CFGDIR}" ok \
    > "${TMPDIR}/md.out" 2> "${TMPDIR}/md.err"; then
  echo "FAIL: missing include directory reported as an error" >&2; exit 1
fi
if [ -s "${TMPDIR}/md.err" ]; then
  echo "FAIL: missing include directory logged: $(cat "${TMPDIR}/md.err")" >&2; exit 1
fi
echo "PASS: missing include directory empty, silent"

# zero-arg bare source: globbuf must not be walked uninitialised
cat > "${CFGDIR}/src-zeroarg" <<'EOF'
source
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/src-zeroarg" "${CFGDIR}" fail 2> "${TMPDIR}/src-zeroarg.err"; then
  echo "FAIL: zero-arg source did not fail cleanly" >&2; exit 1
fi
assert_file_contains "${TMPDIR}/src-zeroarg.err" "requires an argument" "zero-arg source rejected"

# GLOB_ERR abort with errno != ENOENT (symlink loop: ELOOP): named failure,
# no walk of the zeroed globbuf
ln -sf loop "${TMPDIR}/loop"
cat > "${CFGDIR}/src-globerr" <<EOF
source ${TMPDIR}/loop/*
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/src-globerr" "${CFGDIR}" fail 2> "${TMPDIR}/src-globerr.err"; then
  echo "FAIL: GLOB_ERR-aborted source did not fail cleanly" >&2; exit 1
fi
assert_file_contains "${TMPDIR}/src-globerr.err" "globbing" "GLOB_ERR abort surfaces a named failure"

# pattern matching nothing stays permitted (GLOB_NOMATCH, not an error)
cat > "${CFGDIR}/src-nomatch" <<'EOF'
source no-such-prefix-*.cnf
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/src-nomatch" "${CFGDIR}" ok; then
  echo "FAIL: no-match source pattern must parse clean" >&2; exit 1
fi
echo "PASS: no-match source pattern still permitted"

# --- bond-*/vxlan-* stanza grammar ---
parse_case() { # parse_case NAME EXPECT MODE -- config body on stdin
  name="$1"; expect="$2"; mode="$3"
  cat > "${CFGDIR}/case-${name}"
  if ! "${TMPDIR}/test_parse" "${CFGDIR}/case-${name}" "${CFGDIR}" "${mode}" \
       2> "${TMPDIR}/case-${name}.err"; then
    echo "FAIL: bond/vxlan case '${name}' did not fail cleanly" >&2; exit 1
  fi
  assert_file_contains "${TMPDIR}/case-${name}.err" "${expect}" "bond/vxlan case: ${name}"
}
parse_case_ok() { # parse_case_ok NAME -- config body on stdin; parse must pass
  name="$1"
  cat > "${CFGDIR}/case-${name}"
  if ! "${TMPDIR}/test_parse" "${CFGDIR}/case-${name}" "${CFGDIR}" ok \
       2> "${TMPDIR}/case-${name}.err"; then
    cat "${TMPDIR}/case-${name}.err" >&2
    echo "FAIL: parse case '${name}' expected success" >&2; exit 1
  fi
  echo "PASS: parse case: ${name} ok"
}
# invalid bond enum value: rejected against the kernel option table
printf 'iface bn1\n    bond-mode nosuchmode\n' | \
  parse_case bond-bad-value "invalid value" fail
# unknown bond option name: rejected against the same table
printf 'iface bn2\n    bond-nosuchopt 1\n' | \
  parse_case bond-unknown "unknown bonding option" fail
cat > "${CFGDIR}/case-bond-alias" <<'EOF'
iface bn3
    bond_xmit_hash_policy layer3+4
    bond-lacp-rate fast
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/case-bond-alias" "${CFGDIR}" ok 2>"${TMPDIR}/bond-alias.err"; then
  echo "FAIL: bond_x/bond-x alias forms did not parse" >&2
  cat "${TMPDIR}/bond-alias.err" >&2; exit 1
fi
echo "PASS: bond_x and bond-x spellings both parse"
# vxlan-id outside vxlan.py validrange 1..16777214
printf 'iface vx1\n    vxlan-id 99999999\n' | \
  parse_case vxlan-range "vxlan-id" fail
# unknown vxlan-prefixed option: fatal (closed family, vxlan.py _modinfo)
printf 'iface vx2\n    vxlan-nonsense 1\n' | \
  parse_case vxlan-unknown "unknown vxlan option" fail
# pre-upstream linkd spellings: removed, no silent bagging
printf 'iface vx3\n    vxlan-local-addr 10.0.0.1\n' | \
  parse_case vxlan-legacy-local "removed" fail
printf 'iface vx4\n    vxlan-remote-addr 10.0.0.1\n' | \
  parse_case vxlan-legacy-remote "removed" fail
printf 'iface vx5\n    vxlan-dev eth0\n' | \
  parse_case vxlan-legacy-dev "removed" fail
# underscore alias spellings invalid for this family (exact names only)
printf 'iface vx6\n    vxlan_id 42\n' | \
  parse_case vxlan-underscore "unknown vxlan option" fail
# unknown stanza option: bagged, not fatal (interfaces(5))
printf 'iface vx2b\n    h2a-unknown v\n' | \
  parse_case_ok bagged-unknown
# upstream SVD/FDB names: loud unsupported (vxlan.py bridge fdb/vni path)
printf 'iface vx7\n    vxlan-remoteip 10.0.0.2\n' | \
  parse_case vxlan-remoteip "unsupported" fail
printf 'iface vx8\n    vxlan-vni 42\n' | \
  parse_case vxlan-vni "unsupported" fail
# vxlan.py __config_vxlan_group: mcastgrp and svcnodeip mutually exclusive
printf 'iface vx9\n    vxlan-svcnodeip 10.0.0.1\n    vxlan-mcastgrp 239.1.1.1\n' | \
  parse_case vxlan-group-conflict "mutually exclusive" fail
# family strict per attribute name (vxlan.py validvals <ipv4>/<ipv6>)
printf 'iface vxa\n    vxlan-svcnodeip ::1\n' | \
  parse_case vxlan-v6-in-v4 "invalid IPv4" fail
printf 'iface vxb\n    vxlan-mcastgrp6 239.1.1.1\n' | \
  parse_case vxlan-v4-in-v6 "invalid IPv6" fail
# ageing outside vxlan.py validrange 0..4096
printf 'iface vxc\n    vxlan-ageing 5000\n' | \
  parse_case vxlan-ageing-range "vxlan-ageing" fail
# mcastgrp alone parses
printf 'iface vxd\n    vxlan-mcastgrp 239.1.1.1\n' | \
  parse_case_ok vxlan-mcastgrp

# --- inherits (ifupdown 0.8.37 config.c) ---
# template must be an earlier stanza
printf 'iface gg inet static\n    mtu 1400\niface hh inet static inherits gg\n' | \
  parse_case_ok inherits-backward
printf 'iface ic inherits zz\niface zz inet static\n' | \
  parse_case inherits-fwd "unknown iface to inherit from" fail
# inherits without a parameter (config.c "keyword is missing a parameter")
printf 'iface id inherits\n' | \
  parse_case inherits-noarg "missing a parameter" fail
# auto stub is not a template: no stanza defined yet
printf 'auto ie\niface ff inherits ie\n' | \
  parse_case inherits-stub "unknown iface to inherit from" fail
# get_var empty-shadow unreachable: argument-less typed option is a parse error
printf 'iface pg inet static\n    mtu\niface cg inherits pg\n    mtu 1500\n' | \
  parse_case inherits-empty-typed "mtu" fail

# --- rename (interfaces(5) INTERFACE RENAMING) ---
# parse-time validation; upstream errors at ifup time (main.c do_rename)
printf 'rename noeq\n' | \
  parse_case rename-noeq "rename" fail
printf 'rename =x\n' | \
  parse_case rename-nocur "rename" fail
printf 'rename a=\n' | \
  parse_case rename-nonew "rename" fail

# --- misplaced/unknown keywords ---
# fatal upstream too: config.c read_interfaces_defn "misplaced option"
printf 'mtu 1500\niface ma\n    address 10.0.0.1/24\n' | \
  parse_case misplaced-option "Unknown directive" fail
# logwire: Cumulus-lineage keyword, absent from Debian ifupdown 0.8.41
printf 'logwire eth0\niface mb\n    address 10.0.0.2/24\n' | \
  parse_case unknown-keyword-logwire "Unknown directive" fail
# mapping/map/script: shell map scripts, rejected loudly
printf 'mapping eth0\n    script /usr/bin/true\n    map mylan inet static\n' | \
  parse_case mapping-reject "not supported" fail
printf 'script /usr/bin/true\n' | \
  parse_case script-reject "Unknown directive" fail

# --- link-type (ifupdown2 link addon) ---
printf 'iface lt1\n    link-type bridge\n' | \
  parse_case link-type-kind "expects \`dummy\`" fail
printf 'iface lt2\n    link-type\n' | \
  parse_case link-type-noarg "expects 1 arg" fail
cat > "${CFGDIR}/case-link-type-alias" <<'EOF'
iface lt3
    link_type dummy
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/case-link-type-alias" "${CFGDIR}" ok \
    2>"${TMPDIR}/link-type-alias.err"; then
  echo "FAIL: link_type/link-type alias did not parse" >&2
  cat "${TMPDIR}/link-type-alias.err" >&2; exit 1
fi
echo "PASS: link_type and link-type spellings both parse"

# --- interfaces(5) line continuation (backslash-newline) ---
cat > "${CFGDIR}/case-cont" <<'EOF'
auto p1 \
p2
iface p1 inet static
    address 10.77.0.1/24
    bond-slaves s1 \
        s2 s3
    pre-up echo one \
two
    pre-down echo pd \
"quoted tail"
iface p2
    address 10.77.1.1/24
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/case-cont" "${CFGDIR}" cont \
    2>"${TMPDIR}/cont.err"; then
  cat "${TMPDIR}/cont.err" >&2
  echo "FAIL: line continuation joins" >&2; exit 1
fi
echo "PASS: line continuation joins auto list, bond-slaves mid-list, quoted tail"

echo "==> test_parse done"
