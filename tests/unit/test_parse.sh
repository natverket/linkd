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

auto eth0.100
iface eth0.100
    address 10.100.0.1/24
    address 2001:db8:100::1/64
    vlan-raw-device eth0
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

  struct linkd_iface *lo   = ifaces_find("lo");
  struct linkd_iface *br0  = ifaces_find("br0");
  struct linkd_iface *vlan = ifaces_find("eth0.100");
  struct linkd_iface *dum  = ifaces_find("dummy1");

  if (!lo)          { fprintf(stderr, "lo not found\n"); return 1; }
  if (!lo->addrs)   { fprintf(stderr, "lo addrs missing\n"); return 1; }

  int addrc = 0;
  for (struct iface_addr *a = lo->addrs; a; a = a->next) addrc++;
  if (addrc < 2) { fprintf(stderr, "lo addrc %d expected 2 (IPv6 first-class)\n", addrc); return 1; }

  if (!br0)                { fprintf(stderr, "br0 not found\n"); return 1; }
  if (!br0->bridge_ports)  { fprintf(stderr, "br0 bridge-ports missing\n"); return 1; }
  if (!br0->pre_up || !br0->post_up) { fprintf(stderr, "br0 hooks missing\n"); return 1; }

  if (!vlan || vlan->vlan_id != 100) { fprintf(stderr, "vlan missing or id != 100\n"); return 1; }

  /* proves `source interfaces.d/*.cnf` was followed */
  if (!dum) { fprintf(stderr, "dummy1 not found: source directive did not load interfaces.d\n"); return 1; }

  printf("parse ok: lo addrs %d, br0 ports %s, vlan %d, sourced dummy1\n",
         addrc, br0->bridge_ports, vlan->vlan_id);
  return 0;
}
C

cc -I"${ROOT}/src" -I"${BUILD_DIR}/lib/.dep/include" -I"${BUILD_DIR}" \
  "${TMPDIR}/test_parse.c" \
  "${BUILD_DIR}/src/config/ifaces.o" \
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

# unknown directive: unchanged message, clean failure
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

# zero-arg bare source: globbuf must not be walked uninitialised
cat > "${CFGDIR}/src-zeroarg" <<'EOF'
source
EOF
if ! "${TMPDIR}/test_parse" "${CFGDIR}/src-zeroarg" "${CFGDIR}" fail 2> "${TMPDIR}/src-zeroarg.err"; then
  echo "FAIL: zero-arg source did not fail cleanly" >&2; exit 1
fi
assert_file_contains "${TMPDIR}/src-zeroarg.err" "requires an argument" "zero-arg source rejected"

# failing first glob under GLOB_ERR (missing directory -> GLOB_ABORTED):
# globbuf from the failed call must not feed the match loop
cat > "${CFGDIR}/src-globerr" <<'EOF'
source nowhere-at-all/*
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

echo "==> test_parse done"
