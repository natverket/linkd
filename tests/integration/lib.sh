#!/bin/sh
# tests/integration/lib.sh - shared VM harness for the integration scenarios.
#
# Boot recipe: host kernel + minimal CPIO initramfs (static busybox, the linkd
# multicall plus its loader libs, unpacked kernel modules, scenario scripts),
# root on ram, serial console captured to a file, QMP over a unix socket.
# No disk images.
#
# All host specifics are environment variables with runtime-discovered
# defaults (see integ_setup). Scenarios write assertions to fd 3
# (PASS: / FAIL: / NOTE:) and finish with `vmexit`; the host re-emits
# those lines and fails the scenario on any FAIL or a missing vmexit.
#
# Sourced by scenario scripts and tests/integration/run.sh.
set -eu

INTEG_DIR=${LINKD_INTEG_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}
INTEG_ROOT_DIR=$(CDPATH= cd -- "${INTEG_DIR}/../.." && pwd)
. "${INTEG_ROOT_DIR}/tests/helpers.sh"

# ---------------------------------------------------------------------------
# prerequisites

INTEG_SKIP=""

integ_setup() {
  # integ_setup <work-tag> - discovery of host specifics, all overridable:
  #   LINKD_INTEG_QEMU    qemu-system binary
  #   LINKD_INTEG_KERNEL  kernel image for the VMs
  #   LINKD_INTEG_BUSYBOX static busybox for the guest userland
  #   LINKD_INTEG_MODULES /lib/modules/<k> tree
  #   LINKD_INTEG_WORK_DIR parent for scratch dirs
  #   LINKD_INTEG_TIMEOUT serial-wait budget per VM (s)
  #   LINKD_INTEG_KEEP    1 = leave the scratch dir behind
  INTEG_TAG=$1
  INTEG_WORK=$(mktemp -d "${LINKD_INTEG_WORK_DIR:-${TMPDIR:-/tmp}}/linkd-integ-${INTEG_TAG}-XXXXXX")
  trap 'integ_cleanup' EXIT INT TERM

  # per-arch boot recipe: machine model, console, NIC device+driver, kernel
  case $(uname -m) in
    x86_64)
      INTEG_ARCH=x86_64
      INTEG_QEMU_DEFAULT=qemu-system-x86_64
      INTEG_MACHINE=q35
      INTEG_CONSOLE=ttyS0
      INTEG_NIC=e1000
      INTEG_NIC_MOD=e1000
      ;;
    aarch64)
      INTEG_ARCH=aarch64
      INTEG_QEMU_DEFAULT=qemu-system-aarch64
      INTEG_MACHINE=virt
      INTEG_CONSOLE=ttyAMA0
      INTEG_NIC=virtio-net-pci
      INTEG_NIC_MOD=virtio_net
      ;;
    *) INTEG_SKIP="arch $(uname -m): no VM boot recipe"; return 1 ;;
  esac

  INTEG_QEMU=${LINKD_INTEG_QEMU:-$(command -v "$INTEG_QEMU_DEFAULT" || true)}
  [ -n "$INTEG_QEMU" ] || { INTEG_SKIP="$INTEG_QEMU_DEFAULT not found (LINKD_INTEG_QEMU)"; return 1; }

  INTEG_KERNEL=${LINKD_INTEG_KERNEL:-}
  if [ -z "$INTEG_KERNEL" ]; then
    for c in /boot/vmlinuz-$(uname -r) /boot/vmlinux-$(uname -r) /boot/Image; do
      [ -r "$c" ] && { INTEG_KERNEL=$c; break; }
    done
  fi
  [ -n "${INTEG_KERNEL:-}" ] && [ -r "$INTEG_KERNEL" ] || { INTEG_SKIP="boot kernel not found (LINKD_INTEG_KERNEL)"; return 1; }

  INTEG_BUSYBOX=${LINKD_INTEG_BUSYBOX:-}
  if [ -z "$INTEG_BUSYBOX" ]; then
    for c in /usr/bin/busybox.static /bin/busybox.static /usr/bin/busybox /bin/busybox; do
      [ -x "$c" ] && "$c" --list 2>/dev/null | grep -qx ash && { INTEG_BUSYBOX=$c; break; }
    done
  fi
  [ -n "$INTEG_BUSYBOX" ] || { INTEG_SKIP="static busybox (with ash) not found (LINKD_INTEG_BUSYBOX)"; return 1; }
  for a in sh mount insmod grep sed sleep cat kill pidof; do
    "$INTEG_BUSYBOX" --list | grep -qx "$a" || { INTEG_SKIP="busybox lacks applet $a"; return 1; }
  done

  INTEG_MODS=${LINKD_INTEG_MODULES:-/lib/modules/$(uname -r)}
  [ -d "$INTEG_MODS" ] || { INTEG_SKIP="no module tree for the running kernel (LINKD_INTEG_MODULES)"; return 1; }
  command -v modprobe >/dev/null || { INTEG_SKIP="modprobe not found"; return 1; }
  command -v cpio >/dev/null || { INTEG_SKIP="cpio not found"; return 1; }
  command -v cc >/dev/null 2>&1 || command -v gcc >/dev/null 2>&1 || { INTEG_SKIP="no C compiler for qmpc"; return 1; }

  if [ -e /dev/kvm ]; then
    INTEG_ACCEL="-accel kvm -cpu host"
    INTEG_TIMEOUT=${LINKD_INTEG_TIMEOUT:-120}
  else
    INTEG_ACCEL="-accel tcg"
    INTEG_TIMEOUT=${LINKD_INTEG_TIMEOUT:-600}
  fi
  INTEG_MEM=${LINKD_INTEG_MEM:-384}
  INTEG_SMP=${LINKD_INTEG_SMP:-1}
  case "$INTEG_ARCH" in
    x86_64) LINKD_TARGET=${LINKD_TARGET:-linux-glibc-amd64} ;;
    aarch64) LINKD_TARGET=${LINKD_TARGET:-linux-glibc-arm64} ;;
  esac
  export LINKD_TARGET
  [ -x "${INTEG_ROOT_DIR}/build/${LINKD_TARGET}/linkd" ] || \
    make --directory "$INTEG_ROOT_DIR" "TARGET=$LINKD_TARGET" >/dev/null
  INTEG_BUILD=$(ensure_built "$INTEG_ROOT_DIR")
  INTEG_BIN="${INTEG_BUILD}/linkd"
  return 0
}

integ_cleanup() {
  for p in "${INTEG_WORK:-nonexistent}/.pids" $(ls "${INTEG_WORK:-nonexistent}"/*/.pid 2>/dev/null); do
    [ -f "$p" ] && while read -r x; do kill -9 "$x" 2>/dev/null || true; done < "$p"
  done
  [ -n "${INTEG_PID:-}" ] && kill -9 "$INTEG_PID" 2>/dev/null || true
  if [ "${LINKD_INTEG_KEEP:-0}" = 1 ]; then
    echo "KEEP: ${INTEG_WORK}"
  else
    [ -n "${INTEG_WORK:-}" ] && rm -rf "$INTEG_WORK"
  fi
  return 0
}

integ_skip_report() {
  echo "SKIP: $1"
}

# ---------------------------------------------------------------------------
# initramfs assembly

vm_new() {
  # vm_new <work>
  root=$1/root
  mkdir -p "$root/bin" "$root/usr/bin" "$root/sbin" "$root/lib/mod" "$root/etc/network" \
           "$root/proc" "$root/sys" "$root/dev" "$root/tmp" "$root/var/run" "$root/var/lib/misc" \
           "$root/usr/share/udhcpc"
  cp "$INTEG_BUSYBOX" "$root/bin/busybox"
  for a in sh cat sleep insmod rmmod lsmod dmesg mount umount mkdir rmdir rm cp mv ln ls \
           grep sed awk head tail wc stat pidof kill killall pkill pgrep ps touch expr \
           uname nohup setsid readlink dirname basename mktemp sort uniq tr cut \
           date ping ifconfig brctl tc ipcs chmod sync sleep udhcpc nc; do
    ln -sf busybox "$root/bin/$a" 2>/dev/null || true
  done
  printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n' > "$root/etc/passwd"
  printf 'root:x:0:\nnobody:x:65534:\n' > "$root/etc/group"
  : > "$root/lib/mod.load"
  INTEG_ROOT=$root
}

vm_install() {
  # vm_install <work-relative guest path> <host source file>
  # copies an ELF and its loader-shared libraries into the staged root
  _dst="$INTEG_ROOT$1"
  _src=$2
  mkdir -p "$(dirname "$_dst")"
  cp "$_src" "$_dst"
  chmod 0755 "$_dst"
  ldd "$_src" 2>/dev/null | awk '/=>/ {print $1, $3}' | while read -r link real; do
    case "$link" in *linux-gate*|*vdso*) continue ;; esac
    [ -n "$real" ] && [ "$real" != "not" ] || continue
    mkdir -p "$INTEG_ROOT$(dirname "$real")" "$INTEG_ROOT$(dirname "$link")"
    [ -e "$INTEG_ROOT$real" ] || cp -L "$real" "$INTEG_ROOT$real"
    [ -e "$INTEG_ROOT$link" ] || ln -sf "$real" "$INTEG_ROOT$link"
  done
}

vm_modules() {
  # vm_modules <module>... - unpack dependency closures, record load order
  for m in "$@"; do
    modprobe --show-depends "$m" 2>/dev/null | awk '/^insmod/ {print $2}' | while read -r ko; do
      [ -f "$ko" ] || continue
      name=$(basename "$ko")
      decomp=cat
      case "$name" in
        *.ko.zst) name=${name%.zst}; decomp=zstd ;;
        *.ko.xz)  name=${name%.xz};  decomp=xz ;;
        *.ko.gz)  name=${name%.gz};  decomp=gzip ;;
      esac
      dest="$INTEG_ROOT/lib/mod/$name"
      case "$decomp" in
        zstd) [ -e "$dest" ] || zstd -q -d -f -o "$dest" "$ko" ;;
        xz)   [ -e "$dest" ] || xz -dc "$ko" > "$dest" ;;
        gzip) [ -e "$dest" ] || gzip -dc "$ko" > "$dest" ;;
        *)    [ -e "$dest" ] || cp "$ko" "$dest" ;;
      esac
      echo "$name" >> "$INTEG_ROOT/lib/mod.load"
    done
  done
  awk '!seen[$0]++' "$INTEG_ROOT/lib/mod.load" > "$INTEG_ROOT/lib/mod.load.new"
  mv "$INTEG_ROOT/lib/mod.load.new" "$INTEG_ROOT/lib/mod.load"
}

vm_guest() {
  # vm_guest <<'EOF' - body EOF : compose /init from prologue + body
  {
    printf '%s\n' '#!/bin/sh'
    printf '%s\n' 'mount -t proc proc /proc'
    printf '%s\n' 'mount -t sysfs sys /sys'
    printf '%s\n' 'mount -t devtmpfs dev /dev 2>/dev/null || true'
    # open after the mounts so fd 3 is the current console inode
    printf '%s\n' 'exec 3>/dev/console'
    printf '%s\n' 'export PATH=/bin:/usr/bin:/sbin:/usr/sbin'
    printf '%s\n' 'export LD_LIBRARY_PATH=/usr/lib:/lib'
    printf '%s\n' 'fail=0'
    printf '%s\n' 'ok()   { echo "PASS: $*" >&3; }'
    printf '%s\n' 'ng()   { echo "FAIL: $*" >&3; fail=1; }'
    printf '%s\n' 'note() { echo "NOTE: $*" >&3; }'
    printf '%s\n' 'vmexit() { echo "VM: done rc=$fail" >&3; sleep 1; exit 0; }'
    printf '%s\n' 'waitfor() { n=0; while [ $n -lt $2 ]; do eval "$1" && return 0; sleep 0.2; n=$((n+1)); done; return 1; }'
    while read -r m; do
      printf 'insmod /lib/mod/%s >/dev/console 2>&1 || echo "NOTE: insmod %s failed" >&3\n' "$m" "$m"
    done < "$INTEG_ROOT/lib/mod.load"
    cat
  } > "$INTEG_ROOT/init"
  chmod +x "$INTEG_ROOT/init"
}

vm_mkinitramfs() {
  # vm_mkinitramfs <work>
  ( cd "$1/root" && find . | cpio --quiet -o -H newc ) > "$1/initramfs.cpio"
}

# ---------------------------------------------------------------------------
# qmp

qmpc_build() {
  if [ ! -x "$INTEG_WORK/qmpc" ]; then
    ${CC:-cc} -O1 -Wall -o "$INTEG_WORK/qmpc" "${INTEG_DIR}/qmpc.c"
  fi
}

vm_qmp() {
  # vm_qmp <json-command> [work]
  qmpc_build
  printf '%s\n' "$1" | "$INTEG_WORK/qmpc" "${2:-$INTEG_WORK}/qmp.sock"
}

# ---------------------------------------------------------------------------
# boot / drive / harvest

vm_start() {
  # vm_start <work> [extra qemu args...]
  work=$1
  shift
  vm_mkinitramfs "$work"
  rm -f "$work/console.log" "$work/qemu.err" "$work/qmp.sock"
  # shellcheck disable=SC2086
  "$INTEG_QEMU" \
    -machine "$INTEG_MACHINE" -m "$INTEG_MEM" -smp "$INTEG_SMP" $INTEG_ACCEL \
    -kernel "$INTEG_KERNEL" -initrd "$work/initramfs.cpio" \
    -append "console=$INTEG_CONSOLE" -display none -no-reboot -nic none \
    -serial file:"$work/console.log" -monitor none -parallel none \
    -qmp "unix:$work/qmp.sock,server=on,wait=off" \
    "$@" > "$work/qemu.err" 2>&1 &
  INTEG_PID=$!
  echo "$INTEG_PID" > "$work/.pid"
  echo "$INTEG_PID" >> "$INTEG_WORK/.pids"
  INTEG_LOG=$work/console.log
  INTEG_QEMU_DIR=$work
  # boot: qmp.sock exists only after qemu machine-init binds it; wait before connecting
  i=0
  while [ ! -S "$work/qmp.sock" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
}

vm_wait() {
  # vm_wait <work> <fixed-string> [seconds] - wait for a serial line
  work=$1
  want=$2
  secs=${3:-30}
  wpid=$(cat "$work/.pid" 2>/dev/null || echo "${INTEG_PID:-0}")
  n=0
  while [ $n -lt $((secs * 5)) ]; do
    grep -qF "$want" "$work/console.log" 2>/dev/null && return 0
    kill -0 "$wpid" 2>/dev/null || { echo "qemu died while waiting for '$want'" >&2; return 1; }
    sleep 0.2
    n=$((n + 1))
  done
  return 1
}

vm_kill() {
  # vm_kill <work> - graceful QMP quit, then kill -9 backstop
  work=$1
  wpid=$(cat "$work/.pid" 2>/dev/null || echo "${INTEG_PID:-0}")
  if [ -S "$work/qmp.sock" ]; then
    qmpc_build
    printf '%s\n' '{"execute":"quit"}' | "$INTEG_WORK/qmpc" "$work/qmp.sock" >/dev/null 2>&1 || true
  fi
  n=0
  while kill -0 "$wpid" 2>/dev/null && [ $n -lt 50 ]; do sleep 0.2; n=$((n + 1)); done
  kill -9 "$wpid" 2>/dev/null || true
  wait "$wpid" 2>/dev/null || true
  rm -f "$work/.pid"
  INTEG_PID=""
}

vm_collect() {
  # vm_collect <work> - replay guest assertions, verdict, teardown
  work=$1
  status=0
  if ! vm_wait "$work" "VM: done" "$INTEG_TIMEOUT"; then
    echo "FAIL: scenario did not finish within ${INTEG_TIMEOUT}s" >&2
    tail -3 "$work/console.log" 2>/dev/null >&2 || true
    status=1
  fi
  grep -E '^(PASS|FAIL|NOTE|VM): ' "$work/console.log" 2>/dev/null || true
  if grep -q '^FAIL: ' "$work/console.log" 2>/dev/null; then
    status=1
  fi
  if [ ! -f "$work/console.log" ] || ! grep -q '^VM: done rc=0' "$work/console.log" 2>/dev/null; then
    status=1
  fi
  vm_kill "$work"
  if [ "$status" = 0 ]; then
    echo "VM-CLEAN-EXIT"
  fi
  return $status
}

# non-interactive run: boot, wait for vmexit, harvest
vm_run() {
  # vm_run <work> [extra qemu args...]
  work=$1
  shift
  vm_start "$work" "$@"
  vm_collect "$work"
}
