#!/usr/bin/env bash
# base_linux_regress.sh — run easyos user programs NATIVELY on Linux (base-linux).
#
# Direction 2: the SAME easyrt typed API, compiled for x86_64-unknown-linux-gnu,
# drives the real Linux kernel via raw `syscall` (no libc, no std). This proves the
# microkernel mechanisms we rely on are emulated faithfully:
#
#   endpoint IPC   -> AF_UNIX SOCK_SEQPACKET
#   shared page    -> memfd_create + mmap (zero-copy)
#   notification   -> eventfd
#   log/console    -> write(2) in the kernel's exact "[mk] ... (rdi=N)" format
#
# No QEMU, no VM: these are ordinary Linux processes. Requires only rustc + the
# linux-gnu target (no KVM, no qemu, no root). This is the "development / CI
# without a hypervisor" path.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
RT="$(cd "$HERE/.." && pwd)"
OUT="${EASY_BASELINUX_OUT:-$RT/target/base-linux}"
mkdir -p "$OUT"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

echo "[base-linux] building easyrt for x86_64-unknown-linux-gnu (panic=abort)"
( cd "$RT" && RUSTFLAGS="-C panic=abort -C opt-level=2" \
    cargo build --target x86_64-unknown-linux-gnu --offline 2>&1 \
    | grep -iE "^error|error\[" && exit 1 \
    || true )
LIB="$RT/target/x86_64-unknown-linux-gnu/debug/libeasyrt.rlib"
[ -f "$LIB" ] || { echo "[base-linux] FAIL: $LIB not built"; exit 1; }

build() { # <src.rs> <out-binary>
  local src="$1" out="$2"
  rustc --edition 2021 --target x86_64-unknown-linux-gnu -O \
    -C panic=abort -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
    --extern easyrt="$LIB" -o "$out" "$src"
}

fail=0
run() { # <name> <src.rs> <pass-tag-decimal>
  local name="$1" src="$2" want="$3" bin="$OUT/$1"
  echo -n "[base-linux] $name: building... "
  if ! build "$src" "$bin" 2>"$OUT/$name.build.log"; then
    echo "BUILD FAIL"; sed -n '1,20p' "$OUT/$name.build.log"; fail=1; return
  fi
  echo -n "running... "
  set +e
  timeout 20 "$bin" >"$OUT/$name.out" 2>&1
  local rc=$?
  set -e
  # The pass tag appears as rdi=<decimal> in the kernel-format log line.
  if grep -qaE "rdi=$want\b" "$OUT/$name.out" && [ "$rc" -eq 0 ]; then
    echo "PASS ($(basename "$src"))"
  else
    echo "FAIL (rc=$rc, want rdi=$want)"; sed -n '1,20p' "$OUT/$name.out"; fail=1
  fi
}

# 0xA00002 = 10485762 (hello), 0xA00003 = 10485763 (ipc/shared/notify).
run hello    "$HERE/hello.rs"   10485762
run ipcsm    "$HERE/ipc_shared_notify.rs" 10485763

if [ "$fail" -eq 0 ]; then
  echo "BASELINUX_ALL_PASS"
else
  echo "BASELINUX_FAIL"; exit 1
fi
