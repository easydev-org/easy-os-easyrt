#!/usr/bin/env bash
# base_linux_regress.sh — run easyos user programs NATIVELY on Linux (base-linux).
#
# Direction 2: the SAME easyrt typed API, compiled for x86_64-unknown-linux-gnu,
# drives the real Linux kernel via raw `syscall` (no libc, no std). This proves the
# microkernel mechanisms we rely on are emulated faithfully:
#
#   endpoint IPC / Session RPC -> AF_UNIX SOCK_SEQPACKET
#   name-based capabilities    -> FNV name table (cap_copy_named/endpoint_named)
#   shared page / region       -> memfd_create / mmap (zero-copy)
#   notification               -> eventfd
#   spawn (a separate ELF)     -> fork + execveat of a memfd image
#   log/console                -> write(2) in the kernel's exact "[mk] ... (rdi=N)" form
#
# No QEMU, no VM: ordinary Linux processes. Only rustc + the linux-gnu target are
# required (no KVM, no qemu, no root). The "development / CI without a hypervisor"
# path.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
RT="$(cd "$HERE/.." && pwd)"
OUT="${EASY_BASELINUX_OUT:-$RT/target/base-linux}"
# Clean output names that collide with prior runs/directories (e.g. an older
# "session" directory would make rustc refuse to output the "session" binary).
mkdir -p "$OUT"
rm -rf "$OUT/session" "$OUT/session."* 2>/dev/null || true
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

echo "[base-linux] building easyrt for x86_64-unknown-linux-gnu (panic=abort)"
( cd "$RT" && RUSTFLAGS="-C panic=abort -C opt-level=2" \
    cargo build --target x86_64-unknown-linux-gnu --offline 2>&1 \
    | grep -iE "^error|error\[" && exit 1 \
    || true )
LIB="$RT/target/x86_64-unknown-linux-gnu/debug/libeasyrt.rlib"
[ -f "$LIB" ] || { echo "[base-linux] FAIL: $LIB not built"; exit 1; }

build() { local src="$1" out="$2"; shift 2
  rustc --edition 2021 --target x86_64-unknown-linux-gnu -O \
    -C panic=abort -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
    --extern easyrt="$LIB" "$@" -o "$out" "$src"
}

fail=0
run() { # <name> <src.rs> <pass-tag-decimal>
  local name="$1" src="$2" want="$3" bin="$OUT/$1"
  echo -n "[base-linux] $name: building... "
  if ! build "$src" "$bin" 2>"$OUT/$name.build.log"; then
    echo "BUILD FAIL"; sed -n '1,20p' "$OUT/$name.build.log"; fail=1; return
  fi
  echo -n "running... "
  set +e; timeout 20 "$bin" >"$OUT/$name.out" 2>&1; local rc=$?; set -e
  if grep -qaE "rdi=$want\b" "$OUT/$name.out" && [ "$rc" -eq 0 ]; then
    echo "PASS ($(basename "$src"))"
  else
    echo "FAIL (rc=$rc, want rdi=$want)"; sed -n '1,20p' "$OUT/$name.out"; fail=1
  fi
}

# run_spawn <name> <server.rs> <launcher.rs> <imgfile> <const> <pass-tag-decimal>
run_spawn() {
  local name="$1" srv="$2" lnch="$3" imgfile="$4" const="$5" want="$6"
  echo -n "[base-linux] $name: server image... "
  if ! build "$srv" "$OUT/${name}_server" 2>"$OUT/$name.srv.log"; then
    echo "BUILD FAIL"; sed -n '1,20p' "$OUT/$name.srv.log"; fail=1; return
  fi
  python3 - "$OUT/${name}_server" "$OUT/$imgfile" "$const" <<'PY'
import sys
d = open(sys.argv[1], "rb").read()
with open(sys.argv[2], "w") as f:
    f.write("const " + sys.argv[3] + ": &[u8] = &[" + ",".join(str(b) for b in d) + "];\n")
PY
  echo -n "launcher... "
  cp "$lnch" "$OUT/${name}_launch.rs"
  if build "$OUT/${name}_launch.rs" "$OUT/$name" 2>"$OUT/$name.build.log"; then
    echo -n "running... "
    set +e; timeout 20 "$OUT/$name" >"$OUT/$name.out" 2>&1; local rc=$?; set -e
    if grep -qaE "rdi=$want\b" "$OUT/$name.out" && [ "$rc" -eq 0 ]; then
      echo "PASS ($(basename "$srv") spawned + RPC)"
    else
      echo "FAIL (rc=$rc, want rdi=$want)"; sed -n '1,25p' "$OUT/$name.out"; fail=1
    fi
  else
    echo "LAUNCHER BUILD FAIL"; sed -n '1,20p' "$OUT/$name.build.log"; fail=1
  fi
}

# 0xA00002=10485762 ... 0xA00007=10485767.
run hello    "$HERE/hello.rs"             10485762
run ipcsm    "$HERE/ipc_shared_notify.rs" 10485763
run mp       "$HERE/multiprocess.rs"      10485764
run session  "$HERE/session_rpc.rs"       10485765
# A3 spawn: separate ELF image exec'd as a process (plain).
run_spawn spawn "$HERE/a3_server.rs" "$HERE/a3_launch.rs" a3_server_img.rs A3_SERVER 10485766
# A3 named: spawn a service that resolves its endpoint BY NAME across exec.
run_spawn a3named "$HERE/a3named_server.rs" "$HERE/a3named_launch.rs" a3named_server_img.rs A3_NAMED_SERVER 10485767
# v2 fault endpoint: TCB_CREATE guest fault delivered as a fault Call (badge=tid),
# TCB_READ_REGS/WRITE_REGS + SYS_REPLY resume (seL4 delegation model on base-linux).
run v2fault  "$HERE/v2_fault.rs"          10485769

if [ "$fail" -eq 0 ]; then
  echo "BASELINUX_ALL_PASS"
else
  echo "BASELINUX_FAIL"; exit 1
fi
