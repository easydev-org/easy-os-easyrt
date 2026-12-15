#!/usr/bin/env bash
# base_linux_regress.sh — run easyos user programs NATIVELY on Linux (base-linux).
#
# Direction 2: the SAME easyrt typed API, compiled for x86_64-unknown-linux-gnu,
# drives the real Linux kernel via raw `syscall` (no libc, no std). This proves the
# microkernel mechanisms we rely on are emulated faithfully:
#
#   endpoint IPC / Session RPC -> AF_UNIX SOCK_SEQPACKET
#   shared page               -> memfd_create + mmap (zero-copy)
#   notification              -> eventfd
#   spawn (a separate ELF)    -> fork + execveat of a memfd image
#   log/console               -> write(2) in the kernel's exact "[mk] ... (rdi=N)" form
#
# No QEMU, no VM: these are ordinary Linux processes. Requires only rustc + the
# linux-gnu target (no KVM, no qemu, no root). The "development / CI without a
# hypervisor" path.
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

build() { # <src.rs> <out-binary> [extra -L for include!]
  local src="$1" out="$2"; shift 2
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
  set +e
  timeout 20 "$bin" >"$OUT/$name.out" 2>&1
  local rc=$?
  set -e
  if grep -qaE "rdi=$want\b" "$OUT/$name.out" && [ "$rc" -eq 0 ]; then
    echo "PASS ($(basename "$src"))"
  else
    echo "FAIL (rc=$rc, want rdi=$want)"; sed -n '1,20p' "$OUT/$name.out"; fail=1
  fi
}

# 0xA00002=10485762, 0xA00003=10485763, 0xA00004=10485764,
# 0xA00005=10485765, 0xA00006=10485766.
run hello    "$HERE/hello.rs"             10485762
run ipcsm    "$HERE/ipc_shared_notify.rs" 10485763
run mp       "$HERE/multiprocess.rs"      10485764
run session  "$HERE/session_rpc.rs"       10485765

# A3 spawn: two-stage — build the service image, embed it, build the launcher.
echo -n "[base-linux] spawn: building server image... "
if build "$HERE/a3_server.rs" "$OUT/a3_server" 2>"$OUT/spawn_server.build.log"; then
  python3 - "$OUT/a3_server" "$OUT/a3_server_img.rs" <<'PY'
import sys
d = open(sys.argv[1], "rb").read()
with open(sys.argv[2], "w") as f:
    f.write("const A3_SERVER: &[u8] = &[" + ",".join(str(b) for b in d) + "];\n")
PY
  echo -n "launcher... "
  # a3_launch.rs does include!("a3_server_img.rs"); put a copy beside a temp src.
  cp "$HERE/a3_launch.rs" "$OUT/a3_launch.rs"
  if build "$OUT/a3_launch.rs" "$OUT/spawn" 2>"$OUT/spawn.build.log"; then
    echo -n "running... "
    set +e; timeout 20 "$OUT/spawn" >"$OUT/spawn.out" 2>&1; local_rc=$?; set -e
    if grep -qaE "rdi=10485766\b" "$OUT/spawn.out" && [ "${local_rc:-1}" -eq 0 ]; then
      echo "PASS (spawn a separate ELF + RPC)"
    else
      echo "FAIL (rc=$local_rc, want rdi=10485766)"; sed -n '1,25p' "$OUT/spawn.out"; fail=1
    fi
  else
    echo "LAUNCHER BUILD FAIL"; sed -n '1,20p' "$OUT/spawn.build.log"; fail=1
  fi
else
  echo "SERVER BUILD FAIL"; sed -n '1,20p' "$OUT/spawn_server.build.log"; fail=1
fi

if [ "$fail" -eq 0 ]; then
  echo "BASELINUX_ALL_PASS"
else
  echo "BASELINUX_FAIL"; exit 1
fi
