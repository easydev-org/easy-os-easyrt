#!/usr/bin/env python3
"""ABI consistency check: compare easyrt's syscall/method constants against the
microkernel's src/syscall.rs.

easyrt is the userspace view of the kernel ABI (src/lib.rs sys::* / sys::m::*).
Any drift between the two repos silently breaks every server, so this check
fails on mismatch. Pure-text check; the kernel repo path may be passed as
argv[1] (default: EASY_KERNEL_SRC or ../easy-os-kernel next to easyrt).

Usage: python3 tests/abi_check.py [path-to-kernel-repo]
"""
import os
import re
import sys


def parse_u(src, typ):
    out = {}
    for m in re.finditer(r"pub const ([A-Z0-9_]+): " + typ + r" = (0x[0-9a-fA-F]+|\d+);", src):
        out[m.group(1)] = int(m.group(2), 0)
    return out


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    rt = os.path.dirname(here)
    k = sys.argv[1] if len(sys.argv) > 1 else os.environ.get(
        "EASY_KERNEL_SRC", os.path.join(rt, "..", "easy-os-kernel"))
    kfile = os.path.join(k, "src", "syscall.rs")
    rfile = os.path.join(rt, "src", "lib.rs")
    if not os.path.isfile(kfile):
        print("abi_check: kernel syscall.rs not found at %s; pass the kernel repo path" % kfile)
        return 2
    ksrc = open(kfile).read()
    rsrc = open(rfile).read()

    ks = parse_u(ksrc, "u64")
    rs = parse_u(rsrc, "u64")
    km = parse_u(ksrc, "u32")
    rm = parse_u(rsrc, "u32")

    bad = 0
    n_sys = 0
    # --- core syscalls: kernel SYS_<X> vs easyrt sys::<X> ---
    for name, val in sorted(ks.items()):
        if not name.startswith("SYS_"):
            continue
        n_sys += 1
        short = name[4:]
        rv = rs.get(short)
        if rv != val:
            print("SYSCALL MISMATCH: %s kernel=%d easyrt=%s" % (short, val, rv))
            bad += 1

    # --- INVOKE methods: kernel [KIND]_M_[METHOD] vs easyrt [KIND]_[METHOD]
    # (easyrt drops the "_M_" infix). Compare every kernel method that easyrt
    # exposes under the normalised name. ---
    def norm(name):
        return name.replace("_M_", "_")

    rnorm = {}
    for name, val in rm.items():
        rnorm.setdefault(norm(name), val)

    n_m = 0
    for name, val in sorted(km.items()):
        if "_M_" not in name:
            continue
        key = norm(name)
        if key in rnorm:
            n_m += 1
            if rnorm[key] != val:
                print("METHOD MISMATCH: %s kernel=%d easyrt=%d" % (name, val, rnorm[key]))
                bad += 1

    # Constants that easyrt must expose for the shared-trap-frame / MCS surface
    # (regression guard for the kernel root-dispatch numbering fix 61..64).
    for name in ("TCB_SET_PRIORITY", "TCB_SET_SCHED_CONTEXT", "TCB_TICKS_RUN",
                 "TCB_DISABLE_FPU", "TCB_SET_DELEGATE", "UNTYPED_CREATE",
                 "VSPACE_MAP", "VSPACE_PROTECT", "FRAME_MAP", "PAGE_MAP"):
        if name not in rm:
            print("MISSING in easyrt sys::m: %s" % name)
            bad += 1

    # Clock page / frame consts must agree numerically where both exist.
    for kname, rname in (("FRAME_SIZE_SMALL", "FRAME_SIZE_4K"),
                         ("FRAME_SIZE_LARGE", "FRAME_SIZE_2M"),
                         ("FRAME_SIZE_HUGE", "FRAME_SIZE_1G")):
        kv = parse_u(ksrc, "u64").get(kname) or parse_u(ksrc, "u64").get("FRAME_SIZE_" + kname.split("_")[-1])
        if kv is not None and rname in rs and rs[rname] != kv:
            print("FRAME SIZE MISMATCH: %s kernel=%d easyrt %s=%d" % (kname, kv, rname, rs[rname]))
            bad += 1

    if bad:
        print("ABI_CHECK_FAIL (%d mismatches; %d syscalls, %d methods checked)" % (bad, n_sys, n_m))
        return 1
    print("ABI_CHECK_PASS (%d syscalls, %d methods match)" % (n_sys, n_m))
    return 0


if __name__ == "__main__":
    sys.exit(main())
