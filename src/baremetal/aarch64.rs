//! aarch64 bare-metal syscall entry: `svc #0`.
//! ABI v2: x8=num, x0..x4 = a0..a4, x0 = result.

#[inline]
pub unsafe fn raw4(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    let mut x0 = a;
    core::arch::asm!(
        "svc #0",
        inout("x0") x0,
        in("x1") b, in("x2") c, in("x3") d, in("x8") n,
        options(nostack),
    );
    x0
}

#[inline]
pub unsafe fn raw5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    let mut x0 = a;
    core::arch::asm!(
        "svc #0",
        inout("x0") x0,
        in("x1") b, in("x2") c, in("x3") d, in("x4") e, in("x8") n,
        options(nostack),
    );
    x0
}

#[inline]
pub unsafe fn raw3(n: u64, a: u64, b: u64, c: u64) -> u64 {
    let mut x0 = a;
    core::arch::asm!(
        "svc #0",
        inout("x0") x0,
        in("x1") b, in("x2") c, in("x8") n,
        options(nostack),
    );
    x0
}
