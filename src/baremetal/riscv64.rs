//! riscv64 bare-metal syscall entry: `ecall`.
//! ABI v2: a7=num, a0..a4 = a0..a4, a0 = result.

#[inline]
pub unsafe fn raw4(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    let mut a0 = a;
    core::arch::asm!(
        "ecall",
        inout("a0") a0,
        in("a1") b, in("a2") c, in("a3") d, in("a7") n,
        options(nostack),
    );
    a0
}

#[inline]
pub unsafe fn raw5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    let mut a0 = a;
    core::arch::asm!(
        "ecall",
        inout("a0") a0,
        in("a1") b, in("a2") c, in("a3") d, in("a4") e, in("a7") n,
        options(nostack),
    );
    a0
}

#[inline]
pub unsafe fn raw3(n: u64, a: u64, b: u64, c: u64) -> u64 {
    let mut a0 = a;
    core::arch::asm!(
        "ecall",
        inout("a0") a0,
        in("a1") b, in("a2") c, in("a7") n,
        options(nostack),
    );
    a0
}
