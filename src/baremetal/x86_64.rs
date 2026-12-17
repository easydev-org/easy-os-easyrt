//! x86_64 bare-metal syscall entry: `int $0x80`.
//! ABI v2: rax=num, rdi/rsi/rdx/r10/r8 = a0..a4, rax = result.

#[inline]
pub unsafe fn raw4(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    let r: u64;
    core::arch::asm!(
        "int $0x80",
        inlateout("rax") n => r,
        in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d,
        lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    r
}

#[inline]
pub unsafe fn raw5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    let r: u64;
    core::arch::asm!(
        "int $0x80",
        inlateout("rax") n => r,
        in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e,
        lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    r
}

#[inline]
pub unsafe fn raw3(n: u64, a: u64, b: u64, c: u64) -> u64 {
    let r: u64;
    core::arch::asm!(
        "int $0x80",
        inlateout("rax") n => r,
        in("rdi") a, in("rsi") b, in("rdx") c,
        lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    r
}
