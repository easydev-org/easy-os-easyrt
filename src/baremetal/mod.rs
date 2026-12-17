//! Bare-metal syscall entry backends, one per CPU architecture.
//!
//! This is the ONLY architecture-specific code in easyrt. Each backend implements
//! the same primitives (`raw3`/`raw4`/`raw5`) over the arch's trap-to-kernel ABI
//! (ABI v2: 5 argument registers):
//!
//!   x86_64  : `int $0x80`,  rax=num  rdi,rsi,rdx,r10,r8 = a0..a4
//!   aarch64 : `svc #0`,     x8 =num  x0,x1,x2,x3,x4     = a0..a4
//!   riscv64 : `ecall`,      a7 =num  a0,a1,a2,a3,a4     = a0..a4
//!
//! The kernel side (easy-os-kernel src/syscall.rs::dispatch) implements the same
//! numbers, so a server's source is identical across all three architectures.
//! The base-linux backend lives in crate::linux and is unrelated to these.
//!
//! Exactly one arch submodule is compiled and its `raw3`/`raw4`/`raw5` are
//! re-exported flat at `crate::baremetal::{raw3,raw4,raw5}` for `sys`.

#[cfg(all(not(target_os = "linux"), target_arch = "x86_64"))]
mod x86_64;
#[cfg(all(not(target_os = "linux"), target_arch = "aarch64"))]
mod aarch64;
#[cfg(all(not(target_os = "linux"), target_arch = "riscv64"))]
mod riscv64;

#[cfg(all(not(target_os = "linux"), target_arch = "x86_64"))]
pub use x86_64::{raw3, raw4, raw5};
#[cfg(all(not(target_os = "linux"), target_arch = "aarch64"))]
pub use aarch64::{raw3, raw4, raw5};
#[cfg(all(not(target_os = "linux"), target_arch = "riscv64"))]
pub use riscv64::{raw3, raw4, raw5};
