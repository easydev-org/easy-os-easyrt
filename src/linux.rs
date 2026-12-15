//! linux.rs — the **base-linux** backend for easyrt (direction 2).
//!
//! Same source, two worlds. `easyrt`'s entire user-space ABI funnels through
//! `sys::raw3` / `sys::raw4`. On the easyos microkernel those execute `int 0x80`;
//! here they decode the SAME syscall numbers and drive the **real Linux kernel**
//! with the raw `syscall` instruction (no libc, no std) — exactly as `int 0x80` is
//! the only unsafe primitive on the kernel side. Every typed wrapper above is
//! unchanged, so servers compile for both worlds from one source.
//!
//! This is the Genode `base-linux` / Solo5 `spt` model: components are rebuilt as
//! native Linux processes and the microkernel's mechanisms are emulated with Linux
//! primitives:
//!
//!   endpoint / session    -> AF_UNIX SOCK_SEQPACKET pair (one write = one IPC msg)
//!   shared page / region  -> memfd_create / anonymous mmap (zero-copy, fd-passable)
//!   notification          -> eventfd (notify = write, wait = read/block)
//!   capability            -> a file descriptor (the only capability Linux has)
//!   task                  -> a Linux process (spawn = fork+exec; milestone A2)
//!
//! Honest limits (documented, never hidden): Linux has no kernel-enforced
//! capabilities and cannot map a frame into *another* process's address space.
//! So base-linux is a **development / CI / debug** platform, not a security
//! boundary. See docs/base-linux.md.

#![allow(dead_code)]

use core::arch::asm;

// ---- x86_64 Linux syscall numbers (the only ABI we speak) -------------------
const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_MMAP: u64 = 9;
const SYS_MUNMAP: u64 = 11;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_NANOSLEEP: u64 = 35;
const SYS_GETTID: u64 = 186;
const SYS_SOCKETPAIR: u64 = 53;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_FTRUNCATE: u64 = 77;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_EVENTFD2: u64 = 290;
const SYS_MEMFD_CREATE: u64 = 319;

const AF_UNIX: u64 = 1;
const SOCK_SEQPACKET: u64 = 5;
const PROT_RW: u64 = 3;
const MAP_PRIVATE_ANON: u64 = 0x22;
const MAP_SHARED: u64 = 0x01;
const CLOCK_MONOTONIC: u64 = 1;

/// At most this many u64 words per IPC / page / region (must match the kernel's
/// MSG_WORDS so the typed wrappers' fixed-size buffers line up).
pub const MSG_WORDS: usize = 8;

/// Raw `syscall` with up to 6 args (the real Linux entry; no libc). The ONLY
/// unsafe primitive of the Linux backend, mirroring `int 0x80` on the kernel side.
#[inline]
unsafe fn sc6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let r: i64;
    asm!(
        "syscall",
        inlateout("rax") n => r,
        in("rdi") a, in("rsi") b, in("rdx") c,
        in("r10") d, in("r8") e, in("r9") f,
        lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    r
}
#[inline]
unsafe fn sc3(n: u64, a: u64, b: u64, c: u64) -> i64 { sc6(n, a, b, c, 0, 0, 0) }
#[inline]
unsafe fn sc1(n: u64, a: u64) -> i64 { sc6(n, a, 0, 0, 0, 0, 0) }

unsafe fn write_fd(fd: u64, buf: *const u8, len: u64) -> i64 { sc3(SYS_WRITE, fd, buf as u64, len) }
unsafe fn read_fd(fd: u64, buf: *mut u8, len: u64) -> i64 { sc3(SYS_READ, fd, buf as u64, len) }

// ---- The emulated object table ---------------------------------------------
// The kernel hands out capability *slots* (small indices); `cap_objid(slot)`
// yields the object identity. In Linux an object identity IS a file descriptor.
// We keep a slot->object map so `create_*` returns a slot and `*_objid*` returns
// the fd, preserving the kernel-shaped API exactly.

const MAX_OBJ: usize = 512;
const K_FREE: u64 = 0;
const K_ENDPOINT: u64 = 1; // a: fd (the "object id" side used by send/recv)
const K_PAGE: u64 = 2;     // a: memfd, len: bytes
const K_REGION: u64 = 3;   // a: mapped VA, len: bytes
const K_NOTIF: u64 = 4;    // a: eventfd

#[derive(Clone, Copy)]
struct Obj { kind: u64, a: u64, len: u64 }

static mut OBJ: [Obj; MAX_OBJ] = [Obj { kind: K_FREE, a: 0, len: 0 }; MAX_OBJ];

unsafe fn obj_alloc(kind: u64, a: u64, len: u64) -> Option<usize> {
    let mut i = 0usize;
    while i < MAX_OBJ {
        if OBJ[i].kind == K_FREE { OBJ[i] = Obj { kind, a, len }; return Some(i); }
        i += 1;
    }
    None
}
unsafe fn obj_get(slot: u64) -> Option<Obj> {
    let s = slot as usize;
    if s >= MAX_OBJ || OBJ[s].kind == K_FREE { None } else { Some(OBJ[s]) }
}

unsafe fn write_dec(mut v: u64) {
    let mut buf = [0u8; 20];
    let mut i = 20usize;
    if v == 0 { i -= 1; buf[i] = b'0'; }
    while v > 0 { i -= 1; buf[i] = b'0' + (v % 10) as u8; v /= 10; }
    write_fd(1, buf.as_ptr().add(i), (20 - i) as u64);
}
unsafe fn write_str(s: &[u8]) { write_fd(1, s.as_ptr(), s.len() as u64); }

/// The syscall dispatcher: easyos number -> Linux mechanism. `u64::MAX` means
/// "unsupported in base-linux", which every typed wrapper already maps to
/// None/error — an explicit boundary, never a silent wrong answer.
pub unsafe fn dispatch(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    use crate::sys as S;
    let _ = d;
    match n {
        // ---- logging / console / process ----
        S::LOG => {
            // Emit the SAME line the kernel's SYS_LOG prints, so existing test
            // parsers (`rdi=(\d+)`) work unchanged against native runs.
            write_str(b"[mk]   syscall#1 log from task ");
            write_dec(sc1(SYS_GETTID, 0) as u64);
            write_str(b" (rdi=");
            write_dec(a);
            write_str(b")\n");
            0
        }
        S::CONSOLE_PUT => { let byte = [a as u8]; write_fd(1, byte.as_ptr(), 1); 0 }
        S::PUTS => {
            let p = a as *const u8;
            let mut i = 0usize;
            while i < 4096 && *p.add(i) != 0 { i += 1; }
            write_fd(1, p, i as u64);
            0
        }
        S::EXIT => { sc1(SYS_EXIT_GROUP, a); loop {} }
        S::YIELD => { sc1(SYS_SCHED_YIELD, 0); 0 }
        S::SLEEP => {
            // 1 tick == 1 ms in Linux mode (kernel HZ is runtime; documented).
            let ts = [a / 1000, (a % 1000) * 1_000_000];
            sc3(SYS_NANOSLEEP, ts.as_ptr() as u64, 0, 0);
            0
        }
        S::SELF => sc1(SYS_GETTID, 0) as u64,
        S::PING => 0x1234,
        S::TICKS_RUN => mono_ns() / 1_000_000,

        // ---- objects ----
        S::OBJ_CREATE => match a {
            0 => {
                let mut sv = [0i32; 2];
                if sc6(SYS_SOCKETPAIR, AF_UNIX, SOCK_SEQPACKET, 0, sv.as_mut_ptr() as u64, 0, 0) != 0 {
                    return u64::MAX;
                }
                match obj_alloc(K_ENDPOINT, sv[0] as u64, sv[1] as u64) {
                    Some(s) => s as u64,
                    None => { sc1(SYS_CLOSE, sv[0] as u64); sc1(SYS_CLOSE, sv[1] as u64); u64::MAX }
                }
            }
            1 => {
                let name = b"easy-page\0";
                let fd = sc3(SYS_MEMFD_CREATE, name.as_ptr() as u64, 0, 0);
                if fd < 0 { return u64::MAX; }
                sc3(SYS_FTRUNCATE, fd as u64, 4096, 0);
                match obj_alloc(K_PAGE, fd as u64, 4096) {
                    Some(s) => s as u64,
                    None => { sc1(SYS_CLOSE, fd as u64); u64::MAX }
                }
            }
            5 => {
                let fd = sc3(SYS_EVENTFD2, 0, 0, 0);
                if fd < 0 { return u64::MAX; }
                match obj_alloc(K_NOTIF, fd as u64, 0) {
                    Some(s) => s as u64,
                    None => { sc1(SYS_CLOSE, fd as u64); u64::MAX }
                }
            }
            _ => u64::MAX,
        },
        S::CAP_OBJID => obj_get(a).map(|o| o.a).unwrap_or(u64::MAX),

        S::SHARED_MAP => {
            let o = match obj_get(a) { Some(o) => o, None => return u64::MAX };
            if o.kind != K_PAGE { return u64::MAX; }
            let va = sc6(SYS_MMAP, 0, o.len, PROT_RW, MAP_SHARED, o.a, 0);
            if va < 0 { u64::MAX } else { va as u64 }
        }
        S::SHARED_PHYS => obj_get(a).map(|o| o.a).unwrap_or(0),

        S::REGION_CREATE => {
            if a == 0 { return u64::MAX; }
            let len = a * 4096;
            let va = sc6(SYS_MMAP, 0, len, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0);
            if va < 0 { return u64::MAX; }
            match obj_alloc(K_REGION, va as u64, len) {
                Some(s) => s as u64,
                None => { sc3(SYS_MUNMAP, va as u64, len, 0); u64::MAX }
            }
        }
        S::REGION_MAP => obj_get(a).filter(|o| o.kind == K_REGION).map(|o| o.a).unwrap_or(u64::MAX),
        S::REGION_PHYS => obj_get(a).map(|o| o.a).unwrap_or(0),
        S::REGION_PAGES => obj_get(a).map(|o| o.len / 4096).unwrap_or(0),
        S::REGION_FRAME => obj_get(a).map(|o| o.a + b * 4096).unwrap_or(0),

        // ---- IPC: one SEQPACKET message per send/recv. The endpoint id passed by
        //      the typed API is `cap_objid` = the kept fd, so use it directly. ----
        S::SEND => { write_fd(a, (&b as *const u64) as *const u8, 8); 0 }
        S::SENDV => {
            let cnt = c.min(MSG_WORDS as u64);
            write_fd(a, b as *const u8, cnt * 8); 0
        }
        S::RECV => {
            let mut w = [0u64; 1];
            let r = read_fd(a, w.as_mut_ptr() as *mut u8, 8);
            if r == 8 { w[0] } else { u64::MAX }
        }
        S::RECVV | S::RECVV_NB => {
            let max = c.min(MSG_WORDS as u64);
            let r = read_fd(a, b as *mut u8, max * 8);
            if r <= 0 { 0 } else { (r as u64) / 8 }
        }

        // ---- notifications: eventfd ----
        S::NOTIFY | S::NOTIFY_TRY => {
            let o = match obj_get(a) { Some(o) => o, None => return u64::MAX };
            if o.kind != K_NOTIF { return u64::MAX; }
            let v = [1u64];
            write_fd(o.a, v.as_ptr() as *const u8, 8); 0
        }
        S::WAIT_NOTIFY => {
            let o = match obj_get(a) { Some(o) => o, None => return 0 };
            if o.kind != K_NOTIF { return 0; }
            let mut v = [0u64; 1];
            let r = read_fd(o.a, v.as_mut_ptr() as *mut u8, 8);
            if r == 8 { v[0] } else { 0 }
        }
        S::IRQ_BIND => 0, // no real IRQs in base-linux (host services arrive in A3)

        _ => u64::MAX, // unsupported in base-linux: explicit, never silent
    }
}

/// Same-process IPC datapath proof (milestone A1): round-trip `word` through a
/// SOCK_SEQPACKET pair using EXACTLY the write_fd/read_fd the SEND/RECV dispatch
/// uses. In A2 the same pair crosses a fork (spawn), so this is the real path.
pub fn ipc_loopback(word: u64) -> Option<u64> {
    unsafe {
        let mut sv = [0i32; 2];
        if sc6(SYS_SOCKETPAIR, AF_UNIX, SOCK_SEQPACKET, 0, sv.as_mut_ptr() as u64, 0, 0) != 0 {
            return None;
        }
        let (w, rfd) = (sv[0] as u64, sv[1] as u64);
        if write_fd(w, (&word as *const u64) as *const u8, 8) != 8 { return None; }
        let mut back = [0u64; 1];
        if read_fd(rfd, back.as_mut_ptr() as *mut u8, 8) != 8 { return None; }
        sc1(SYS_CLOSE, w); sc1(SYS_CLOSE, rfd);
        Some(back[0])
    }
}

/// Monotonic nanoseconds (for clock_ticks/clock_millis in Linux mode).
pub fn mono_ns() -> u64 {
    let mut ts = [0u64; 2]; // (sec, nsec)
    unsafe { sc3(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, ts.as_ptr() as u64, 0); }
    ts[0] * 1_000_000_000 + ts[1]
}

// ---- Freestanding mem/panic symbols (no libc, no compiler_builtins mem) ------
// A `-nostdlib` Linux binary that uses slices/arrays references `memcpy`,
// `memset`, `memcmp`, and (because the linux-gnu `core` is built with unwinding)
// `rust_eh_personality`. easyrt is the one crate allowed `unsafe`, so they live
// here. They are byte-correct, overlap-safe (memcpy) and trivial — exactly the
// libc contracts, nothing more.

#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

#[no_mangle]
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0usize;
    while i < n { *dst.add(i) = *src.add(i); i += 1; }
    dst
}

#[no_mangle]
pub unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if (dst as usize) < (src as usize) {
        let mut i = 0usize;
        while i < n { *dst.add(i) = *src.add(i); i += 1; }
    } else {
        let mut i = n;
        while i > 0 { i -= 1; *dst.add(i) = *src.add(i); }
    }
    dst
}

#[no_mangle]
pub unsafe extern "C" fn memset(dst: *mut u8, c: i32, n: usize) -> *mut u8 {
    let mut i = 0usize;
    while i < n { *dst.add(i) = c as u8; i += 1; }
    dst
}

#[no_mangle]
pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0usize;
    while i < n {
        let (x, y) = (*a.add(i), *b.add(i));
        if x != y { return x as i32 - y as i32; }
        i += 1;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn bcmp(a: *const u8, b: *const u8, n: usize) -> i32 { memcmp(a, b, n) }

/// How to run easyos programs natively on Linux (base-linux).
///
/// Linux starts a process at the ELF entry with RSP % 16 == 8 and *no* return
/// address pushed — so a function prologue that assumes a `call` happened lands
/// 8 bytes off 16-byte alignment and an aligned SSE spill (`movaps`) faults. The
/// microkernel, by contrast, sets up a normal post-`call` stack.
///
/// A program therefore writes its entry as a plain function `fn main() -> !` and
/// declares it with `easyrt::easy_entry!(main);` at module scope. On Linux that
/// expands to a realigning asm `_start` shim (the ELF entry) that `call`s `main`;
/// on the microkernel it expands to nothing and `main` keeps `#[no_mangle]` name
/// `_start` expected by the kernel. This keeps ONE source for both worlds.
#[cfg(target_os = "linux")]
#[macro_export]
macro_rules! easy_entry {
    ($real:ident) => {
        core::arch::global_asm!(
            ".global _start",
            "_start:",
            "xor rbp, rbp",
            "and rsp, -16",
            "call __easy_program_main",
            "ud2",
        );
        #[export_name = "__easy_program_main"]
        pub extern "C" fn __easy_program_main_shim() -> ! { $real() }
    };
}

/// On the microkernel target the program's `main` IS the ELF entry `_start`; the
/// kernel jumps to it with a correctly aligned stack, so no shim is needed.
#[cfg(not(target_os = "linux"))]
#[macro_export]
macro_rules! easy_entry {
    ($real:ident) => {
        #[export_name = "_start"]
        pub extern "C" fn __easy_program_start_shim() -> ! { $real() }
    };
}
