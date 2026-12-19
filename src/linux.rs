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

// ---- Linux syscall numbers, per architecture (SYS_* names kept for all callers)
// x86_64 and arm64 (asm-generic) use DIFFERENT numbers for the same calls.
// x86_64 has the full ABI v2 trap monitor; other architectures still use the
// base-linux backend (process/socket/fd emulation) for their native CI jobs.
// The trap-monitor module (`v2`) is cfg-gated to x86_64 below.

#[cfg(target_arch = "x86_64")]
mod sysnr {
    pub const SYS_READ: u64 = 0; pub const SYS_WRITE: u64 = 1; pub const SYS_OPENAT: u64 = 257;
    pub const SYS_PREAD64: u64 = 17; pub const SYS_PWRITE64: u64 = 18; pub const SYS_FSTAT: u64 = 5;
    pub const SYS_CLOSE: u64 = 3; pub const SYS_MMAP: u64 = 9; pub const SYS_MUNMAP: u64 = 11;
    pub const SYS_SCHED_YIELD: u64 = 24; pub const SYS_NANOSLEEP: u64 = 35;
    pub const SYS_GETTID: u64 = 186; pub const SYS_SOCKETPAIR: u64 = 53; pub const SYS_EXIT_GROUP: u64 = 231;
    pub const SYS_FTRUNCATE: u64 = 77; pub const SYS_EVENTFD2: u64 = 290; pub const SYS_FORK: u64 = 57;
    pub const SYS_WAIT4: u64 = 61; pub const SYS_KILL: u64 = 62; pub const SYS_DUP2: u64 = 33;
    pub const SYS_EXECVEAT: u64 = 322; pub const SYS_SENDMSG: u64 = 46; pub const SYS_RECVMSG: u64 = 47;
    pub const SYS_POLL: u64 = 7; pub const SYS_LSEEK: u64 = 8; pub const SYS_SOCKET: u64 = 41;
    pub const SYS_CONNECT: u64 = 42; pub const SYS_BIND: u64 = 49; pub const SYS_LISTEN: u64 = 50;
    pub const SYS_ACCEPT: u64 = 43; pub const SYS_SENDTO: u64 = 44; pub const SYS_RECVFROM: u64 = 45;
    pub const SYS_GETPID: u64 = 39; pub const SYS_FCNTL: u64 = 72; pub const SYS_CLONE: u64 = 56; pub const SYS_EXECVE: u64 = 59;
    pub const SYS_MEMFD_CREATE: u64 = 319;
    pub const SYS_CLOCK_GETTIME: u64 = 228;
    pub const SYS_AT_EMPTY_PATH: u64 = 0x1000;
    pub const SYS_MPROTECT: u64 = 10;
    pub const SYS_RT_SIGACTION: u64 = 13;
    pub const SYS_RT_SIGRETURN: u64 = 15;
    pub const SYS_SIGALTSTACK: u64 = 131;
    pub const SYS_SECCOMP: u64 = 317;
    pub const SYS_PRCTL: u64 = 157;
    pub const SYS_ARCH_PRCTL: u64 = 158;
    pub const SYS_FUTEX: u64 = 202;
    pub const SYS_EXIT: u64 = 60;
    pub const SYS_GETPPID: u64 = 110;
    pub const SYS_SETSOCKOPT: u64 = 54;
    pub const SYS_SCHED_SETAFFINITY: u64 = 203;
}
#[cfg(target_arch = "aarch64")]
mod sysnr {
    // asm-generic (arm64)
    pub const SYS_READ: u64 = 63; pub const SYS_WRITE: u64 = 64; pub const SYS_OPENAT: u64 = 56;
    pub const SYS_PREAD64: u64 = 67; pub const SYS_PWRITE64: u64 = 68; pub const SYS_FSTAT: u64 = 80;
    pub const SYS_CLOSE: u64 = 57; pub const SYS_MMAP: u64 = 222; pub const SYS_MUNMAP: u64 = 215;
    pub const SYS_SCHED_YIELD: u64 = 124; pub const SYS_NANOSLEEP: u64 = 101;
    pub const SYS_GETTID: u64 = 178; pub const SYS_SOCKETPAIR: u64 = 199; pub const SYS_EXIT_GROUP: u64 = 94;
    pub const SYS_FTRUNCATE: u64 = 46; pub const SYS_EVENTFD2: u64 = 19; pub const SYS_FORK: u64 = 220;
    pub const SYS_WAIT4: u64 = 260; pub const SYS_KILL: u64 = 129; pub const SYS_DUP2: u64 = 24;
    pub const SYS_EXECVEAT: u64 = 281; pub const SYS_SENDMSG: u64 = 211; pub const SYS_RECVMSG: u64 = 212;
    pub const SYS_POLL: u64 = 73; pub const SYS_LSEEK: u64 = 62; pub const SYS_SOCKET: u64 = 198;
    pub const SYS_CONNECT: u64 = 203; pub const SYS_BIND: u64 = 200; pub const SYS_LISTEN: u64 = 201;
    pub const SYS_ACCEPT: u64 = 202; pub const SYS_SENDTO: u64 = 206; pub const SYS_RECVFROM: u64 = 207;
    pub const SYS_SETSOCKOPT: u64 = 208;
    pub const SYS_GETPID: u64 = 172; pub const SYS_FCNTL: u64 = 25; pub const SYS_CLONE: u64 = 220; pub const SYS_EXECVE: u64 = 221;
    pub const SYS_MEMFD_CREATE: u64 = 279;
    pub const SYS_CLOCK_GETTIME: u64 = 113;
    pub const SYS_AT_EMPTY_PATH: u64 = 0x1000;
}
#[cfg(target_arch = "riscv64")]
mod sysnr {
    // asm-generic (riscv64)
    pub const SYS_READ: u64 = 63; pub const SYS_WRITE: u64 = 64; pub const SYS_OPENAT: u64 = 56;
    pub const SYS_PREAD64: u64 = 67; pub const SYS_PWRITE64: u64 = 68; pub const SYS_FSTAT: u64 = 80;
    pub const SYS_CLOSE: u64 = 57; pub const SYS_MMAP: u64 = 222; pub const SYS_MUNMAP: u64 = 215;
    pub const SYS_SCHED_YIELD: u64 = 124; pub const SYS_NANOSLEEP: u64 = 101;
    pub const SYS_GETTID: u64 = 178; pub const SYS_SOCKETPAIR: u64 = 199; pub const SYS_EXIT_GROUP: u64 = 94;
    pub const SYS_FTRUNCATE: u64 = 46; pub const SYS_EVENTFD2: u64 = 19; pub const SYS_FORK: u64 = 220;
    pub const SYS_WAIT4: u64 = 260; pub const SYS_KILL: u64 = 129; pub const SYS_DUP2: u64 = 24;
    pub const SYS_EXECVEAT: u64 = 281; pub const SYS_SENDMSG: u64 = 211; pub const SYS_RECVMSG: u64 = 212;
    pub const SYS_POLL: u64 = 73; pub const SYS_LSEEK: u64 = 62; pub const SYS_SOCKET: u64 = 198;
    pub const SYS_CONNECT: u64 = 203; pub const SYS_BIND: u64 = 200; pub const SYS_LISTEN: u64 = 201;
    pub const SYS_ACCEPT: u64 = 202; pub const SYS_SENDTO: u64 = 206; pub const SYS_RECVFROM: u64 = 207;
    pub const SYS_SETSOCKOPT: u64 = 208;
    pub const SYS_GETPID: u64 = 172; pub const SYS_FCNTL: u64 = 25; pub const SYS_CLONE: u64 = 220; pub const SYS_EXECVE: u64 = 221;
    pub const SYS_MEMFD_CREATE: u64 = 279;
    pub const SYS_CLOCK_GETTIME: u64 = 113;
    pub const SYS_AT_EMPTY_PATH: u64 = 0x1000;
}
use sysnr::*;
/// ABI v1 syscall numbers (internal op codes for the base-linux backend).
mod L {
    pub const LOG: u64 = 1;
    pub const EXIT: u64 = 2;
    pub const SEND: u64 = 10;
    pub const RECV: u64 = 11;
    pub const SENDV: u64 = 55;
    pub const RECVV: u64 = 56;
    pub const RECVV_NB: u64 = 103;
    pub const VCPU_CREATE: u64 = 104;
    pub const VCPU_VMWRITE: u64 = 105;
    pub const VCPU_VMREAD: u64 = 106;
    pub const VCPU_RUN: u64 = 107;
    pub const VCPU_EXITINFO: u64 = 108;
    pub const VCPU_CAPMSR: u64 = 109;
    pub const VCPU_SETESI: u64 = 110;
    pub const VCPU_GETGPR: u64 = 111;
    pub const VCPU_SETGPR: u64 = 112;
    pub const MSR: u64 = 113;
    pub const VCPU_TRAPIO: u64 = 114;
    pub const CALL: u64 = 58;
    pub const CALLV: u64 = 59;
    pub const PING: u64 = 57;
    pub const SELF: u64 = 98;
    pub const UNMAP_FRAME: u64 = 99;
    pub const VSPACE_MAP: u64 = 100;
    pub const VSPACE_UNMAP: u64 = 101;
    pub const UNTYPED_SPLIT: u64 = 102;
    pub const GRANT: u64 = 12;
    pub const OBJ_CREATE: u64 = 20;
    pub const CAP_DELETE: u64 = 21;
    pub const CAP_COUNT: u64 = 22;
    pub const SHARED_MAP: u64 = 24;
    pub const PUTS: u64 = 27;
    pub const CONSOLE_PUT: u64 = 28;
    pub const CAP_FIND: u64 = 32;
    pub const CAP_LAST: u64 = 33;
    pub const SEND_CAPS: u64 = 34;
    pub const DEVICE_MAP: u64 = 40;
    pub const SHARED_PHYS: u64 = 41;
    pub const PLATFORM_DEVICE: u64 = 42;
    pub const SPAWN: u64 = 50;
    pub const WAIT: u64 = 51;
    pub const YIELD: u64 = 52;
    pub const SLEEP: u64 = 53;
    pub const REGION_CREATE: u64 = 60;
    pub const REGION_MAP: u64 = 61;
    pub const REGION_PHYS: u64 = 62;
    pub const REGION_FRAME: u64 = 63;
    pub const REGION_PAGES: u64 = 64;
    pub const NOTIFY: u64 = 70;
    pub const WAIT_NOTIFY: u64 = 71;
    pub const IRQ_BIND: u64 = 72;
    pub const CAP_DERIVE: u64 = 73;
    pub const CAP_REVOKE: u64 = 74;
    pub const CAP_COPY: u64 = 75;
    pub const TASK_CREATE: u64 = 80;
    pub const THREAD_CREATE: u64 = 115;
    pub const THREAD_PARK: u64 = 116;
    pub const THREAD_UNPARK: u64 = 117;
    pub const VCPU_MSR_PASSTHRU: u64 = 118;
    pub const VCPU_SETMSRSHADOW: u64 = 119;
    pub const CALL_TIMEOUT: u64 = 120;
    pub const CALL_STATUS: u64 = 121;
    pub const TASK_ALIVE: u64 = 122;
    pub const NOTIFY_TRY: u64 = 123;
    pub const TASK_STATE: u64 = 124;
    pub const SPAWN_SUSPEND: u64 = 125;
    pub const TASK_START: u64 = 126;
    pub const CAP_COPY_NAMED: u64 = 127;
    pub const CAP_FIND_NAME: u64 = 128;
    pub const SET_UNIX_SUP: u64 = 129;
    pub const SUP_WRITEMEM: u64 = 134;
    pub const SET_SUPERVISOR: u64 = 81;
    pub const FAULT_INFO: u64 = 82;
    pub const TASK_KILL: u64 = 83;
    pub const TASK_RESUME: u64 = 84;
    pub const MAP_INTO: u64 = 85;
    pub const CAP_OBJID: u64 = 86;
    pub const MSG_BADGE: u64 = 87;
    pub const SET_PRIORITY: u64 = 88;
    pub const REPLY: u64 = 89;
    pub const REPLY_RECV: u64 = 66;
    pub const DISABLE_FPU: u64 = 67;
    pub const UNTYPED_CREATE: u64 = 90;
    pub const UNTYPED_RETYPE: u64 = 91;
    pub const MAP_FRAME: u64 = 92;
    pub const SET_SCHED_CONTEXT: u64 = 93;
    pub const TICKS_RUN: u64 = 94;
    pub const TCB_CONFIGURE: u64 = 95;
    pub const SC_CONFIGURE: u64 = 96;
    pub const TCB_BIND_RUN: u64 = 97;
    pub const SAVE_CALLER: u64 = 135;
    pub const REPLY_CAP: u64 = 136;
}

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
    #[cfg(target_arch = "x86_64")]
    {
        let r: i64;
        asm!(
            "syscall",
            inlateout("rax") n => r,
            in("rdi") a, in("rsi") b, in("rdx") c,
            in("r10") d, in("r8") e, in("r9") f,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        // The kernel may write through pointer arguments (read, clock_gettime,
        // getrandom, ...); without a memory clobber LLVM may assume the buffers
        // are unchanged across the asm and fold loads to constants/zero.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        r
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut x0 = a;
        asm!(
            "svc #0",
            inout("x0") x0,
            in("x1") b, in("x2") c, in("x3") d, in("x4") e, in("x5") f,
            in("x8") n,
            options(nostack),
        );
        x0 as i64
    }
    #[cfg(target_arch = "riscv64")]
    {
        let mut a0 = a;
        asm!(
            "ecall",
            inout("a0") a0,
            in("a1") b, in("a2") c, in("a3") d, in("a4") e, in("a5") f,
            in("a7") n,
            options(nostack),
        );
        a0 as i64
    }
}
#[inline]
unsafe fn sc3(n: u64, a: u64, b: u64, c: u64) -> i64 { sc6(n, a, b, c, 0, 0, 0) }
#[inline]
unsafe fn sc1(n: u64, a: u64) -> i64 { sc6(n, a, 0, 0, 0, 0, 0) }

/// fork(): x86_64 has fork(2); arm64 does NOT — use clone(SIGCHLD, 0, NULL, NULL, 0).
/// Returns <0 err, 0 child, >0 parent-pid.
unsafe fn arch_fork() -> i64 {
    #[cfg(target_arch = "x86_64")]
    { sc1(SYS_FORK, 0) }
    #[cfg(target_arch = "aarch64")]
    {
        // arm64 clone: x0=flags(SIGCHLD=17), x1=stack(0), x2=parent_tid(0),
        // x3=child_tid(0), x4=tls(0)
        const SIGCHLD: u64 = 17;
        sc6(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0)
    }
    #[cfg(target_arch = "riscv64")]
    {
        // riscv clone: a0=flags(SIGCHLD=17), a1=stack, a2=ptid, a3=ctid, a4=tls
        const SIGCHLD: u64 = 17;
        sc6(SYS_CLONE, SIGCHLD, 0, 0, 0, 0, 0)
    }
}

unsafe fn write_fd(fd: u64, buf: *const u8, len: u64) -> i64 { sc3(SYS_WRITE, fd, buf as u64, len) }
unsafe fn read_fd(fd: u64, buf: *mut u8, len: u64) -> i64 { sc3(SYS_READ, fd, buf as u64, len) }

/// poll(2) a single fd for POLLIN up to `timeout_ms` (returns true if readable or
/// errored/hup, false only on timeout). Used to give CALL_TIMEOUT a real deadline.
unsafe fn poll_readable(fd: u64, timeout_ms: i64) -> bool {
    // struct pollfd { int fd; short events; short revents; }
    #[repr(C)]
    struct PollFd { fd: i32, events: i16, revents: i16 }
    let mut p = PollFd { fd: fd as i32, events: 0x0001 /*POLLIN*/, revents: 0 };
    // struct timespec { i64 tv_sec; i64 tv_nsec; } is NOT what poll takes; poll takes
    // an int milliseconds timeout. Signature: ppoll? No — SYS_POLL is poll(fds,nfds,ms).
    let r = sc3(SYS_POLL, (&mut p) as *mut PollFd as u64, 1, timeout_ms as u64);
    // r>0 => one fd ready (readable or HUP => read returns EOF/0); r==0 => timeout.
    r > 0
}

// ---- The emulated object table ---------------------------------------------
// The kernel hands out capability *slots* (small indices); `cap_objid(slot)`
// yields the object identity. In Linux an object identity IS a file descriptor.
// We keep a slot->object map so `create_*` returns a slot and `*_objid*` returns
// the fd, preserving the kernel-shaped API exactly.

const MAX_OBJ: usize = 8192;
const K_FREE: u64 = 0;
const K_ENDPOINT: u64 = 1; // a: fd (the "object id" side used by send/recv)
const K_PAGE: u64 = 2;     // a: memfd, len: bytes
const K_REGION: u64 = 3;   // a: mapped VA, len: bytes
const K_NOTIF: u64 = 4;    // a: eventfd
const K_FRAME: u64 = 6;    // a: memfd (one 4 KiB page), len: 4096
const K_VSPACE: u64 = 7;   // a: vspace id
const K_UNTYPED: u64 = 8;  // a: 0, len: bytes of untyped memory (pages)
const K_REPLY: u64 = 9;    // a: target tid of a saved one-shot reply capability

#[derive(Clone, Copy)]
struct Obj { kind: u64, a: u64, len: u64, rights: u8, badge: u64 }

const EMPTY_OBJ: Obj = Obj { kind: K_FREE, a: 0, len: 0, rights: 0, badge: 0 };
static mut OBJ: [Obj; MAX_OBJ] = [EMPTY_OBJ; MAX_OBJ];

/// The fd the last RECV/RECVV consumed a message on — the reply target for the
/// server side of a Session (the analogue of the kernel's one-shot reply binding).
static mut LAST_RECV_FD: u64 = 0;
/// The fd a session server's `reply()` must target: the fd of the most recent
/// MULTI-WORD receive (recvv/recvv_nb = the session call). The kernel uses a
/// one-shot reply capability bound to the CALL, immune to intervening recvs; here
/// a block-driver I/O inside the handler does single-word `recv(blk_reply)`, which
/// must NOT steal the reply target. So reply() uses PENDING_REPLY (set only by the
/// multi-word session receive), falling back to LAST_RECV_FD for single-word calls.
static mut PENDING_REPLY: u64 = 0;
/// Slot of the object created from a capability received with the last message,
/// or -1 if the message carried none. Read by `cap_last_slot()`.
static mut LAST_CAP_SLOT: i64 = -1;
/// Status of the last CALL: 0 = ok, 1 = peer died. Read by `call_status()`.
static mut LAST_CALL_STATUS: u32 = 0;

unsafe fn obj_alloc(kind: u64, a: u64, len: u64) -> Option<usize> {
    obj_alloc_full(kind, a, len, 0, 0)
}
unsafe fn obj_alloc_full(kind: u64, a: u64, len: u64, rights: u8, badge: u64) -> Option<usize> {
    let mut i = 0usize;
    while i < MAX_OBJ {
        if OBJ[i].kind == K_FREE {
            OBJ[i] = Obj { kind, a, len, rights, badge };
            return Some(i);
        }
        i += 1;
    }
    None
}
unsafe fn obj_free(slot: usize) {
    if slot < MAX_OBJ { OBJ[slot] = EMPTY_OBJ; }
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
/// Atomic debug line: one write(2) of a compact 3-field record (no interleaving).
pub unsafe fn dbg(tag: u64, a: u64, b: u64) {
    let mut buf = [0u8; 64];
    let mut n = 0usize;
    put_str(&mut buf, &mut n, b"P");
    put_dec(&mut buf, &mut n, sc1(SYS_GETTID, 0) as u64);
    put_str(&mut buf, &mut n, b" T");
    put_dec(&mut buf, &mut n, tag);
    put_str(&mut buf, &mut n, b" ");
    put_dec(&mut buf, &mut n, a);
    put_str(&mut buf, &mut n, b" ");
    put_dec(&mut buf, &mut n, b);
    put_str(&mut buf, &mut n, b"\n");
    write_fd(1, buf.as_ptr(), n as u64);
}
fn put_str(buf: &mut [u8; 64], n: &mut usize, sl: &[u8]) {
    for &c in sl { if *n < 63 { buf[*n] = c; *n += 1; } }
}
fn put_dec(buf: &mut [u8; 64], n: &mut usize, mut v: u64) {
    let mut d = [0u8; 20]; let mut i = 20usize;
    if v == 0 { i -= 1; d[i] = b'0'; }
    while v > 0 { i -= 1; d[i] = b'0' + (v % 10) as u8; v /= 10; }
    while i < 20 { if *n < 63 { buf[*n] = d[i]; *n += 1; } i += 1; }
}

/// The syscall dispatcher: easyos number -> Linux mechanism. `u64::MAX` means
/// "unsupported in base-linux", which every typed wrapper already maps to
/// None/error — an explicit boundary, never a silent wrong answer.
pub unsafe fn dispatch(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    use crate::sys as S;
    let _ = e;
    // ---- ABI v2 core syscalls (1..25) ----
    match n {
        crate::sys::LOG => return op(L::LOG, a, b, c, d, e),
        crate::sys::EXIT => return op(L::EXIT, a, b, c, d, e),
        crate::sys::YIELD => return op(L::YIELD, a, b, c, d, e),
        crate::sys::SLEEP => return op(L::SLEEP, a, b, c, d, e),
        crate::sys::SEND => return op(L::SEND, a, b, c, d, e),
        crate::sys::CALL => return op(L::CALL, a, b, c, d, e),
        crate::sys::REPLY => return op(L::REPLY, a, b, c, d, e),
        crate::sys::REPLY_RECV => return op(L::REPLY_RECV, a, b, c, d, e),
        crate::sys::SENDV => return op(L::SENDV, a, b, c, d, e),
        crate::sys::RECVV => return op(L::RECVV, a, b, c, d, e),
        crate::sys::RECVV_NB => return op(L::RECVV_NB, a, b, c, d, e),
        crate::sys::CALL_TIMEOUT => return op(L::CALL_TIMEOUT, a, b, c, d, e),
        crate::sys::CALL_STATUS => return op(L::CALL_STATUS, a, b, c, d, e),
        crate::sys::NOTIFY => return op(L::NOTIFY, a, b, c, d, e),
        crate::sys::WAIT_NOTIFY => return op(L::WAIT_NOTIFY, a, b, c, d, e),
        crate::sys::NOTIFY_TRY => return op(L::NOTIFY_TRY, a, b, c, d, e),
        crate::sys::SELF => return op(L::SELF, a, b, c, d, e),
        crate::sys::CONSOLE_PUT => return op(L::CONSOLE_PUT, a, b, c, d, e),
        crate::sys::WAIT => return op(L::WAIT, a, b, c, d, e),
        crate::sys::SEND_CAPS => return op(L::SEND_CAPS, a, b, c, d, e),
        crate::sys::CALLV => return op(L::CALLV, a, b, c, d, e),
        crate::sys::INVOKE => return invoke(a, b, c, d, e),
        _ => return u64::MAX,
    }
}

/// Legacy op implementations (ABI v1 numbers), reached from the v2 core
/// syscalls and from `invoke` (the base-linux emulation of INVOKE methods).
unsafe fn op(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    let _ = e;
    match n {
        // ---- logging / console / process ----
        L::LOG => {
            // Emit the SAME line the kernel's SYS_LOG prints, so existing test
            // parsers (`rdi=(\d+)`) work unchanged against native runs.
            write_str(b"[mk]   syscall#1 log from task ");
            write_dec(sc1(SYS_GETTID, 0) as u64);
            write_str(b" (rdi=");
            write_dec(a);
            write_str(b")\n");
            0
        }
        L::CONSOLE_PUT => { let byte = [a as u8]; write_fd(1, byte.as_ptr(), 1); 0 }
        L::PUTS => {
            let p = a as *const u8;
            let mut i = 0usize;
            while i < 4096 && *p.add(i) != 0 { i += 1; }
            write_fd(1, p, i as u64);
            0
        }
        L::EXIT => { sc1(SYS_EXIT_GROUP, a); loop {} }
        L::YIELD => { sc1(SYS_SCHED_YIELD, 0); 0 }
        L::SLEEP => {
            // 1 tick == 1 ms in Linux mode (kernel HZ is runtime; documented).
            let ts = [a / 1000, (a % 1000) * 1_000_000];
            sc3(SYS_NANOSLEEP, ts.as_ptr() as u64, 0, 0);
            0
        }
        L::SELF => sc1(SYS_GETTID, 0) as u64,
        L::TICKS_RUN => mono_ns() / 1_000_000,

        // ---- A3/A5: spawn a separate easyos ELF as a Linux process ----
        // SPAWN_SUSPEND keeps the child blocked until TASK_START (the init model):
        // parent grants caps into it (CAP_COPY*) then releases it.
        L::SPAWN_SUSPEND => {
            let img = core::slice::from_raw_parts(a as *const u8, b as usize);
            spawn_suspended(img).unwrap_or(u64::MAX)
        }
        L::SPAWN => {
            let img = core::slice::from_raw_parts(a as *const u8, b as usize);
            match spawn_suspended(img) {
                Some(pid) => { release_child(pid); pid }
                None => u64::MAX,
            }
        }
        // TASK_START(pid): release a suspended child. Returns 1 (was suspended).
        L::TASK_START => if release_child(a) { 1 } else { 0 },
        L::WAIT => wait_child(a as isize) as u64,
        // TASK_ALIVE(pid) -> 1 if alive else 0 (kill(pid,0) == 0 iff the proc exists
        // and is signalable). TASK_STATE -> 1 (alive) / 3 (dead). This is what a
        // session server's reap_dead() uses to drop dead clients — without it every
        // freshly opened session is wrongly reaped before it is ever served.
        L::TASK_ALIVE => unsafe { if child_alive(a as i64) { 1 } else { 0 } },
        // raw state: alive=>1 (runnable), not alive=>3 (dead). (Faulted=4 needs a
        // kernel fault channel base-linux lacks; resilience stays microkernel-only.)
        L::TASK_STATE => unsafe {
            if child_alive(a as i64) { 1 }
            else { if sup_is_supervised(a as i64) { 4 } else { 3 } }
        },
        L::TASK_KILL => { unsafe { sup_clear(a as i64); let _ = sc6(SYS_KILL, a, 9 /*SIGKILL*/, 0, 0, 0, 0); } 1 }

        // ---- seL4 object model: every object is retyped from untyped ----
        // UNTYPED_CREATE(pages) -> untyped capability slot (kind K_UNTYPED).
        L::UNTYPED_CREATE => {
            let len = a.max(1) * 4096;
            match obj_alloc_full(K_UNTYPED, 0, len, 0x1f, 0) {
                Some(s) => s as u64,
                None => u64::MAX,
            }
        }
        // UNTYPED_RETYPE(invoked on untyped cap `a`): rdi=byte offset, rsi=type
        // (0 Frame, 1 TCB, 2 SchedContext, 3 VSpace, 4 Endpoint, 5 Notification,
        // 6 Reply, 7 CNode, 8 SharedPage, 9 IrqHandler), rdx=frame size.
        // Returns the new capability slot (ALL rights, like the kernel).
        L::UNTYPED_RETYPE => {
            let count = if e == 0 { 1 } else { e };
            if c == 0 && count > 1 {
                // Batched Frame retype: find `count` contiguous free object slots.
                let cnt = count as usize;
                let mut start = usize::MAX;
                let mut run = 0usize;
                let mut i = 0usize;
                while i < MAX_OBJ {
                    if OBJ[i].kind == K_FREE { run += 1; if run == cnt { start = i + 1 - cnt; break; } }
                    else { run = 0; }
                    i += 1;
                }
                if start == usize::MAX { return u64::MAX; }
                for k in 0..cnt {
                    let slot = match v2::frame_create() { Some(s) => s, None => return u64::MAX };
                    OBJ[start + k] = Obj { kind: K_FRAME, a: slot as u64, len: 4096, rights: 0x1f, badge: 0 };
                }
                return start as u64;
            }
            let _ = (b, d);
            match c {
                0 => {
                    // Frame: a 4 KiB slice of the shared backing memfd.
                    let slot = match v2::frame_create() { Some(s) => s, None => return u64::MAX };
                    match obj_alloc_full(K_FRAME, slot as u64, 4096, 0x1f, 0) {
                        Some(s) => s as u64,
                        None => u64::MAX,
                    }
                }
                3 => {
                    let vs = match v2::vspace_create() { Some(v) => v, None => return u64::MAX };
                    match obj_alloc_full(K_VSPACE, vs as u64, 0, 0x1f, 0) {
                        Some(s) => s as u64,
                        None => u64::MAX,
                    }
                }
                4 => {
                    let mut sv = [0i32; 2];
                    // CLOEXEC: children must NOT inherit endpoint ends by fork; only
                    // the explicitly granted fd (SCM_RIGHTS) survives.
                    if sc6(SYS_SOCKETPAIR, AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv.as_mut_ptr() as u64, 0, 0) != 0 {
                        return u64::MAX;
                    }
                    // SO_PASSCRED (16) on both ends: receivers get SCM_CREDENTIALS
                    // automatically, which base-linux maps to the sender's badge
                    // (pid -> base-linux tid) for fault-endpoint messages.
                    { let one: u32 = 1;
                      sc6(SYS_SETSOCKOPT, sv[0] as u64, 1 /*SOL_SOCKET*/, 16, (&one) as *const u32 as u64, 4, 0);
                      sc6(SYS_SETSOCKOPT, sv[1] as u64, 1, 16, (&one) as *const u32 as u64, 4, 0); }
                    match obj_alloc_full(K_ENDPOINT, sv[0] as u64, sv[1] as u64, 0x1f, 0) {
                        Some(s) => s as u64,
                        None => { sc1(SYS_CLOSE, sv[0] as u64); sc1(SYS_CLOSE, sv[1] as u64); u64::MAX }
                    }
                }
                5 => {
                    let fd = sc3(SYS_EVENTFD2, 0, 0, 0);
                    if fd < 0 { return u64::MAX; }
                    match obj_alloc_full(K_NOTIF, fd as u64, 0, 0x1f, 0) {
                        Some(s) => s as u64,
                        None => { sc1(SYS_CLOSE, fd as u64); u64::MAX }
                    }
                }
                8 => {
                    let name = b"easy-page\0";
                    let fd = sc3(SYS_MEMFD_CREATE, name.as_ptr() as u64, 0, 0);
                    if fd < 0 { return u64::MAX; }
                    sc3(SYS_FTRUNCATE, fd as u64, 4096, 0);
                    match obj_alloc_full(K_PAGE, fd as u64, 4096, 0x1f, 0) {
                        Some(s) => s as u64,
                        None => { sc1(SYS_CLOSE, fd as u64); u64::MAX }
                    }
                }
                _ => u64::MAX,
            }
        }
        // CAP_M_COPY(src, target, rights, badge_override, dest_slot): seL4
        // CNode_Copy/CNode_Mint. target == 0 / self_tid() is a local mint at an
        // explicit destination slot; a held (suspended) child pid receives the
        // cap at the same explicit slot through SCM_RIGHTS.
        L::CAP_COPY => {
            let src = a as usize;
            let target = b;
            let rights = c as u8;
            let badge = d;
            let dest = e;
            let o = match obj_get(src as u64) { Some(o) => o, None => return u64::MAX };
            if held_find(target).is_some() {
                if grant_at(target, src, dest, rights, badge) { return if dest == u64::MAX { 0 } else { dest }; } else { return u64::MAX; }
            }
            // local mint (self / 0)
            let dest = if dest == 0 || dest == u64::MAX {
                match obj_alloc_full(o.kind, o.a, o.len, rights, badge) { Some(s) => s as u64, None => return u64::MAX }
            } else {
                let ds = dest as usize;
                if ds >= MAX_OBJ { return u64::MAX; }
                if OBJ[ds].kind != K_FREE {
                    // Idempotent re-grant of the same object at the same slot.
                    if OBJ[ds].kind == o.kind && OBJ[ds].a == o.a { dest } else { return u64::MAX; }
                } else {
                    OBJ[ds] = Obj { kind: o.kind, a: o.a, len: o.len, rights, badge };
                    dest
                }
            };
            dest
        }
        L::CAP_OBJID => obj_get(a).map(|o| o.a).unwrap_or(u64::MAX),
        L::CAP_DELETE => {
            // Destroy the object behind cap slot `a` (cap_delete emulation).
            let slot = a as usize;
            if slot >= MAX_OBJ || OBJ[slot].kind == K_FREE { return 0; }
            let kind = OBJ[slot].kind;
            match kind {
                K_FRAME => {
                    if let Some(o) = obj_get(slot as u64) { v2::frame_destroy(o.a as usize); }
                    obj_free(slot);
                }
                K_VSPACE => {
                    if let Some(o) = obj_get(slot as u64) { v2::vspace_destroy(o.a as usize); }
                    obj_free(slot);
                }
                _ => { obj_free(slot); }
            }
            1
        }
        L::SAVE_CALLER => {
            // seL4 TCB_SaveCaller: save the pending reply binding (the task whose
            // fault-endpoint message was just received) as a Reply capability.
            if unsafe { v2::V2_ACTIVE } {
                let tid = unsafe { v2::save_fault_caller() };
                if tid == 0 { u64::MAX } else {
                    match obj_alloc_full(K_REPLY, tid as u64, 0, 0x1f, 0) {
                        Some(s) => s as u64, None => u64::MAX,
                    }
                }
            } else { u64::MAX }
        }
        L::REPLY_CAP => {
            // seL4 CNode_Invoke on a Reply object: resume the saved task.
            let slot = a as usize;
            if slot >= MAX_OBJ || OBJ[slot].kind != K_REPLY { return u64::MAX; }
            let tid = OBJ[slot].a as usize;
            obj_free(slot);
            if unsafe { v2::resume_tid(tid) } { 0 } else { u64::MAX }
        }
        L::CAP_LAST => {
            // The object slot that received a capability with the last RECV/RECVV,
            // or -1 if none. Set by recv_capture() when an SCM_RIGHTS fd arrived.
            unsafe { LAST_CAP_SLOT as u64 }
        }
        // CAP_FIND(tag, id, nth): the nth object slot of `tag` whose objid == id
        // (id == u64::MAX = any), in slot order. This is what find_cap_nth uses.
        L::CAP_FIND => {
            let tag = a; let want_id = b; let nth = c as usize;
            let okind = match tag { 0 => K_ENDPOINT, 1 => K_PAGE, 3 => K_REGION, 4 => K_NOTIF, 5 => K_FREE, _ => K_FREE };
            let mut seen = 0usize;
            unsafe {
                let mut s = 0usize;
                while s < MAX_OBJ {
                    if OBJ[s].kind != K_FREE && OBJ[s].kind == okind {
                        let oid = match OBJ[s].kind {
                            K_ENDPOINT | K_NOTIF => OBJ[s].a,
                            _ => s as u64, // pages/regions: objid is the slot
                        };
                        let id_ok = want_id == u64::MAX || want_id == oid;
                        if id_ok {
                            if seen == nth { return s as u64; }
                            seen += 1;
                        }
                    }
                    s += 1;
                }
            }
            u64::MAX
        }
        L::CAP_COUNT => unsafe {
            let mut n = 0u64;
            let mut i = 0usize;
            while i < MAX_OBJ { if OBJ[i].kind != K_FREE { n += 1; } i += 1; }
            n
        },

        L::SHARED_MAP => {
            let o = match obj_get(a) { Some(o) => o, None => return u64::MAX };
            if o.kind != K_PAGE { return u64::MAX; }
            let va = sc6(SYS_MMAP, 0, o.len, PROT_RW, MAP_SHARED, o.a, 0);
            if va < 0 { u64::MAX } else { va as u64 }
        }
        L::SHARED_PHYS => obj_get(a).map(|o| o.a).unwrap_or(0),

        // PLATFORM_DEVICE(slot)/DEVICE_MAP: base-linux fakes ONE virtio-mmio block
        // device (slot 2) so the REAL bootinit_rs's find_dev(2) succeeds and it
        // bootstraps the block driver from the archive. The device page carries the
        // virtio magic + DeviceID=2; the actual block driver (hostblk) is host-file
        // backed and never reads this page.
        L::PLATFORM_DEVICE => {
            if a == 2 { 2 } else { u64::MAX }
        }
        L::DEVICE_MAP => {
            if a != 2 { return u64::MAX; }
            // One zeroed page we can write the virtio header into; return its VA.
            static mut MMIO: [u8; 4096] = [0u8; 4096];
            let base = (&raw mut MMIO) as u64;
            // SAFETY: single static, written once; layout: [Magic 0..4][Ver 4][DevID 8].
            unsafe {
                let p = base as *mut u32;
                core::ptr::write_volatile(p, 0x7472_6976);        // MagicValue
                core::ptr::write_volatile(p.add(1), 2);           // Version = 2 (modern)
                core::ptr::write_volatile(p.add(2), 2);           // DeviceID = 2 (block)
            }
            base
        }
        L::REGION_CREATE => {
            // A SharedRegion is backed by a memfd so it can be passed to a child and
            // re-mapped there (anonymous mmap cannot cross processes). `a` = pages.
            if a == 0 { return u64::MAX; }
            let len = a * 4096;
            let fd = sc3(SYS_MEMFD_CREATE, b"easy-region\0".as_ptr() as u64, 0, 0);
            if fd < 0 { return u64::MAX; }
            let fd = fd as u64;
            if sc3(SYS_FTRUNCATE, fd, len, 0) < 0 { sc1(SYS_CLOSE, fd); return u64::MAX; }
            match obj_alloc(K_REGION, fd, len) {
                Some(s) => s as u64,
                None => { sc1(SYS_CLOSE, fd); u64::MAX }
            }
        }
        L::REGION_MAP => {
            // mmap the region's memfd into THIS process. Accept both region- and
            // page-backed objects (a received memfd buffer may be adopted as either).
            let o = match obj_get(a) { Some(o) => o, None => { dbg(6, a, 777); return u64::MAX; } };
            if o.kind != K_REGION && o.kind != K_PAGE { dbg(6, a, o.kind); return u64::MAX; }
            let va = sc6(SYS_MMAP, 0, o.len, PROT_RW, MAP_SHARED, o.a, 0);
            if va < 0 { u64::MAX } else { va as u64 }
        }
        L::REGION_PHYS => obj_get(a).map(|o| o.a).unwrap_or(0),
        L::REGION_PAGES => obj_get(a).map(|o| o.len / 4096).unwrap_or(0),
        L::REGION_FRAME => 0, // no physical addresses in base-linux (no DMA)

        // ---- IPC: one SEQPACKET message per send/recv. The endpoint id passed by
        //      the typed API is `cap_objid` = the kept fd, so use it directly. ----
        L::SEND => { write_fd(a, (&b as *const u64) as *const u8, 8); 0 }
        L::SENDV => {
            let cnt = c.min(MSG_WORDS as u64);
            write_fd(a, b as *const u8, cnt * 8); 0
        }
        // SEND_CAPS(ep, word, cap_slots_ptr, count): send the word plus, for each
        // cap slot, its fd via SCM_RIGHTS (capability transfer — the fs session
        // OPEN handshake and shared-buffer RPC rely on this). We transfer the first
        // cap (the real protocol sends one); the word rides in the payload.
        L::SEND_CAPS => {
            let word = b;
            let slots_ptr = c as *const u64;
            let count = d as usize;
            // Transfer the first cap slot's object fd (if any) with the message.
            let mut xfd: i64 = -1;
            if count > 0 {
                let s = *slots_ptr as usize;
                if let Some(o) = obj_get(s as u64) {
                    // Endpoints are socketpairs: hand over the PEER end so the
                    // receiver reads what we write (a socket never reads its own writes).
                    xfd = if o.kind == K_ENDPOINT && o.len != 0 { o.len as i64 } else { o.a as i64 };
                }
            }
            let mut wbuf = [word];
            let r = sendmsg_fd(a, xfd, wbuf.as_mut_ptr() as *const u8, 8);
            if r == 8 { 0 } else { u64::MAX }
        }
        L::RECV => {
            let mut w = [0u64; 1];
            let mut got: i64 = -1;
            let r = recvmsg_fd(a, w.as_mut_ptr() as *mut u8, 8, &mut got, false);
            if r == 8 {
                LAST_RECV_FD = a;
                LAST_CAP_SLOT = adopt_recv_fd(got);
                w[0]
            } else { u64::MAX }
        }
        L::RECVV | L::RECVV_NB => {
            let dontwait = n == L::RECVV_NB;
            let max = c.min(MSG_WORDS as u64);
            // seL4 fault-endpoint delivery: if a v2 guest task of this handler
            // is parked with a fault / delegated syscall, enqueue its one-shot
            // Call message on the handler-side endpoint fd and remember its tid
            // as the message badge.
            let mut fault_badge = 0u64;
            let mut got: i64 = -1;
            let mut r: i64;
            let fault_ep = unsafe { v2::V2_ACTIVE && v2::has_fault_waiter(a) };
            if fault_ep {
                // This endpoint is a v2 task's fault endpoint: traps/faults are
                // delivered from the handler side (synthesize_faults) rather than
                // sent by a peer, so poll for one instead of blocking on recvmsg.
                loop {
                    unsafe { v2::synthesize_faults(a, (&mut fault_badge) as *mut u64); }
                    if fault_badge != 0 { break; }
                    if poll_readable(a, 0) { break; }
                    if dontwait { break; }
                    if !unsafe { v2::has_fault_waiter(a) } { break; }
                    unsafe { core::arch::asm!("pause", options(nomem, nostack)); }
                }
                r = if fault_badge != 0 || poll_readable(a, 0) {
                    recvmsg_fd(a, b as *mut u8, (max * 8) as usize, &mut got, true)
                } else { 0 };
            } else {
                r = recvmsg_fd(a, b as *mut u8, (max * 8) as usize, &mut got, dontwait);
            }
            if r <= 0 {
                0
            } else {
                LAST_RECV_FD = a;
                // Only multi-word (session) receives become the reply target: a
                // server may do a nested single-word recv (e.g. blk driver inside
                // the fs handler) which must not steal the session call reply.
                if max > 1 { PENDING_REPLY = a; }
                LAST_CAP_SLOT = adopt_recv_fd(got);
                // Badge: a synthesized fault-endpoint message carries the
                // faulting tid; otherwise map the sender pid (SCM_CREDENTIALS)
                // to a v2 task id, else 0.
                let badge = if fault_badge != 0 { fault_badge }
                            else if v2::V2_ACTIVE { v2::tid_for_pid(LAST_CRED_PID) } else { 0 };
                if unsafe { v2::V2_ACTIVE } {
                    unsafe { v2::note_recv_fault(fault_badge != 0); }
                }
                if d != 0 { unsafe { core::ptr::write_volatile(d as *mut u64, badge); } }
                (r as u64) / 8
            }
        }

        // ---- Session RPC. init grants the client and server the two ends of ONE
        //      SOCK_SEQPACKET pair for a named session ("echo"), so the channel is
        //      full-duplex: the client writes its end, the server reads/serves and
        //      `reply()`s back on the end it received from; the client reads its
        //      end. We therefore read the reply from the SAME fd we sent on (the
        //      `reply_fd` argument is accepted for API parity with the kernel's
        //      separate reply endpoint, but the duplex socketpair makes send/recv
        //      symmetric). ----
        L::REPLY_RECV => {
            // seL4 ReplyRecv: reply to the last Call (word in c) then receive the
            // next request/event on ep (a). Returns the first word received.
            {
                let fd = if PENDING_REPLY != 0 { PENDING_REPLY } else { LAST_RECV_FD };
                if fd != 0 { let _ = write_fd(fd, (&c as *const u64) as *const u8, 8); }
            }
            if unsafe { v2::V2_ACTIVE } { let mut b = 0u64; unsafe { v2::synthesize_faults(a, (&mut b) as *mut u64); } }
            let mut w = [0u64; 1];
            let mut got: i64 = -1;
            let r = recvmsg_fd(a, w.as_mut_ptr() as *mut u8, 8, &mut got, false);
            if r < 8 { return u64::MAX; }
            LAST_RECV_FD = a;
            PENDING_REPLY = a;
            LAST_CAP_SLOT = adopt_recv_fd(got);
            w[0]
        }
        L::CALL | L::CALL_TIMEOUT => {
            let send_fd = a;
            let _ = b; // reply_ep: same duplex channel
            // d = deadline ticks (only CALL_TIMEOUT passes it; plain CALL passes 0).
            let deadline_ticks = d;
            LAST_CALL_STATUS = 0;
            if write_fd(send_fd, (&c as *const u64) as *const u8, 8) != 8 {
                LAST_CALL_STATUS = 1; // peer died
                return u64::MAX;
            }
            // CALL_TIMEOUT with a positive deadline: poll first so a wedged/absent
            // server yields CALL_TIMEOUT(2), not an eternal block.
            if deadline_ticks > 0 {
                // 1 tick == 1 ms in base-linux.
                if !poll_readable(send_fd, deadline_ticks as i64) {
                    LAST_CALL_STATUS = 2; // CALL_TIMEOUT
                    return u64::MAX;
                }
            }
            let mut w = [0u64; 1];
            let r = read_fd(send_fd, w.as_mut_ptr() as *mut u8, 8);
            if r == 8 {
                w[0]
            } else {
                LAST_CALL_STATUS = 1; // peer died (EOF)
                u64::MAX
            }
        }
        // CALLV(desc): multi-word request/reply. desc is a CallDescRaw pointer
        // {send_ep, reply_ep, in_words, in_nwords, ..., out_words, out_nwords, ...}.
        // Write in_words on send_ep, then read up to out_nwords reply words.
        L::CALLV => {
            #[repr(C)]
            struct Desc { send_ep: u64, reply_ep: u64, in_words: u64, in_nwords: u64,
                          in_caps: u64, in_ncaps: u64, out_words: u64, out_nwords: u64,
                          out_caps: u64, out_ncaps: u64 }
            let d = &*(a as *const Desc);
            let send_fd = d.send_ep;
            let _ = d.reply_ep;
            LAST_CALL_STATUS = 0;
            let nbytes = d.in_nwords * 8;
            // Transfer the FIRST input cap (the fs dataspace buffer) with the call,
            // via SCM_RIGHTS — this is what makes call_buffer/SOP_READ/WRITE work: the
            // server receives the shared buffer as a capability it maps.
            let mut xfd: i64 = -1;
            if d.in_ncaps > 0 && d.in_caps != 0 {
                let cs = *(d.in_caps as *const u64) as usize;
                match obj_get(cs as u64) { Some(o) => { xfd = o.a as i64; }, None => { } }
            }
            let r2 = sendmsg_fd(send_fd, xfd, d.in_words as *const u8, nbytes as usize);
            if r2 != nbytes as i64 {
                LAST_CALL_STATUS = 1;
                return u64::MAX;
            }
            let max = d.out_nwords * 8;
            let mut got: i64 = -1;
            let r = recvmsg_fd(send_fd, d.out_words as *mut u8, max as usize, &mut got, false);
            if got >= 0 {
                if d.out_ncaps > 0 && d.out_caps != 0 {
                    let slot = adopt_recv_fd(got);
                    *(d.out_caps as *mut u64) = if slot >= 0 { slot as u64 } else { 0 };
                } else {
                    sc1(SYS_CLOSE, got as u64);
                }
            }
            if r < 0 {
                LAST_CALL_STATUS = 1;
                0
            } else {
                (r as u64) / 8
            }
        }
        L::CALL_STATUS => LAST_CALL_STATUS as u64,
        L::REPLY => {
            // seL4: a Reply to a fault-endpoint message resumes the parked task
            // (the one-shot reply capability installed with the fault Call).
            if unsafe { v2::V2_ACTIVE && v2::reply_and_resume() } { return 0; }
            // Reply to the session caller. Prefer the fd of the last MULTI-WORD
            // receive (the session call); intervening block-driver single-word recvs
            // must not redirect it. Fall back to LAST_RECV_FD for single-word calls.
            let fd = if PENDING_REPLY != 0 { PENDING_REPLY } else { LAST_RECV_FD };
            if fd != 0 && write_fd(fd, (&a as *const u64) as *const u8, 8) == 8 { 0 } else { u64::MAX }
        }

        // ---- notifications: eventfd ----
        L::NOTIFY | L::NOTIFY_TRY => {
            if n == L::NOTIFY_TRY && unsafe { v2::V2_ACTIVE } { return v2::notify_try(); }
            let o = match obj_get(a) { Some(o) => o, None => return u64::MAX };
            if o.kind != K_NOTIF { return u64::MAX; }
            unsafe { if sup_pending_fault() { return 1; } }
            let v = [1u64];
            write_fd(o.a, v.as_ptr() as *const u8, 8); 0
        }
        L::WAIT_NOTIFY => {
            if unsafe { v2::V2_ACTIVE } { return v2::wait_notify(); }
            let o = match obj_get(a) { Some(o) => o, None => return 0 };
            if o.kind != K_NOTIF { return 0; }
            let mut v = [0u64; 1];
            let r = read_fd(o.a, v.as_mut_ptr() as *mut u8, 8);
            if r == 8 { v[0] } else { 0 }
        }
        L::MSG_BADGE => 0, // base-linux has no kernel IPC badges; unbadged label
        L::IRQ_BIND => 0, // no real IRQs in base-linux (host services arrive in A3)

        L::SET_SUPERVISOR => { unsafe { sup_add(a as i64, b); } 0 }
        _ => u64::MAX, // unsupported in base-linux: explicit, never silent
    }
}

/// base-linux emulation of ABI v2 `INVOKE`: decode the method and call the
/// same legacy op the microkernel uses. Methods that are kernel-only
/// (Vcpu, TCB configure, ...) return u64::MAX, as the old dispatcher did.
unsafe fn invoke(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    use crate::sys as S;
    use crate::sys::m as M;
    let raw_slot = a0 & 0xffff_ffff;
    let method = (a0 >> 32) as u32;
    if raw_slot == 0xffff_ffff {
        return match method {
            M::CAP_FIND => op(L::CAP_FIND, a1, a2, a3, 0, 0),
            M::CAP_LAST => op(L::CAP_LAST, 0, 0, 0, 0, 0),
            M::CAP_COUNT => op(L::CAP_COUNT, 0, 0, 0, 0, 0),
            M::OBJ_MSR => op(L::MSR, a1, a2, a3, 0, 0),
            M::UNTYPED_CREATE => op(L::UNTYPED_CREATE, a1, 0, 0, 0, 0),
            M::REGION_CREATE => op(L::REGION_CREATE, a1, a2, a3, 0, 0),
            M::DEVICE_PLATFORM => op(L::PLATFORM_DEVICE, a1, 0, 0, 0, 0),
            // seL4 IRQControl_Get: base-linux has no real guest IRQs; no handler.
            M::IRQ_GET => u64::MAX,
            M::VCPU_CREATE => u64::MAX,
            M::TCB_THREAD_CREATE => u64::MAX,
            M::TCB_THREAD_PARK => u64::MAX,
            M::TCB_THREAD_UNPARK => u64::MAX,
            M::TCB_SPAWN => op(L::SPAWN, a1, a2, 0, 0, 0),
            M::TCB_SAVE_CALLER => op(L::SAVE_CALLER, 0, 0, 0, 0, 0),
            M::TCB_TASK_CREATE => u64::MAX,
            M::TCB_SPAWN_SUSPEND => op(L::SPAWN_SUSPEND, a1, a2, 0, 0, 0),
            M::TCB_TASK_START => if v2::V2_ACTIVE { if v2::start_task(a1 as usize) { 1 } else { 0 } } else { op(L::TASK_START, a1, 0, 0, 0, 0) },
            M::TCB_TASK_ALIVE => if v2::V2_ACTIVE { if v2::task_state(a1 as usize) != 3 && v2::task_state(a1 as usize) != 0 { 1 } else { 0 } } else { op(L::TASK_ALIVE, a1, 0, 0, 0, 0) },
            M::TCB_TASK_STATE => if v2::V2_ACTIVE { v2::task_state(a1 as usize) as u64 } else { op(L::TASK_STATE, a1, 0, 0, 0, 0) },
            M::TCB_TASK_KILL => if v2::V2_ACTIVE { if v2::task_kill(a1 as usize) { 1 } else { u64::MAX } } else { op(L::TASK_KILL, a1, 0, 0, 0, 0) },
            M::TCB_TASK_RESUME => op(L::TASK_RESUME, a1, 0, 0, 0, 0),
            // seL4 fault endpoint: for a v2 task recorded as its mailbox fd pair
            // (fault messages are sent on the endpoint's peer fd); v1 tasks keep
            // the notification-supervision accounting.
            M::TCB_SET_FAULT_ENDPOINT => {
                let tid = a1 as usize;
                if v2::is_v2_task(tid) {
                    if a2 == u64::MAX || a2 == 0 {
                        if v2::tcb_set_fault_endpoint(tid, 0, 0) { 0 } else { u64::MAX }
                    } else {
                        let ep = match obj_get(a2) { Some(o) if o.kind == K_ENDPOINT => o, _ => return u64::MAX };
                        if v2::tcb_set_fault_endpoint(tid, ep.a, ep.len) { 0 } else { u64::MAX }
                    }
                } else {
                    op(L::SET_SUPERVISOR, a1, a2, 0, 0, 0)
                }
            }
            M::TCB_SET_TIMEOUT_ENDPOINT => 0,
            M::TCB_FAULT_INFO => {
                let tid = a1 as usize;
                match v2::fault_info(tid) {
                    Some((addr, rip, err)) => {
                        let out = a2 as *mut u64;
                        if out.is_null() { return u64::MAX; }
                        *out.add(0) = addr; *out.add(1) = rip; *out.add(2) = err;
                        1
                    }
                    None => u64::MAX,
                }
            }
            M::TCB_MAP_INTO => u64::MAX,
            M::TCB_CREATE => {
                // a1 is a VSpace capability slot; resolve it to its vspace id.
                let vspace = match obj_get(a1) { Some(o) if o.kind == K_VSPACE => o.a as usize, _ => return u64::MAX };
                match v2::tcb_create(vspace, a2, a3, a4) { Some(t) => t as u64, None => u64::MAX }
            }
            M::TCB_SET_DELEGATE => if v2::tcb_set_delegate(a1 as usize, a2 != 0) { 0 } else { u64::MAX },
            M::TCB_SET_TLS => if v2::tcb_set_tls(a1 as usize, a2) { 0 } else { u64::MAX },
            M::TCB_RESUME => if v2::resume_task(a1 as usize) { 1 } else { 0 },
            M::TCB_READ_REGS => {
                // (tid, out ptr, count <= TRAP_WORDS) -> n words copied or u64::MAX
                let tid = a1 as usize;
                let n = (a3 as usize).min(22);
                let out = a2 as *mut u64;
                if n == 0 { return 0; }
                if out.is_null() { return u64::MAX; }
                if v2::tcb_read_regs(tid, out, n) { n as u64 } else { u64::MAX }
            }
            M::TCB_WRITE_REGS => {
                // (tid, in ptr, count <= TRAP_WORDS) -> n words written or u64::MAX
                let tid = a1 as usize;
                let n = (a3 as usize).min(22);
                let inp = a2 as *const u64;
                if n == 0 { return 0; }
                if inp.is_null() { return u64::MAX; }
                if v2::tcb_write_regs(tid, inp, n) { n as u64 } else { u64::MAX }
            }
            M::TCB_SET_SPACE => {
                let vspace = match obj_get(a2) { Some(o) if o.kind == K_VSPACE => o.a as usize, _ => return u64::MAX };
                if v2::tcb_set_space(a1 as usize, vspace) { 0 } else { u64::MAX }
            }
            M::TCB_GET_TLS => v2::tcb_get_tls(a1 as usize).unwrap_or(u64::MAX),
            M::TCB_SET_PRIORITY => op(L::SET_PRIORITY, a1, a2, 0, 0, 0),
            M::TCB_SET_SCHED_CONTEXT => u64::MAX,
            M::TCB_TICKS_RUN => op(L::TICKS_RUN, a1, 0, 0, 0, 0),
            M::TCB_DISABLE_FPU => u64::MAX,
            _ => u64::MAX,
        };
    }
    let slot = raw_slot;
    // Generic capability methods are accepted on any slot (seL4 CNode_*).
    match method {
        M::CAP_COPY => return op(L::CAP_COPY, slot, a1, a2, a3, a4),
        M::CAP_DERIVE => return u64::MAX,
        M::CAP_REVOKE => return u64::MAX,
        M::CAP_OBJID => return op(L::CAP_OBJID, slot, a1, a2, a3, 0),
        M::CAP_DELETE => return op(L::CAP_DELETE, slot, a1, a2, a3, 0),
        M::CAP_M_REPLY => return op(L::REPLY_CAP, slot, a1, a2, a3, 0),
        M::CAP_MUTATE => {
            // CAP_MUTATE(slot, new rights, new badge or u64::MAX): narrow only.
            let s = slot as usize;
            if s >= MAX_OBJ || OBJ[s].kind == K_FREE { return u64::MAX; }
            let nr = (a1 as u8) & OBJ[s].rights;
            let nb = if a2 == u64::MAX { OBJ[s].badge } else { a2 };
            OBJ[s].rights = nr;
            OBJ[s].badge = nb;
            return 0;
        }
        M::CAP_KIND => {
            // seL4 DebugCapIdentify-style kind tag (mirrors the kernel's list:
            // 1 endpoint, 2 notification, 3 frame, 6 vspace, 7 untyped,
            // 10 device, 11 shared page, 15 shared region).
            let k = match obj_get(slot).map(|o| o.kind).unwrap_or(K_FREE) {
                K_ENDPOINT => 1, K_NOTIF => 2, K_FRAME => 3, K_VSPACE => 6,
                K_UNTYPED => 7, K_PAGE => 11, K_REGION => 15, _ => 0,
            };
            return k;
        }
        _ => {}
    }
    // Object-kind methods: base-linux tracks kinds in the OBJ table, so dispatch
    // on the object behind the slot (mirrors the microkernel's cap-kind check).
    let kind = obj_get(slot).map(|o| o.kind).unwrap_or(0);
    match (kind, method) {
        (K_UNTYPED, M::UNTYPED_RETYPE) => op(L::UNTYPED_RETYPE, slot, a1, a2, a3, a4),
        (K_REGION, M::REGION_MAP) => op(L::REGION_MAP, slot, a1, a2, a3, 0),
        (K_REGION, M::REGION_PHYS) => op(L::REGION_PHYS, slot, a1, a2, a3, 0),
        (K_REGION, M::REGION_FRAME) => op(L::REGION_FRAME, slot, a1, a2, a3, 0),
        (K_REGION, M::REGION_PAGES) => op(L::REGION_PAGES, slot, a1, a2, a3, 0),
        (K_PAGE, M::PAGE_MAP) => op(L::SHARED_MAP, slot, a1, a2, a3, 0),
        (K_PAGE, M::PAGE_PHYS) => op(L::SHARED_PHYS, slot, a1, a2, a3, 0),
        (K_FRAME, M::FRAME_MAP) => match obj_get(slot as u64) {
            Some(o) => v2::frame_view(o.a as usize), None => u64::MAX,
        },
        (K_FRAME, M::FRAME_UNMAP) => 0,
        (K_VSPACE, M::VSPACE_MAP) => {
            let vs = match obj_get(slot as u64) { Some(o) => o.a as usize, None => return u64::MAX };
            let fr = match obj_get(a1) { Some(o) if o.kind == K_FRAME => o.a as usize, _ => return u64::MAX };
            if v2::vspace_map(vs, fr, a2, a3 as u8) { 0 } else { u64::MAX }
        }
        (K_VSPACE, M::VSPACE_UNMAP) => {
            let vs = match obj_get(slot as u64) { Some(o) => o.a as usize, None => return 0 };
            if v2::vspace_unmap(vs, a1) { 1 } else { 0 }
        }
        (K_VSPACE, M::VSPACE_PROTECT) => {
            let vs = match obj_get(slot as u64) { Some(o) => o.a as usize, None => return 0 };
            if v2::vspace_protect(vs, a1, a2 as u8) { 1 } else { 0 }
        }
        (K_VSPACE, M::VSPACE_UNMAP_FRAME) => {
            let vs = match obj_get(slot as u64) { Some(o) => o.a as usize, None => return 0 };
            let fr = match obj_get(a1) { Some(o) if o.kind == K_FRAME => o.a as usize, _ => return 0 };
            v2::vspace_unmap_frame(vs, fr)
        }
        (K_VSPACE, M::VSPACE_MAP_RANGE) => {
            // a1 = ptr to u64 frame cap slots, a2 = start VA, a3 = rights, a4 = count.
            let vs = match obj_get(slot as u64) { Some(o) => o.a as usize, None => return u64::MAX };
            let count = a4 as usize;
            if count == 0 || count > 64 { return u64::MAX; }
            let ptr = a1 as *const u64;
            if ptr.is_null() { return u64::MAX; }
            let mut frames = [0u64; 64];
            for i in 0..count {
                let fs = unsafe { core::ptr::read_volatile(ptr.add(i)) };
                match obj_get(fs) { Some(o) if o.kind == K_FRAME => frames[i] = o.a, _ => return u64::MAX }
            }
            let mut n = 0u64;
            for i in 0..count {
                if !v2::vspace_map(vs, frames[i] as usize, a2 + (i as u64) * 4096, a3 as u8) { break; }
                n += 1;
            }
            if n == count as u64 { n } else { u64::MAX }
        }
        (K_VSPACE, M::VSPACE_UNMAP_RANGE) => {
            let vs = match obj_get(slot as u64) { Some(o) => o.a as usize, None => return u64::MAX };
            let count = a2;
            if count == 0 || count > 4096 { return u64::MAX; }
            let mut n = 0u64;
            for i in 0..count {
                if v2::vspace_unmap(vs, a1 + i * 4096) { n += 1; }
            }
            n
        }
        (K_VSPACE, M::VSPACE_PROTECT_RANGE) => {
            let vs = match obj_get(slot as u64) { Some(o) => o.a as usize, None => return u64::MAX };
            let count = a2;
            if count == 0 || count > 4096 { return u64::MAX; }
            let mut n = 0u64;
            for i in 0..count {
                if v2::vspace_protect(vs, a1 + i * 4096, a3 as u8) { n += 1; }
            }
            n
        }
        // Device caps are the fake virtio-mmio slot 2 (not in the OBJ table).
        (_, M::DEVICE_MAP) if slot == 2 => op(L::DEVICE_MAP, slot, a1, a2, a3, 0),
        _ => u64::MAX,
    }
}


// ============================================================================
// ABI v2 mechanism emulation (x86_64 base-linux)
// ============================================================================
//
// Implements the microkernel mechanism primitives that a no_std v2 server
// (linuxserver) uses, on top of plain Linux primitives:
//   * Frames are offsets into one shared backing memfd (256 MiB); the server
//     maps the whole backing once, so gread/gwrite of guest pages is just a
//     host memory access.
//   * VSpaces are per-guest-process mapping tables. Guest tasks are ordinary
//     Linux processes forked from the server; each one installs its VSpace
//     mappings with MAP_SHARED|MAP_FIXED on the inherited backing fd and runs
//     the guest ELF.
//   * Guest syscalls are trapped IN-PROCESS with Syscall User Dispatch
//     (PR_SET_SYSCALL_USER_DISPATCH) + a SIGSYS handler on an alternate stack.
//     No ptrace anywhere. The handler writes the guest registers into the
//     task's shared trap-frame page, parks the task on a futex, and the
//     server (different process) handles the syscall and wakes it.
//   * Guest page faults arrive as SIGSEGV; the handler parks the task on the
//     trap-frame page so the server can lazily populate the page and push
//     mapping commands back through a shared command buffer.
//
// Layout in the backing memfd (page granularity):
//   frame 0        : event counter page (futex word used to wake the server)
//   frames 1..=128 : shared command buffer (16384 entries x 32 bytes)
//   frames 129..   : Frame objects handed out by OBJ_CREATE(Frame)


/// Non-x86 base-linux fallback for the ABI v2 trap-monitor module: the
/// emulation is x86_64-only (SUD/SIGSYS trap monitor + shared command buffer).
/// On other arches the base-linux backend still provides the core process/
/// socket/fd model; the v2-only methods return their unsupported sentinel.
#[cfg(not(target_arch = "x86_64"))]
mod v2 {
    pub static mut V2_ACTIVE: bool = false;
    pub unsafe fn frame_view(_slot: usize) -> u64 { 0 }
    pub unsafe fn frame_create() -> Option<usize> { None }
    pub unsafe fn frame_destroy(_frame_slot: usize) {}
    pub unsafe fn vspace_create() -> Option<usize> { None }
    pub unsafe fn vspace_destroy(_vspace: usize) {}
    pub unsafe fn vspace_map(_vspace: usize, _frame: usize, _va: u64, _rights: u8) -> bool { false }
    pub unsafe fn vspace_unmap(_vspace: usize, _va: u64) -> bool { false }
    pub unsafe fn vspace_protect(_vspace: usize, _va: u64, _rights: u8) -> bool { false }
    pub unsafe fn vspace_unmap_frame(_vspace: usize, _frame: usize) -> u64 { 0 }
    pub unsafe fn tcb_create(_vspace: usize, _entry: u64, _stack_top: u64, _arg: u64) -> Option<usize> { None }
    pub unsafe fn tcb_set_fault_endpoint(_tid: usize, _send_fd: u64, _recv_fd: u64) -> bool { false }
    pub unsafe fn is_v2_task(_tid: usize) -> bool { false }
    pub unsafe fn fault_info(_tid: usize) -> Option<(u64, u64, u64)> { None }
    pub unsafe fn tcb_read_regs(_tid: usize, _out: *mut u64, _n: usize) -> bool { false }
    pub unsafe fn tcb_write_regs(_tid: usize, _inp: *const u64, _n: usize) -> bool { false }
    pub unsafe fn tid_for_pid(_pid: i32) -> u64 { 0 }
    pub unsafe fn note_recv_fault(_is_fault: bool) {}
    pub unsafe fn synthesize_faults(_recv_fd: u64, _out_badge: *mut u64) {}
    pub unsafe fn has_pending_fault(_recv_fd: u64) -> bool { false }
    pub unsafe fn has_fault_waiter(_recv_fd: u64) -> bool { false }
    pub unsafe fn reply_and_resume() -> bool { false }
    pub unsafe fn save_fault_caller() -> usize { 0 }
    pub unsafe fn resume_tid(_tid: usize) -> bool { false }
    pub unsafe fn tcb_set_delegate(_tid: usize, _on: bool) -> bool { false }
    pub unsafe fn tcb_set_tls(_tid: usize, _base: u64) -> bool { false }
    pub unsafe fn tcb_get_tls(_tid: usize) -> Option<u64> { None }
    pub unsafe fn tcb_set_space(_tid: usize, _vspace: usize) -> bool { false }
    pub unsafe fn task_state(_tid: usize) -> u8 { 0 }
    pub unsafe fn task_kill(_tid: usize) -> bool { false }
    pub unsafe fn start_task(_tid: usize) -> bool { false }
    pub unsafe fn resume_task(_tid: usize) -> bool { false }
    pub unsafe fn notify_try() -> u64 { 0 }
    pub unsafe fn wait_notify() -> u64 { 0 }
    pub unsafe fn set_blocked(_tid: usize, _blocked: bool) {}
}

#[cfg(target_arch = "x86_64")]
mod v2 {
    use core::sync::atomic::{AtomicU32, Ordering};

    const FRAME_SIZE: u64 = 4096;
    const BACKING_FRAMES: u64 = 65536; // 256 MiB
    // Frame 0 is the event counter; frames 1.. are per-task command buffers.
    // Every task needs its OWN buffer: all tasks share one backing memfd, and a
    // single shared scratch area let one task's queued CMD_MAP be applied to
    // another task's VSpace (repeated fork/exec corrupted mappings and
    // livelocked the guest).
    const CMD_CAP: usize = 4096;
    const CMD_STRIDE: u64 = (CMD_CAP as u64) * 32; // bytes per task
    const CMD_FRAMES: u64 = CMD_STRIDE / FRAME_SIZE; // 32 frames per task
    const CMD_FRAME_OFF: u64 = 1 * FRAME_SIZE;
    const RESERVED_FRAMES: u64 = 1 + (MAX_TASKS as u64) * CMD_FRAMES;

    // Fixed monitor addresses (outside the guest's ranges: guest images are at
    // >= 0x8000_0000 and libraries/mmap at >= 0x6000_0000_0000).
    const MON_EVENT_VA: u64 = 0x0000_0010_0000_0000;
    const MON_SCRATCH_VA: u64 = 0x0000_0010_0001_0000;
    const MON_ALT_VA: u64 = 0x0000_0010_0020_0000;
    const MON_ALT_SIZE: u64 = 0x10000;
    const MON_TF_VA: u64 = 0x0000_0010_0030_0000;

    // Trap-frame page word indices (must match the kernel's TrapFrame layout).
    const W_RAX: usize = 14;
    const W_RBX: usize = 13;
    const W_RCX: usize = 12;
    const W_RDX: usize = 11;
    const W_RSI: usize = 10;
    const W_RDI: usize = 9;
    const W_RBP: usize = 8;
    const W_R8: usize = 7;
    const W_R9: usize = 6;
    const W_R10: usize = 5;
    const W_R11: usize = 4;
    const W_R12: usize = 3;
    const W_R13: usize = 2;
    const W_R14: usize = 1;
    const W_R15: usize = 0;
    const W_RIP: usize = 17;
    const W_RFLAGS: usize = 19;
    const W_RSP: usize = 20;
    const W_EVENT: usize = 48;
    const W_FAULT_ADDR: usize = 49;
    const W_FAULT_ERR: usize = 50;
    const W_FAULT_PC: usize = 51;
    const W_STATE: usize = 52;   // 0 running, 1 parked, 2 resumed, 3 dead
    const W_CMDS: usize = 54;    // number of pending commands in scratch
    const W_RESTART: usize = 55; // 1 => jump to W_RIP/W_RSP on resume (exec)

    // sigcontext gregs indices (x86_64)
    const G_R8: usize = 0;
    const G_R9: usize = 1;
    const G_R10: usize = 2;
    const G_R11: usize = 3;
    const G_R12: usize = 4;
    const G_R13: usize = 5;
    const G_R14: usize = 6;
    const G_R15: usize = 7;
    const G_RDI: usize = 8;
    const G_RSI: usize = 9;
    const G_RBP: usize = 10;
    const G_RBX: usize = 11;
    const G_RDX: usize = 12;
    const G_RAX: usize = 13;
    const G_RCX: usize = 14;
    const G_RSP: usize = 15;
    const G_RIP: usize = 16;
    const G_EFL: usize = 17;
    const G_ERR: usize = 19;

    // Command ops in the shared scratch buffer.
    pub const CMD_MAP: u64 = 1;
    pub const CMD_UNMAP: u64 = 2;
    pub const CMD_PROTECT: u64 = 3;
    pub const CMD_SET_TLS: u64 = 4;

    pub const MAX_TASKS: usize = 64;
    const MAX_VSPACES: usize = 32;
    const MAX_VMAPS: usize = 32768;

    #[derive(Clone, Copy)]
    pub struct TaskEnt {
        pub used: bool,
        pub vspace: usize,
        pub tf_slot: usize,   // internal backing page holding this TCB's register context
        pub entry: u64,
        pub rsp: u64,
        pub tls: u64,
        pub delegate: bool,
        pub pid: i64,
        pub started: bool,
        pub fault_send: u64,  // peer fd of the fault endpoint (where fault msgs go)
        pub fault_recv: u64,  // handler-side fd the fault endpoint is read from
        pub fault_delivered: bool,
        pub regs_valid: bool, // register context seeded by TCB_WRITE_REGS
    }
    const EMPTY_TASK: TaskEnt = TaskEnt {
        used: false, vspace: 0, tf_slot: 0, entry: 0, rsp: 0, tls: 0,
        delegate: false, pid: 0, started: false,
        fault_send: 0, fault_recv: 0, fault_delivered: false, regs_valid: false,
    };
    // Task whose fault-endpoint message was just consumed; the next SYS_REPLY /
    // SYS_REPLY_RECV resumes it (the emulated one-shot reply capability). 0 = none.
    static mut FAULT_REPLY_TID: usize = 0;
    static mut LAST_RECV_FAULT: bool = false;
    static mut TASKS: [TaskEnt; MAX_TASKS] = [EMPTY_TASK; MAX_TASKS];
    static mut VSPACES: [bool; MAX_VSPACES] = [false; MAX_VSPACES];
    static mut VSPACE_NEXT: usize = 1;

    #[derive(Clone, Copy)]
    struct MapEnt { vspace: u16, used: bool, va: u64, frame: u32, rights: u8 }
    const EMPTY_MAP: MapEnt = MapEnt { vspace: 0, used: false, va: 0, frame: 0, rights: 0 };
    static mut VMAPS: [MapEnt; MAX_VMAPS] = [EMPTY_MAP; MAX_VMAPS];

    /// Tasks the server has blocked in a wait (e.g. wait4 with no exited child
    /// yet). They stay parked in the monitor (tf state 1) but must NOT count as
    /// "new trap to service", otherwise the server's wait_notify would return
    /// immediately forever (busy spin) while a parent waits for its child.
    static mut BLOCKED_MASK: u64 = 0;
    pub unsafe fn set_blocked(tid: usize, blocked: bool) {
        if tid == 0 || tid > 64 { return; }
        let bit = 1u64 << (tid - 1);
        if blocked { BLOCKED_MASK |= bit; } else { BLOCKED_MASK &= !bit; }
    }
    #[inline]
    unsafe fn is_blocked(tid: usize) -> bool {
        tid != 0 && tid <= 64 && (BLOCKED_MASK & (1u64 << (tid - 1))) != 0
    }

    static mut BACKING_FD: i64 = -1;
    static mut BACKING_BASE: u64 = 0;
    static mut FRAME_NEXT: u64 = RESERVED_FRAMES;
    pub static mut V2_ACTIVE: bool = false;
    static mut SELECTOR: u8 = 0;
    static mut MON_READY: bool = false;

    extern "C" {
        fn easy_enter_frame(frame: *const u64) -> !;
        fn easy_sigreturn_trampoline();
    }

    core::arch::global_asm!(
        ".global easy_sigreturn_trampoline",
        "easy_sigreturn_trampoline:",
        "mov rax, 15",
        "syscall",
        // Jump into a guest register frame WITHOUT touching the guest stack:
        // the first push on a COW fork child's stack page would take a #PF
        // inside the monitor, and the fault handler would overwrite the very
        // trap frame we are still reading.  Use the monitor stack for popfq
        // and a static slot in the monitor image for the jump target.
        ".global easy_enter_frame",
        "easy_enter_frame:",
        // rdi = pointer to TrapFrame words (GPRs at 0..15, rip@17, rflags@19, rsp@20)
        "mov rsi, rdi",
        "mov rax, [rsi + 17*8]",
        "mov [rip + easy_enter_target], rax",
        "push qword ptr [rsi + 19*8]",
        "popfq",
        "mov r15, [rsi + 0*8]",
        "mov r14, [rsi + 1*8]",
        "mov r13, [rsi + 2*8]",
        "mov r12, [rsi + 3*8]",
        "mov r11, [rsi + 4*8]",
        "mov r10, [rsi + 5*8]",
        "mov r9,  [rsi + 6*8]",
        "mov r8,  [rsi + 7*8]",
        "mov rbp, [rsi + 8*8]",
        "mov rdi, [rsi + 9*8]",
        "mov rdx, [rsi + 11*8]",
        "mov rcx, [rsi + 12*8]",
        "mov rbx, [rsi + 13*8]",
        "mov rax, [rsi + 14*8]",
        "mov rsp, [rsi + 20*8]",
        "mov rsi, [rsi + 10*8]",
        "jmp qword ptr [rip + easy_enter_target]",
        ".section .data",
        ".align 8",
        "easy_enter_target: .quad 0",
        ".section .text",
    );

    #[inline]
    unsafe fn sc6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
        let r: i64;
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => r,
            in("rdi") a, in("rsi") b, in("rdx") c,
            in("r10") d, in("r8") e, in("r9") f,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        r
    }
    #[inline] unsafe fn sc3(n: u64, a: u64, b: u64, c: u64) -> i64 { sc6(n, a, b, c, 0, 0, 0) }

    const SYS_MMAP: u64 = 9;
    const SYS_MPROTECT: u64 = 10;
    const SYS_MUNMAP: u64 = 11;
    const SYS_RT_SIGACTION: u64 = 13;
    const SYS_SIGALTSTACK: u64 = 131;
    const SYS_PRCTL: u64 = 157;
    const SYS_ARCH_PRCTL: u64 = 158;
    const SYS_FUTEX: u64 = 202;
    const SYS_WAIT4: u64 = 61;
    const SYS_KILL: u64 = 62;
    const SYS_GETPID: u64 = 39;

    const PROT_RWX: u64 = 7;
    const MAP_SHARED_FIXED: u64 = 0x01 | 0x10;
    const MAP_PRIVATE_ANON_FIXED: u64 = 0x02 | 0x20 | 0x10;

    unsafe fn backing_init() -> bool {
        if BACKING_BASE != 0 { return true; }
        let fd = sc3(319 /*memfd_create*/, b"easy-linux-v2\0".as_ptr() as u64, 0, 0);
        if fd < 0 { return false; }
        BACKING_FD = fd;
        if sc3(77 /*ftruncate*/, fd as u64, BACKING_FRAMES * FRAME_SIZE, 0) < 0 { return false; }
        // Fixed base at 64 TiB (below guest libs at 0x6000_0000_0000 and above
        // the monitor area at 64 GiB), so it never collides with MON_* VAs.
        let va = sc6(SYS_MMAP, 0x4000_0000_0000, BACKING_FRAMES * FRAME_SIZE, 3 /*RW*/,
                     0x01 | 0x10 /*MAP_SHARED|MAP_FIXED*/, fd as u64, 0);
        if va <= 0 { return false; }
        BACKING_BASE = va as u64;
        // Map the monitor's shared pages in the server too: event counter page
        // (futex wake target) and the command buffer (the child reads commands).
        sc6(SYS_MMAP, MON_EVENT_VA, FRAME_SIZE, PROT_RWX, MAP_SHARED_FIXED, fd as u64, 0);
        // The whole per-task command area is covered by the backing memfd
        // mapping at BACKING_BASE + CMD_FRAME_OFF, so the server needs no
        // separate mapping here.
        V2_ACTIVE = true;
        // Pin the server to CPU 0 so guest tasks (pinned to CPU 1 in child_enter)
        // run in parallel with the server: the spin-wait handshake then completes
        // without a context switch on either side.
        { let mask: u64 = 1 << 0; sc3(203, 0, 8, (&mask) as *const u64 as u64); }
        true
    }

    #[inline]
    pub unsafe fn frame_view(slot: usize) -> u64 {
        BACKING_BASE + (slot as u64) * FRAME_SIZE
    }

    pub unsafe fn frame_create() -> Option<usize> {
        if !backing_init() { return None; }
        let idx = FRAME_NEXT;
        if idx >= BACKING_FRAMES { return None; }
        FRAME_NEXT += 1;
        Some(idx as usize)
    }

    pub unsafe fn vspace_create() -> Option<usize> {
        if !backing_init() { return None; }
        let mut n = VSPACE_NEXT;
        let mut tries = 0;
        while tries < MAX_VSPACES {
            if n >= MAX_VSPACES { n = 1; }
            if !VSPACES[n] { VSPACES[n] = true; VSPACE_NEXT = if n + 1 >= MAX_VSPACES { 1 } else { n + 1 }; return Some(n); }
            n += 1;
            tries += 1;
        }
        None
    }

    pub unsafe fn vspace_destroy(vspace: usize) {
        if vspace > 0 && vspace < MAX_VSPACES { VSPACES[vspace] = false; }
        for i in 0..MAX_VMAPS { if VMAPS[i].used && VMAPS[i].vspace as usize == vspace { VMAPS[i].used = false; } }
    }

    pub unsafe fn frame_destroy(frame_slot: usize) {
        // Frames are never reused by the server's own pool in base-linux; just
        // clear any mapping entries referencing it.
        for i in 0..MAX_VMAPS {
            if VMAPS[i].used && VMAPS[i].frame as usize == frame_slot { VMAPS[i].used = false; }
        }
    }

    /// Find a started task owning `vspace`.
    unsafe fn live_task_for_vspace(vspace: usize) -> Option<usize> {
        for t in TASKS.iter() {
            if t.used && t.started && t.vspace == vspace { return Some(t.tf_slot); }
        }
        None
    }

    /// Append one mapping command to the shared command buffer for `tf_slot`.
    unsafe fn push_cmd(tf_slot: usize, op: u64, va: u64, a: u64, b: u64) {
        if tf_slot == 0 || BACKING_BASE == 0 { return; }
        let tf = frame_view(tf_slot) as *mut u64;
        let count = core::ptr::read_volatile(tf.add(W_CMDS)) as usize;
        if count >= CMD_CAP { return; }
        let idx = match TASKS.iter().position(|t| t.used && t.tf_slot == tf_slot) { Some(i) => i, None => return };
        let cmd = (BACKING_BASE + CMD_FRAME_OFF + (idx as u64) * CMD_STRIDE) as *mut u64;
        let o = count * 4;
        core::ptr::write_volatile(cmd.add(o), op);
        core::ptr::write_volatile(cmd.add(o + 1), va);
        core::ptr::write_volatile(cmd.add(o + 2), a);
        core::ptr::write_volatile(cmd.add(o + 3), b);
        core::ptr::write_volatile(tf.add(W_CMDS), (count + 1) as u64);
    }

    pub unsafe fn vspace_map(vspace: usize, frame: usize, va: u64, rights: u8) -> bool {
        let va = va & !0xfff;
        // Update the mapping table (replace an existing entry at the same VA).
        let mut slot = usize::MAX;
        for i in 0..MAX_VMAPS {
            if VMAPS[i].used && VMAPS[i].vspace as usize == vspace && VMAPS[i].va == va { slot = i; break; }
            if !VMAPS[i].used && slot == usize::MAX { slot = i; }
        }
        if slot == usize::MAX {
            // Table full: evict one stale entry belonging to a destroyed
            // vspace (their pages were unmapped when the task exited), else
            // fail.
            let mut ev = usize::MAX;
            for i in 0..MAX_VMAPS {
                if VMAPS[i].used && !VSPACES[VMAPS[i].vspace as usize] { ev = i; break; }
            }
            if ev == usize::MAX { return false; }
            VMAPS[ev].used = false;
            slot = ev;
        }
        VMAPS[slot] = MapEnt { vspace: vspace as u16, used: true, va, frame: frame as u32, rights };
        if let Some(tf) = live_task_for_vspace(vspace) {
            push_cmd(tf, CMD_MAP, va, frame as u64, rights as u64);
        }
        true
    }

    pub unsafe fn vspace_unmap(vspace: usize, va: u64) -> bool {
        let va = va & !0xfff;
        let mut found = false;
        for i in 0..MAX_VMAPS {
            if VMAPS[i].used && VMAPS[i].vspace as usize == vspace && VMAPS[i].va == va {
                VMAPS[i].used = false; found = true;
            }
        }
        if found {
            if let Some(tf) = live_task_for_vspace(vspace) { push_cmd(tf, CMD_UNMAP, va, 0, 0); }
        }
        found
    }

    pub unsafe fn vspace_protect(vspace: usize, va: u64, rights: u8) -> bool {
        let va = va & !0xfff;
        let mut found = false;
        for i in 0..MAX_VMAPS {
            if VMAPS[i].used && VMAPS[i].vspace as usize == vspace && VMAPS[i].va == va {
                VMAPS[i].rights = rights; found = true;
            }
        }
        if found {
            if let Some(tf) = live_task_for_vspace(vspace) { push_cmd(tf, CMD_PROTECT, va, rights as u64, 0); }
        }
        found
    }

    pub unsafe fn vspace_unmap_frame(vspace: usize, frame: usize) -> u64 {
        let mut n = 0u64;
        let mut vas: [u64; 32] = [0; 32];
        let mut k = 0;
        for i in 0..MAX_VMAPS {
            if VMAPS[i].used && VMAPS[i].vspace as usize == vspace && VMAPS[i].frame as usize == frame {
                let va = VMAPS[i].va;
                VMAPS[i].used = false; n += 1;
                if k < 32 { vas[k] = va; k += 1; }
            }
        }
        if let Some(tf) = live_task_for_vspace(vspace) {
            for i in 0..k { push_cmd(tf, CMD_UNMAP, vas[i], 0, 0); }
        }
        n
    }

    // ---- tasks ----
    pub unsafe fn tcb_create(vspace: usize, entry: u64, stack_top: u64, _arg: u64) -> Option<usize> {
        if vspace == 0 || vspace >= MAX_VSPACES || !VSPACES[vspace] { return None; }
        // Every TCB owns an internal register-context page (the seL4 register
        // model; TCB_READ_REGS / TCB_WRITE_REGS read and write it).
        let tf_slot = match frame_create() { Some(s) => s, None => return None };
        for i in 0..MAX_TASKS {
            if !TASKS[i].used {
                TASKS[i] = TaskEnt { used: true, vspace, tf_slot, entry, rsp: stack_top, tls: 0, delegate: false, pid: 0, started: false,
                                     fault_send: 0, fault_recv: 0, fault_delivered: false, regs_valid: false };
                // Initial register frame from entry/stack (until TCB_WRITE_REGS seeds it).
                let tf = frame_view(tf_slot) as *mut u64;
                for k in 0..22 { core::ptr::write_volatile(tf.add(k), 0); }
                core::ptr::write_volatile(tf.add(W_RIP), entry);
                core::ptr::write_volatile(tf.add(W_RSP), stack_top);
                core::ptr::write_volatile(tf.add(W_RFLAGS), 0x202);
                set_blocked(i + 1, false);
                return Some(i + 1);
            }
        }
        None
    }
    #[inline]
    fn tid_idx(tid: usize) -> Option<usize> {
        if tid == 0 || tid > MAX_TASKS { None } else { Some(tid - 1) }
    }
    /// True if `tid` names a v2 TCB (tasks created with TCB_CREATE).
    pub unsafe fn is_v2_task(tid: usize) -> bool {
        match tid_idx(tid) { Some(i) => TASKS[i].used, None => false }
    }
    /// seL4 TCB_SetFaultEndpoint: record the endpoint's two fds; faults and
    /// delegated syscalls of this task are delivered as messages on the
    /// handler-side fd (`recv_fd`), sent through its peer (`send_fd`).
    pub unsafe fn tcb_set_fault_endpoint(tid: usize, a: u64, len: u64) -> bool {
        let i = match tid_idx(tid) { Some(i) => i, None => return false };
        if !TASKS[i].used { return false; }
        if a == 0 && len == 0 { TASKS[i].fault_send = 0; TASKS[i].fault_recv = 0; return true; }
        TASKS[i].fault_recv = a;
        TASKS[i].fault_send = len;
        TASKS[i].fault_delivered = false;
        true
    }
    pub unsafe fn fault_info(tid: usize) -> Option<(u64, u64, u64)> {
        let i = match tid_idx(tid) { Some(i) => i, None => return None };
        if !TASKS[i].used || TASKS[i].tf_slot == 0 { return None; }
        let tf = frame_view(TASKS[i].tf_slot) as *const u64;
        if tf_state(TASKS[i].tf_slot) != 1 { return None; }
        let kind = core::ptr::read_volatile(tf.add(W_EVENT));
        if kind == 3 { return None; } // delegated syscall, not a fault
        Some((core::ptr::read_volatile(tf.add(W_FAULT_ADDR)),
              core::ptr::read_volatile(tf.add(W_FAULT_PC)),
              core::ptr::read_volatile(tf.add(W_FAULT_ERR))))
    }
    /// seL4 TCB_ReadRegisters: copy the task's register context (<= 22 words).
    pub unsafe fn tcb_read_regs(tid: usize, out: *mut u64, n: usize) -> bool {
        let i = match tid_idx(tid) { Some(i) => i, None => return false };
        if !TASKS[i].used || TASKS[i].tf_slot == 0 { return false; }
        let tf = frame_view(TASKS[i].tf_slot) as *const u64;
        let k = n.min(22);
        for j in 0..k { *out.add(j) = core::ptr::read_volatile(tf.add(j)); }
        true
    }
    /// seL4 TCB_WriteRegisters: write the task's register context (<= 22 words).
    /// Also seeds a fresh task's initial register frame.
    pub unsafe fn tcb_write_regs(tid: usize, inp: *const u64, n: usize) -> bool {
        let i = match tid_idx(tid) { Some(i) => i, None => return false };
        if !TASKS[i].used || TASKS[i].tf_slot == 0 { return false; }
        let tf = frame_view(TASKS[i].tf_slot) as *mut u64;
        let k = n.min(22);
        for j in 0..k { core::ptr::write_volatile(tf.add(j), *inp.add(j)); }
        TASKS[i].regs_valid = true;
        true
    }
    /// Badge for fault-endpoint messages: map the sender pid (SCM_CREDENTIALS)
    /// to the base-linux task id (0 if not a v2 task).
    pub unsafe fn tid_for_pid(pid: i32) -> u64 {
        if pid <= 0 { return 0; }
        for i in 0..MAX_TASKS {
            if TASKS[i].used && TASKS[i].started && TASKS[i].pid == pid as i64 { return (i + 1) as u64; }
        }
        0
    }
    /// Deliver pending guest traps/faults as seL4 fault-endpoint messages on the
    /// endpoint's handler-side fd. Called before a handler blocks/polls on an
    /// endpoint fd: any parked task whose fault endpoint is `recv_fd` gets its
    /// one-shot Call message written into the socketpair (badge = tid via
    /// SCM_CREDENTIALS is replaced by the explicit wait: the handler reads the
    /// tid from the credentials of the sender process; the monitor runs in the
    /// guest's process so write_fd from the parent carries the parent's pid —
    /// instead we send the tid as a badge word in the message header? No: the
    /// kernel stamps the badge; here the parent is the sender, so we keep a
    /// side table mapping the message's YIELD: the badge is delivered via the
    /// sender-side pid of a helper... simplest faithful emulation: record the
    /// last delivered tid in FAULT_REPLY_TID and return it as the receive badge
    /// for the message just enqueued.)
    pub unsafe fn synthesize_faults(recv_fd: u64, out_badge: *mut u64) {
        if recv_fd == 0 { return; }
        // Do not jump ahead of an already-queued IPC message (e.g. a Call).
        if super::poll_readable(recv_fd, 0) { return; }
        for i in 0..MAX_TASKS {
            if !TASKS[i].used || !TASKS[i].started { continue; }
            if TASKS[i].fault_recv != recv_fd || TASKS[i].fault_send == 0 || TASKS[i].fault_delivered { continue; }
            let tf_slot = TASKS[i].tf_slot;
            if tf_slot == 0 || tf_state(tf_slot) != 1 { continue; }
            let tf = frame_view(tf_slot) as *const u64;
            let kind = core::ptr::read_volatile(tf.add(W_EVENT));
            let addr = core::ptr::read_volatile(tf.add(W_FAULT_ADDR));
            let rip  = core::ptr::read_volatile(tf.add(W_FAULT_PC));
            let err  = core::ptr::read_volatile(tf.add(W_FAULT_ERR));
            let msg = [kind, addr, rip, err];
            let r = crate::linux::write_fd(TASKS[i].fault_send, msg.as_ptr() as *const u8, 32);
            if r == 32 {
                TASKS[i].fault_delivered = true;
                FAULT_REPLY_TID = i + 1;
                LAST_RECV_FAULT = true;
                if !out_badge.is_null() { *out_badge = (i + 1) as u64; }
            }
            return;
        }
    }
    /// True if a fault-endpoint message for `recv_fd` is pending in the task table
    /// (used by the non-blocking poll path to decide without blocking).
    /// True if `recv_fd` is the fault endpoint of at least one started task
    /// (so a blocking receive should poll for its trap/fault instead of sleeping
    /// forever: faults are synthesized by the handler side, not sent by a peer).
    pub unsafe fn has_fault_waiter(recv_fd: u64) -> bool {
        if recv_fd == 0 { return false; }
        for i in 0..MAX_TASKS {
            if TASKS[i].used && TASKS[i].started && TASKS[i].fault_recv == recv_fd && TASKS[i].fault_send != 0 {
                if TASKS[i].pid != 0 || TASKS[i].used { return true; }
            }
        }
        false
    }
    pub unsafe fn has_pending_fault(recv_fd: u64) -> bool {
        if recv_fd == 0 { return false; }
        for i in 0..MAX_TASKS {
            if TASKS[i].used && TASKS[i].started && TASKS[i].fault_recv == recv_fd
                && TASKS[i].fault_send != 0 && !TASKS[i].fault_delivered {
                let tf_slot = TASKS[i].tf_slot;
                if tf_slot == 0 || tf_state(tf_slot) != 1 { continue; }
                return true;
            }
        }
        false
    }
    /// Consume the pending reply capability: resume the parked task whose fault
    /// message was last received. Returns true if a task was resumed.
    pub unsafe fn note_recv_fault(is_fault: bool) { LAST_RECV_FAULT = is_fault; }
    pub unsafe fn reply_and_resume() -> bool {
        if !LAST_RECV_FAULT { return false; }
        let tid = FAULT_REPLY_TID;
        if tid == 0 { return false; }
        LAST_RECV_FAULT = false;
        FAULT_REPLY_TID = 0;
        resume_tid(tid)
    }
    /// Consume the pending fault-endpoint reply binding and return its tid (0 if
    /// none). Backs TCB_SaveCaller on base-linux (deferred replies, e.g. wait4).
    pub unsafe fn save_fault_caller() -> usize {
        if !LAST_RECV_FAULT { return 0; }
        let tid = FAULT_REPLY_TID;
        if tid == 0 { return 0; }
        LAST_RECV_FAULT = false;
        FAULT_REPLY_TID = 0;
        tid
    }
    /// Resume a task parked on its fault endpoint (one-shot reply / Reply cap).
    pub unsafe fn resume_tid(tid: usize) -> bool {
        let i = match tid_idx(tid) { Some(i) => i, None => return false };
        if !TASKS[i].used || TASKS[i].tf_slot == 0 { return false; }
        if tf_state(TASKS[i].tf_slot) != 1 { return false; }
        if FAULT_REPLY_TID == tid { FAULT_REPLY_TID = 0; }
        TASKS[i].fault_delivered = false;
        tf_write_state(TASKS[i].tf_slot, 2);
        futex_wake(frame_view(TASKS[i].tf_slot) + (W_STATE as u64) * 8);
        true
    }
    pub unsafe fn tcb_set_delegate(tid: usize, on: bool) -> bool {
        if let Some(i) = tid_idx(tid) { if TASKS[i].used { TASKS[i].delegate = on; return true; } }
        false
    }
    pub unsafe fn tcb_set_tls(tid: usize, base: u64) -> bool {
        if let Some(i) = tid_idx(tid) {
            if TASKS[i].used {
                TASKS[i].tls = base;
                if TASKS[i].started && TASKS[i].tf_slot != 0 {
                    push_cmd(TASKS[i].tf_slot, CMD_SET_TLS, 0, base, 0);
                }
                return true;
            }
        }
        false
    }
    pub unsafe fn tcb_get_tls(tid: usize) -> Option<u64> {
        tid_idx(tid).and_then(|i| if TASKS[i].used { Some(TASKS[i].tls) } else { None })
    }
    pub unsafe fn tcb_set_space(tid: usize, vspace: usize) -> bool {
        if let Some(i) = tid_idx(tid) { if TASKS[i].used && vspace < MAX_VSPACES && VSPACES[vspace] { TASKS[i].vspace = vspace; return true; } }
        false
    }

    #[inline]
    unsafe fn tf_state(tf_slot: usize) -> u32 {
        let tf = frame_view(tf_slot) as *const u32;
        core::ptr::read_volatile(tf.add(W_STATE * 2))
    }
    unsafe fn tf_write_state(tf_slot: usize, v: u32) {
        let tf = frame_view(tf_slot) as *mut u32;
        core::ptr::write_volatile(tf.add(W_STATE * 2), v);
    }
    #[inline]
    unsafe fn event_counter() -> &'static AtomicU32 {
        &*(MON_EVENT_VA as *const AtomicU32)
    }
    unsafe fn futex_wait(addr: u64, val: u32) {
        sc6(SYS_FUTEX, addr, 0 /*FUTEX_WAIT*/, val as u64, 0, 0, 0);
    }
    unsafe fn futex_wake(addr: u64) {
        sc6(SYS_FUTEX, addr, 1 /*FUTEX_WAKE*/, 1, 0, 0, 0);
    }

    /// task_state: 0/1 running, 4 fault-parked, 6 syscall-parked, 3 dead.
    pub unsafe fn task_state(tid: usize) -> u8 {
        let i = match tid_idx(tid) { Some(i) => i, None => return 0 };
        if !TASKS[i].used { return 0; }
        if !TASKS[i].started { return 5; } // suspended
        let tf = TASKS[i].tf_slot;
        if tf != 0 {
            let st = tf_state(tf);
            if st == 1 {
                let ev = core::ptr::read_volatile((frame_view(tf) as *const u64).add(W_EVENT));
                // seL4 fault-endpoint message kinds: 1=VM fault, 2=user exception
                // (public state TASK_FAULTED=4), 3=delegated syscall (6).
                return if ev == 3 { 6 } else { 4 };
            }
            if st == 3 { return 3; }
        }
        // Not parked: check whether the guest process died (killed / exited
        // without a trap, e.g. fatal signal).
        let pid = TASKS[i].pid;
        if pid > 0 {
            let mut status: i32 = 0;
            let r = sc6(SYS_WAIT4, pid as u64, (&mut status) as *mut i32 as u64, 1 /*WNOHANG*/, 0, 0, 0);
            if r == pid as i64 {
                TASKS[i].pid = 0; // reaped
                tf_write_state(tf, 3);
                return 3;
            }
        }
        1
    }

    pub unsafe fn task_kill(tid: usize) -> bool {
        let i = match tid_idx(tid) { Some(i) => i, None => return false };
        if !TASKS[i].used { return false; }
        let pid = TASKS[i].pid;
        if pid > 0 { sc3(SYS_KILL, pid as u64, 9 /*SIGKILL*/, 0); }
        if TASKS[i].tf_slot != 0 { tf_write_state(TASKS[i].tf_slot, 3); }
        TASKS[i].used = false;
        true
    }

    /// Resume a parked task: state=2 and wake it (seL4 TCB_Resume on a thread
    /// parked on a fault-endpoint/delegated-syscall event).
    pub unsafe fn resume_task(tid: usize) -> bool {
        let i = match tid_idx(tid) { Some(i) => i, None => return false };
        if !TASKS[i].used { return false; }
        let tf = TASKS[i].tf_slot;
        if tf == 0 { return false; }
        if tf_state(tf) != 1 { return false; }
        if FAULT_REPLY_TID == tid { FAULT_REPLY_TID = 0; }
        TASKS[i].fault_delivered = false;
        tf_write_state(tf, 2);
        futex_wake(frame_view(tf) + (W_STATE as u64) * 8);
        true
    }


    /// Non-blocking check: 1 if any guest task is parked, else 0.
    pub unsafe fn notify_try() -> u64 {
        for (i, t) in TASKS.iter().enumerate() {
            if t.used && t.started && t.tf_slot != 0 && tf_state(t.tf_slot) == 1
                && !is_blocked(i + 1) { return 1; }
        }
        0
    }

    /// Server wait for any trap: block on the event counter until a guest
    /// increments it (race-free: futex rechecks the value).
    pub unsafe fn wait_notify() -> u64 {
        let addr = MON_EVENT_VA;
        let cnt = event_counter();
        let cur = cnt.load(Ordering::SeqCst);
        // Spin briefly for the next trap: the guest is on another host core and
        // usually traps right after we resumed it, so avoiding the futex
        // sleep/wake round-trip is a big win.
        // Return if a non-blocked task is already parked (its trap is pending;
        // this also closes the race where the guest traps between resume_task
        // and reading the event counter). Tasks the server blocked (wait4) are
        // excluded by the blocked mask.
        let mut spin: u32 = 0;
        loop {
            for (i, t) in TASKS.iter().enumerate() {
                if t.used && t.started && t.tf_slot != 0 && tf_state(t.tf_slot) == 1
                    && !is_blocked(i + 1) { return 1; }
            }
            if event_counter().load(Ordering::SeqCst) != cur { return 1; }
            if spin >= 20000 { futex_wait(addr, cur); break; }
            core::hint::spin_loop();
            spin += 1;
        }
        1
    }

    // ---- guest monitor (runs inside each forked guest process) ----
    const SA_SIGINFO: u64 = 4;
    const SA_RESTORER: u64 = 0x04000000;
    const SA_ONSTACK: u64 = 0x08000000;

    #[repr(C)]
    struct KSigaction { handler: u64, flags: u64, restorer: u64, mask: u64 }

    unsafe fn raw_sigaction(sig: u64, handler: u64) {
        let mut k = KSigaction {
            handler,
            flags: SA_SIGINFO | SA_RESTORER | SA_ONSTACK,
            restorer: easy_sigreturn_trampoline as u64,
            mask: 0,
        };
        sc6(SYS_RT_SIGACTION, sig, (&mut k) as *mut KSigaction as u64, 0, 8, 0, 0);
    }

    unsafe fn gregs_ptr(ctx: *mut u8) -> *mut u64 { ctx.add(40) as *mut u64 }

    unsafe fn tf_words(tf_va: u64) -> *mut u64 { tf_va as *mut u64 }

    unsafe fn gregs_to_tf(g: *mut u64, tf: *mut u64) {
        core::ptr::write_volatile(tf.add(W_R15), *g.add(G_R15));
        core::ptr::write_volatile(tf.add(W_R14), *g.add(G_R14));
        core::ptr::write_volatile(tf.add(W_R13), *g.add(G_R13));
        core::ptr::write_volatile(tf.add(W_R12), *g.add(G_R12));
        core::ptr::write_volatile(tf.add(W_R11), *g.add(G_R11));
        core::ptr::write_volatile(tf.add(W_R10), *g.add(G_R10));
        core::ptr::write_volatile(tf.add(W_R9), *g.add(G_R9));
        core::ptr::write_volatile(tf.add(W_R8), *g.add(G_R8));
        core::ptr::write_volatile(tf.add(W_RBP), *g.add(G_RBP));
        core::ptr::write_volatile(tf.add(W_RDI), *g.add(G_RDI));
        core::ptr::write_volatile(tf.add(W_RSI), *g.add(G_RSI));
        core::ptr::write_volatile(tf.add(W_RDX), *g.add(G_RDX));
        core::ptr::write_volatile(tf.add(W_RCX), *g.add(G_RCX));
        core::ptr::write_volatile(tf.add(W_RBX), *g.add(G_RBX));
        core::ptr::write_volatile(tf.add(W_RAX), *g.add(G_RAX));
        core::ptr::write_volatile(tf.add(W_RIP), *g.add(G_RIP));
        core::ptr::write_volatile(tf.add(W_RFLAGS), *g.add(G_EFL));
        core::ptr::write_volatile(tf.add(W_RSP), *g.add(G_RSP));
    }
    unsafe fn tf_to_gregs(tf: *mut u64, g: *mut u64) {
        *g.add(G_R15) = core::ptr::read_volatile(tf.add(W_R15));
        *g.add(G_R14) = core::ptr::read_volatile(tf.add(W_R14));
        *g.add(G_R13) = core::ptr::read_volatile(tf.add(W_R13));
        *g.add(G_R12) = core::ptr::read_volatile(tf.add(W_R12));
        *g.add(G_R11) = core::ptr::read_volatile(tf.add(W_R11));
        *g.add(G_R10) = core::ptr::read_volatile(tf.add(W_R10));
        *g.add(G_R9) = core::ptr::read_volatile(tf.add(W_R9));
        *g.add(G_R8) = core::ptr::read_volatile(tf.add(W_R8));
        *g.add(G_RBP) = core::ptr::read_volatile(tf.add(W_RBP));
        *g.add(G_RDI) = core::ptr::read_volatile(tf.add(W_RDI));
        *g.add(G_RSI) = core::ptr::read_volatile(tf.add(W_RSI));
        *g.add(G_RDX) = core::ptr::read_volatile(tf.add(W_RDX));
        *g.add(G_RCX) = core::ptr::read_volatile(tf.add(W_RCX));
        *g.add(G_RBX) = core::ptr::read_volatile(tf.add(W_RBX));
        *g.add(G_RAX) = core::ptr::read_volatile(tf.add(W_RAX));
        *g.add(G_RIP) = core::ptr::read_volatile(tf.add(W_RIP));
        *g.add(G_EFL) = core::ptr::read_volatile(tf.add(W_RFLAGS));
        *g.add(G_RSP) = core::ptr::read_volatile(tf.add(W_RSP));
    }

    #[inline]
    unsafe fn rights_to_prot(rights: u8) -> u64 {
        // P_READ=1, P_WRITE=2, P_USER=4. Pages are always executable (the
        // easyos PTE path has no NX), so include PROT_EXEC.
        1 | 4 | if rights & 2 != 0 { 2 } else { 0 }
    }

    unsafe fn apply_commands() {
        let tf = tf_words(MON_TF_VA);
        let count = core::ptr::read_volatile(tf.add(W_CMDS)) as usize;
        if count == 0 { return; }
        // child_enter mapped THIS task's own command buffer at MON_SCRATCH_VA.
        let cmd = MON_SCRATCH_VA as *const u64;
        for i in 0..count {
            let o = i * 4;
            let op = core::ptr::read_volatile(cmd.add(o));
            let va = core::ptr::read_volatile(cmd.add(o + 1));
            let a = core::ptr::read_volatile(cmd.add(o + 2));
            let b = core::ptr::read_volatile(cmd.add(o + 3));
            match op {
                CMD_MAP => {
                    let frame = a;
                    let prot = rights_to_prot(b as u8);
                    sc6(SYS_MMAP, va, FRAME_SIZE, prot, MAP_SHARED_FIXED,
                        BACKING_FD as u64, frame * FRAME_SIZE);
                }
                CMD_UNMAP => { sc3(SYS_MUNMAP, va, FRAME_SIZE, 0); }
                CMD_PROTECT => { sc3(SYS_MPROTECT, va, FRAME_SIZE, rights_to_prot(a as u8)); }
                CMD_SET_TLS => { sc6(SYS_ARCH_PRCTL, 0x1002 /*ARCH_SET_FS*/, a, 0, 0, 0, 0); }
                _ => {}
            }
        }
        core::ptr::write_volatile(tf.add(W_CMDS), 0);
    }

    /// Common park/wait/apply/resume logic for SIGSYS and SIGSEGV handlers.
    /// Returns true if the handler should return normally (restorer); false if
    /// it jumped into a restarted image (exec).
    unsafe fn monitor_park(ctx: *mut u8, is_fault: bool, fault_addr: u64, fault_err: u64, fault_pc: u64) -> bool {
        let g = gregs_ptr(ctx);
        let tf = tf_words(MON_TF_VA);
        // Allow the monitor's own syscalls while we handle the trap.
        core::ptr::write_volatile(core::ptr::addr_of_mut!(SELECTOR), 0);
        if is_fault {
            // kind: 1 = VM fault (addr != 0), 2 = user exception (addr == 0)
            core::ptr::write_volatile(tf.add(W_EVENT), if fault_addr != 0 { 1 } else { 2 });
            core::ptr::write_volatile(tf.add(W_FAULT_ADDR), fault_addr);
            core::ptr::write_volatile(tf.add(W_FAULT_ERR), fault_err);
            core::ptr::write_volatile(tf.add(W_FAULT_PC), fault_pc);
        } else {
            // kind 3 = delegated syscall (fault-endpoint message kind 3)
            core::ptr::write_volatile(tf.add(W_EVENT), 3);
            core::ptr::write_volatile(tf.add(W_FAULT_ADDR), 0);
            core::ptr::write_volatile(tf.add(W_FAULT_ERR), 0);
            core::ptr::write_volatile(tf.add(W_FAULT_PC), core::ptr::read_volatile(g.add(G_RIP)));
        }
        gregs_to_tf(g, tf);
        // Park and notify the server.
        tf_write_state_local(tf, 1);
        let cnt = event_counter();
        cnt.fetch_add(1, Ordering::SeqCst);
        futex_wake(MON_EVENT_VA);
        // Wait until the server resumes us (state != 1). Spin briefly first:
        // the server usually runs on another host core, so the resume lands in
        // a few hundred ns and a futex sleep/wake would cost far more.
        let st_addr = (tf as u64) + (W_STATE as u64) * 8;
        let mut spin: u32 = 0;
        while core::ptr::read_volatile(tf.add(W_STATE)) == 1 && spin < 20000 {
            core::hint::spin_loop();
            spin += 1;
        }
        while core::ptr::read_volatile(tf.add(W_STATE)) == 1 {
            let v = core::ptr::read_volatile(st_addr as *const u32);
            if v == 1 { futex_wait(st_addr, 1); }
        }
        // Resume: apply any mapping commands, then read the reply registers.
        apply_commands();
        tf_to_gregs(tf, g);
        let restart = core::ptr::read_volatile(tf.add(W_RESTART));
        if restart != 0 {
            core::ptr::write_volatile(tf.add(W_RESTART), 0);
            core::ptr::write_volatile(tf.add(W_STATE), 0);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(SELECTOR), 1);
            // Jump into the new image with the full register frame. Never returns.
            easy_enter_frame(tf as *const u64);
        }
        core::ptr::write_volatile(tf.add(W_STATE), 0);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(SELECTOR), 1);
        true
    }
    #[inline]
    unsafe fn tf_write_state_local(tf: *mut u64, v: u64) {
        core::ptr::write_volatile(tf.add(W_STATE), v);
    }

    #[no_mangle]
    pub unsafe extern "C" fn easy_sigsys_handler(_sig: i32, _si: *const u8, ctx: *mut u8) {
        let _ = monitor_park(ctx, false, 0, 0, 0);
    }
    #[no_mangle]
    pub unsafe extern "C" fn easy_sigsegv_handler(_sig: i32, si: *const u8, ctx: *mut u8) {
        let g = gregs_ptr(ctx);
        let addr = core::ptr::read_volatile(si.add(16) as *const u64);
        let err = *g.add(G_ERR);
        let pc = *g.add(G_RIP);
        let _ = monitor_park(ctx, true, addr, err, pc);
    }

    /// Set up the monitor inside the freshly forked guest process and jump to
    /// the initial register frame.
    unsafe fn child_enter(tid: usize) -> ! {
        let t = TASKS[tid - 1];
        let tf_slot = t.tf_slot;
        // Map event page and this task's own command buffer.
        sc6(SYS_MMAP, MON_EVENT_VA, FRAME_SIZE, PROT_RWX, MAP_SHARED_FIXED,
            BACKING_FD as u64, 0);
        sc6(SYS_MMAP, MON_SCRATCH_VA, CMD_STRIDE, PROT_RWX, MAP_SHARED_FIXED,
            BACKING_FD as u64, CMD_FRAME_OFF + ((tid - 1) as u64) * CMD_STRIDE);
        // Alternate signal stack (monitor handlers never run on the guest stack).
        sc6(SYS_MMAP, MON_ALT_VA, MON_ALT_SIZE, 3, MAP_PRIVATE_ANON_FIXED, u64::MAX, 0);
        // Trap-frame page.
        sc6(SYS_MMAP, MON_TF_VA, FRAME_SIZE, PROT_RWX, MAP_SHARED_FIXED,
            BACKING_FD as u64, (tf_slot as u64) * FRAME_SIZE);
        // Map all VSpace pages recorded before the fork.
        let vspace = t.vspace;
        for i in 0..MAX_VMAPS {
            let m = VMAPS[i];
            if m.used && m.vspace as usize == vspace {
                let prot = rights_to_prot(m.rights);
                sc6(SYS_MMAP, m.va, FRAME_SIZE, prot, MAP_SHARED_FIXED,
                    BACKING_FD as u64, (m.frame as u64) * FRAME_SIZE);
            }
        }
        // Signal stack + handlers.
        let mut ss = [MON_ALT_VA, 0u64, MON_ALT_SIZE];
        sc3(SYS_SIGALTSTACK, (&mut ss) as *mut [u64; 3] as u64, 0, 0);
        raw_sigaction(31 /*SIGSYS*/, easy_sigsys_handler as u64);
        raw_sigaction(11 /*SIGSEGV*/, easy_sigsegv_handler as u64);
        // TLS base.
        if t.tls != 0 { sc6(SYS_ARCH_PRCTL, 0x1002, t.tls, 0, 0, 0, 0); }
        let tf = tf_words(MON_TF_VA);
        // TCB register context: seeded via TCB_WRITE_REGS (regs_valid) or the
        // TCB_CREATE entry/rsp written into the page at creation. Only synthesise
        // entry/rsp here if the page is still empty.
        if core::ptr::read_volatile(tf.add(W_RIP)) == 0 {
            for i in 0..22 { core::ptr::write_volatile(tf.add(i), 0); }
            core::ptr::write_volatile(tf.add(W_RIP), t.entry);
            core::ptr::write_volatile(tf.add(W_RSP), t.rsp);
            core::ptr::write_volatile(tf.add(W_RFLAGS), 0x202);
        }
        core::ptr::write_volatile(tf.add(W_EVENT), 0);
        core::ptr::write_volatile(tf.add(W_CMDS), 0);
        core::ptr::write_volatile(tf.add(W_RESTART), 0);
        core::ptr::write_volatile(tf.add(W_STATE), 0);
        // Pin the guest to a different host CPU than the server (CPU 0): with
        // one core shared, every trap would wait for a context switch; on two
        // cores the spin-wait handshake completes in parallel.
        { let mask: u64 = 1 << 1; sc3(203, 0, 8, (&mask) as *const u64 as u64); }
        // Install Syscall User Dispatch. The allowed region ONLY needs to
        // cover the rt_sigreturn trampoline page: every other monitor syscall
        // runs with SELECTOR=0 (written at the top of monitor_park), which
        // allows it regardless of IP. Using a broad [64 KiB, 4 GiB) range
        // accidentally exempted guest images linked below 4 GiB (e.g. static
        // glibc at 0x40000000), so those guests executed REAL host syscalls
        // with guest pointers and silently corrupted state.
        let off: u64 = (easy_sigreturn_trampoline as u64) & !0xfff;
        let len: u64 = 0x1000;
        sc6(SYS_PRCTL, 59 /*PR_SET_SYSCALL_USER_DISPATCH*/, 1 /*DISPATCH_ON*/,
            off, len, core::ptr::addr_of_mut!(SELECTOR) as u64, 0);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(SELECTOR), 1);
        easy_enter_frame(tf as *const u64);
    }

    /// TCB_TASK_START: fork the guest process and enter the guest. Returns 1 in
    /// the server (parent) and never returns in the child.
    pub unsafe fn start_task(tid: usize) -> bool {
        let i = match tid_idx(tid) { Some(i) => i, None => return false };
        if !TASKS[i].used || TASKS[i].started { return false; }
        if !backing_init() { return false; }
        if TASKS[i].tf_slot == 0 { return false; }
        let pid = sc6(57 /*fork*/, 0, 0, 0, 0, 0, 0);
        if pid < 0 { return false; }
        if pid == 0 {
            TASKS[i].started = true;
            TASKS[i].pid = sc3(SYS_GETPID, 0, 0, 0);
            child_enter(tid);
        }
        TASKS[i].started = true;
        TASKS[i].pid = pid;
        true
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

// ---- A5: faithful spawn_suspended / grant / start_task (the real init model) --
//
// The microkernel lets a parent spawn a child STOPPED, copy capabilities into the
// child's table, then release it. Linux cannot rewrite a child's fd table after
// fork, so base-linux uses the standard mechanism for handing fds to a not-yet-
// exec'd child: a control SOCK_SEQPACKET socketpair + SCM_RIGHTS.
//
//   spawn_suspended(image): memfd(image); socketpair(ctrl); fork.
//     child : close parent end; BLOCK receiving grant messages on ctrl; each grant
//             carries one fd + (kind, slot, name_hash); dup2 it to the fixed
//             slot fd; on the GO message, serialise the name table, then exec the
//             memfd. It runs the image only after `start_task`.
//     parent: return (pid) and remember (pid -> ctrl_fd, mfd).
//   grant(pid, src_slot, name): send src_slot's fd over that child's ctrl socket.
//   start_task(pid):  send GO.
//
// The exec'd image's adopt() then rebuilds its object + name tables from the same
// fixed fd ranges and NAMES_FD it would get from a direct spawn.

const MAX_HELD: usize = 32;
#[derive(Clone, Copy)]
struct Held { pid: u64, ctrl: u64, mfd: u64, used: bool }
static mut HELD: [Held; MAX_HELD] = [Held { pid: 0, ctrl: 0, mfd: 0, used: false }; MAX_HELD];

fn held_find(pid: u64) -> Option<usize> {
    unsafe { (0..MAX_HELD).find(|&i| HELD[i].used && HELD[i].pid == pid) }
}

// struct iovec / msghdr must match the kernel ABI exactly.
#[repr(C)]
struct IoVec { base: u64, len: u64 }
#[repr(C)]
struct MsgHdr {
    name: u64, namelen: u32, _pad0: u32,
    iov: u64, iovlen: u64,
    control: u64, controllen: u64,
    flags: i32, _pad1: i32,
}

/// Send one grant (or the GO marker) to a held child over `ctrl`, optionally
/// transferring `fd` via SCM_RIGHTS. `words` = [op, kind, slot, name_hash].
unsafe fn ctrl_send(ctrl: u64, fd: i64, words: &[u64; 4]) -> bool {
    let mut wbuf = *words;
    let mut iov = IoVec { base: (&mut wbuf) as *mut [u64; 4] as u64, len: 32 };
    let mut cbuf = [0u8; 32];
    let mut controllen = 0usize;
    if fd >= 0 {
        controllen = 24; // cmsghdr(16) + int + padding
        *(cbuf.as_mut_ptr() as *mut u64) = controllen as u64;      // cmsg_len
        *(cbuf.as_mut_ptr().add(8) as *mut i32) = 1;               // SOL_SOCKET
        *(cbuf.as_mut_ptr().add(12) as *mut i32) = 1;              // SCM_RIGHTS
        *(cbuf.as_mut_ptr().add(16) as *mut i32) = fd as i32;      // the fd
    }
    let mh = MsgHdr {
        name: 0, namelen: 0, _pad0: 0,
        iov: (&mut iov) as *mut IoVec as u64, iovlen: 1,
        control: cbuf.as_mut_ptr() as u64, controllen: controllen as u64,
        flags: 0, _pad1: 0,
    };
    sc6(SYS_SENDMSG, ctrl, (&mh) as *const MsgHdr as u64, 0, 0, 0, 0) == 32
}

/// Send `len` bytes from `buf` on `sock`, transferring `fd` via SCM_RIGHTS when
/// fd >= 0. Returns the sendmsg result (== len on success, <0 on error).
unsafe fn sendmsg_fd(sock: u64, fd: i64, buf: *const u8, len: usize) -> i64 {
    let mut iov = IoVec { base: buf as u64, len: len as u64 };
    let mut cbuf = [0u8; 32];
    let mut controllen = 0usize;
    if fd >= 0 {
        controllen = 24;
        *(cbuf.as_mut_ptr() as *mut u64) = controllen as u64;
        *(cbuf.as_mut_ptr().add(8) as *mut i32) = 1;   // SOL_SOCKET
        *(cbuf.as_mut_ptr().add(12) as *mut i32) = 1;  // SCM_RIGHTS
        *(cbuf.as_mut_ptr().add(16) as *mut i32) = fd as i32;
    }
    let mh = MsgHdr {
        name: 0, namelen: 0, _pad0: 0,
        iov: (&mut iov) as *mut IoVec as u64, iovlen: 1,
        control: cbuf.as_mut_ptr() as u64, controllen: controllen as u64,
        flags: 0, _pad1: 0,
    };
    sc6(SYS_SENDMSG, sock, (&mh) as *const MsgHdr as u64, 0, 0, 0, 0)
}

/// Receive up to `max` bytes into `buf` on `sock`; if an SCM_RIGHTS fd arrives,
/// store it in `*got_fd` (-1 otherwise). `dontwait` sets MSG_DONTWAIT (0x40).
/// Returns bytes received (<0 on error, 0/negative-would-block when dontwait).
static mut LAST_CRED_PID: i32 = 0;
unsafe fn recvmsg_fd(sock: u64, buf: *mut u8, max: usize, got_fd: &mut i64, dontwait: bool) -> i64 {
    *got_fd = -1;
    LAST_CRED_PID = 0;
    let mut iov = IoVec { base: buf as u64, len: max as u64 };
    let mut cbuf = [0u8; 64];
    // NOTE: MSG_DONTWAIT is the recvmsg SYSCALL FLAGS argument (3rd), NOT
    // msghdr.msg_flags (an output field). Passing it in msg_flags leaves the call
    // BLOCKING — which deadlocked a server's non-blocking recvv_nb poll loop.
    let mut mh = MsgHdr {
        name: 0, namelen: 0, _pad0: 0,
        iov: (&mut iov) as *mut IoVec as u64, iovlen: 1,
        control: cbuf.as_mut_ptr() as u64, controllen: 64,
        flags: 0, _pad1: 0,
    };
    let sysflags: u64 = if dontwait { 0x40 } else { 0 }; // MSG_DONTWAIT vs 0
    let r = sc6(SYS_RECVMSG, sock, (&mut mh) as *mut MsgHdr as u64, sysflags, 0, 0, 0);
    if r > 0 {
        // Walk the control messages: SCM_RIGHTS (1) -> fd, SCM_CREDENTIALS (2)
        // -> sender pid (struct ucred { pid, uid, gid }).
        let mut off = 0usize;
        let clen = (mh.controllen as usize).min(64);
        while off + 16 <= clen {
            let cmsg_len = *(cbuf.as_ptr().add(off) as *const u64) as usize;
            let cmsg_level = *(cbuf.as_ptr().add(off + 8) as *const i32);
            let cmsg_type = *(cbuf.as_ptr().add(off + 12) as *const i32);
            if cmsg_len < 16 || off + cmsg_len > clen { break; }
            if cmsg_level == 1 /*SOL_SOCKET*/ {
                if cmsg_type == 1 /*SCM_RIGHTS*/ && cmsg_len >= 20 {
                    *got_fd = *(cbuf.as_ptr().add(off + 16) as *const i32) as i64;
                } else if cmsg_type == 2 /*SCM_CREDENTIALS*/ && cmsg_len >= 28 {
                    LAST_CRED_PID = *(cbuf.as_ptr().add(off + 16) as *const i32);
                }
            }
            off += (cmsg_len + 7) & !7;
        }
    }
    r
}

const CTRL_OP_GRANT: u64 = 0;
const CTRL_OP_GO: u64 = 1;

/// Adopt an fd received with an IPC message as a new capability slot. The fs
/// session handshake transfers an ENDPOINT (the server-minted session endpoint),
/// so we treat a received fd as an Endpoint object and return its slot (or -1 if
/// none). Other fd kinds would be added here when a protocol transfers them.
unsafe fn adopt_recv_fd(got: i64) -> i64 {
    if got < 0 { return -1; }
    // Infer the kind from the file mode: a SOCKET/FIFO is an Endpoint (session-OPEN
    // handshake); anything else (memfd) is a SharedRegion holding a dataspace buffer
    // — the fs RPC passes the client's buffer this way, and the server maps it with
    // region_map(). Size it from the memfd so region_map can mmap it correctly.
    let mut st = [0u8; 144];
    let fst = sc6(SYS_FSTAT, got as u64, st.as_mut_ptr() as u64, 0, 0, 0, 0);
    let mode = u32::from_le_bytes([st[24], st[25], st[26], st[27]]);
    let kind = if fst == 0 {
        let fmt = mode & 0o170000;
        if fmt == 0o140000 || fmt == 0o010000 { K_ENDPOINT } else { K_REGION }
    } else { K_ENDPOINT };
    let len = if kind == K_REGION { region_len(got as u64).max(4096) } else { 0 };
    match obj_alloc(kind, got as u64, len) {
        Some(s) => s as i64,
        None => { sc1(SYS_CLOSE, got as u64); -1 }
    }
}

// A held child's capabilities are pinned to fds HOLD_FD_BASE + slot, where `slot`
// is a SINGLE global counter across all kinds — so slot indices are globally unique
// and adopt() can reconstruct the exact table with no per-kind collisions.
const HOLD_FD_BASE: u64 = 0x100; // 256

/// Child-side counter of the next global slot to hand out for its caps.
static mut CHILD_NEXT_SLOT: u64 = 0;
unsafe fn child_next_slot() -> usize { let s = CHILD_NEXT_SLOT as usize; CHILD_NEXT_SLOT += 1; s }

/// Child side (runs in the forked child, before exec). Blocks until GO, receiving
/// and installing caps. Never returns on success (execve). `mfd` is the image.
///
/// Grant message layout: [op, kind, slot, badge], with rights packed in wbuf[3]
/// high 32 bits (badge low 32) when needed; `slot` is the EXPLICIT destination
/// slot (seL4 CNode slot address, e.g. named_slot(name)). slot == 0 means "assign
/// the next free slot" (unnamed inheritance).
unsafe fn child_hold(mfd: u64, ctrl: u64) -> ! {
    // Installed caps: (kind_tag, slot, rights, badge).
    let mut caps: [(u64, u64, u8, u64); 256] = [(0, 0, 0, 0); 256];
    let mut nc = 0usize;
    let mut wbuf = [0u64; 4];
    loop {
        let mut cbuf = [0u8; 32];
        let mut iov = IoVec { base: wbuf.as_mut_ptr() as u64, len: 32 };
        let mut mh = MsgHdr {
            name: 0, namelen: 0, _pad0: 0,
            iov: (&mut iov) as *mut IoVec as u64, iovlen: 1,
            control: cbuf.as_mut_ptr() as u64, controllen: 32, flags: 0, _pad1: 0,
        };
        let r = sc6(SYS_RECVMSG, ctrl, (&mut mh) as *mut MsgHdr as u64, 0, 0, 0, 0);
        if r <= 0 { sc1(SYS_EXIT_GROUP, 126); loop {} } // parent died before GO
        let op = wbuf[0];
        if op == CTRL_OP_GO { break; }
        // op == GRANT: [op, kind, dest_slot, rights|badge<<8].
        let tag = wbuf[1];
        let dest = wbuf[2];
        let rb = wbuf[3];
        let rights = (rb & 0xff) as u8;
        let badge = rb >> 8;
        let slot = if dest == u64::MAX { child_next_slot() } else { dest as usize };
        let target = HOLD_FD_BASE + slot as u64;
        if mh.controllen >= 24 {
            let fd = *(cbuf.as_ptr().add(16) as *const i32) as u64;
            if fd != target { sc3(SYS_DUP2, fd, target, 0); sc1(SYS_CLOSE, fd); }
        }
        if nc < 256 { caps[nc] = (tag, slot as u64, rights, badge); nc += 1; }
    }
    // Serialise the object table into NAMES_FD so adopt() rebuilds the exact
    // slot->fd table (with rights/badge):
    //   [n] n*(kind_tag, slot, rights, badge)
    let nfd = sc3(SYS_MEMFD_CREATE, b"easy-caps\0".as_ptr() as u64, 0x1, 0);
    if nfd >= 0 {
        let nfd = nfd as u64;
        let mut buf = [0u64; 1 + 256 * 4];
        let mut o = 0usize;
        buf[o] = nc as u64; o += 1;
        for i in 0..nc {
            buf[o] = caps[i].0; o += 1;
            buf[o] = caps[i].1; o += 1;
            buf[o] = caps[i].2 as u64; o += 1;
            buf[o] = caps[i].3; o += 1;
        }
        write_fd(nfd, buf.as_ptr() as *const u8, (o * 8) as u64);
        sc3(SYS_LSEEK, nfd, 0, 0);
        sc3(SYS_DUP2, nfd, NAMES_FD, 0);
        sc1(SYS_CLOSE, nfd);
    }
    sc1(SYS_CLOSE, ctrl);
    // exec the image via /proc/self/fd/<mfd>
    let argv: [u64; 1] = [0];
    let envp: [u64; 1] = [0];
    // AT_EMPTY_PATH requires a valid (empty) pathname pointer, not NULL (NULL => EFAULT).
    let empty: [u8; 1] = [0];
    sc6(SYS_EXECVEAT, mfd, empty.as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, SYS_AT_EMPTY_PATH, 0);
    // fallback: /proc/self/fd path
    let mut path = [0u8; 32];
    let pre = b"/proc/self/fd/";
    let mut pl = 0usize;
    while pl < pre.len() { path[pl] = pre[pl]; pl += 1; }
    let mut digs = [0u8; 20]; let mut dn = 0usize; let mut v = mfd;
    if v == 0 { digs[0] = b'0'; dn = 1; }
    while v > 0 { digs[dn] = b'0' + (v % 10) as u8; dn += 1; v /= 10; }
    while dn > 0 { dn -= 1; path[pl] = digs[dn]; pl += 1; }
    path[pl] = 0;
    sc6(SYS_EXECVE, path.as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, 0, 0, 0);
    // Final fallback (qemu-user memfd-exec => ENOEXEC; some kernels EPERM): copy the
    // memfd image to a real temp file and execve that. Always works.
    {
        sc3(SYS_LSEEK, mfd, 0, 0); // rewind
        let mut tpath = [0u8; 40];
        let pre = b"/tmp/easy-exec.";
        let mut pl = 0usize;
        while pl < pre.len() { tpath[pl] = pre[pl]; pl += 1; }
        // append pid (getpid) to keep it unique
        let mut v = sc1(SYS_GETPID, 0) as u64;
        let mut digs = [0u8; 20]; let mut dn = 0usize;
        if v == 0 { digs[0] = b'0'; dn = 1; }
        while v > 0 { digs[dn] = b'0' + (v % 10) as u8; dn += 1; v /= 10; }
        while dn > 0 { dn -= 1; tpath[pl] = digs[dn]; pl += 1; }
        tpath[pl] = 0;
        // openat(AT_FDCWD, tpath, O_WRONLY|O_CREAT|O_TRUNC=0o1101, 0o755)
        let fd = sc6(SYS_OPENAT, u64::MAX, tpath.as_ptr() as u64, 0o1101, 0o755, 0, 0);
        if fd >= 0 {
            let fd = fd as u64;
            let mut buf = [0u8; 4096];
            loop {
                let n = read_fd(mfd, buf.as_mut_ptr(), 4096);
                if n <= 0 { break; }
                let mut off = 0i64;
                while off < n { let w = write_fd(fd, buf.as_ptr().add(off as usize), (n - off) as u64); if w <= 0 { break; } off += w; }
            }
            sc1(SYS_CLOSE, fd);
            sc6(SYS_EXECVE, tpath.as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, 0, 0, 0);
        }
    }
    sc1(SYS_EXIT_GROUP, 127);
    loop {}
}

/// Spawn `image` STOPPED (child blocks until `release_child`). Returns the child
/// pid (== the microkernel "tid"). Faithful base-linux `spawn_suspended`.
pub fn spawn_suspended(image: &[u8]) -> Option<u64> {
    unsafe {
        let mfd = image_memfd(image)?;
        let mut sv = [0i32; 2]; // sv[0]=parent, sv[1]=child
        if sc6(SYS_SOCKETPAIR, AF_UNIX, SOCK_SEQPACKET, 0, sv.as_mut_ptr() as u64, 0, 0) != 0 {
            sc1(SYS_CLOSE, mfd); return None;
        }
        let pid = arch_fork();
        if pid < 0 { sc1(SYS_CLOSE, mfd); sc1(SYS_CLOSE, sv[0] as u64); sc1(SYS_CLOSE, sv[1] as u64); return None; }
        if pid == 0 {
            // child
            sc1(SYS_CLOSE, sv[0] as u64);
            child_hold(mfd, sv[1] as u64)
        }
        sc1(SYS_CLOSE, sv[1] as u64);
        // record
        let mut i = 0usize;
        while i < MAX_HELD && HELD[i].used { i += 1; }
        if i >= MAX_HELD { sc1(SYS_CLOSE, mfd); sc1(SYS_CLOSE, sv[0] as u64); return None; }
        HELD[i] = Held { pid: pid as u64, ctrl: sv[0] as u64, mfd, used: true };
        Some(pid as u64)
    }
}

fn obj_kind_tag(slot: usize) -> u64 {
    unsafe { match obj_get(slot as u64).map(|o| o.kind) { Some(K_ENDPOINT)=>0, Some(K_PAGE)=>1, Some(K_REGION)=>3, Some(K_NOTIF)=>4, _=>5 } }
}

pub fn release_child(pid: u64) -> bool {
    if let Some(hi) = held_find(pid) {
        unsafe {
            let words = [CTRL_OP_GO, 0, 0, 0];
            let ok = ctrl_send(HELD[hi].ctrl, -1, &words);
            sc1(SYS_CLOSE, HELD[hi].ctrl);
            sc1(SYS_CLOSE, HELD[hi].mfd);
            HELD[hi].used = false;
            ok
        }
    } else { false }
}


/// Per-endpoint grant alternation: a Linux endpoint is a SOCK_SEQPACKET *pair*, so
/// when one endpoint object is granted to TWO parties (a session provider and its
/// client) each must receive a DIFFERENT end of the pair, else they'd share one fd
/// and never exchange data. We hand `a` to the 1st grant and the peer `len` to the
/// 2nd (then alternate back). This reproduces the single-kernel-endpoint model where
/// both sides hold a cap to the same bidirectional object.
static mut EP_GRANT_N: [u64; MAX_OBJ] = [0; MAX_OBJ];

// ---- fault supervision (base-linux emulation of a microkernel fault channel) ----
// SUP_PID[i] = a supervised child pid; SUP_NOTIF[i] = the notification slot its death
// signals; SUP_SEEN[i] = whether its death has been observed/drained. pid 0 = free.
const MAX_SUP: usize = 64;
static mut SUP_PID: [i64; MAX_SUP] = [0; MAX_SUP];
static mut SUP_NOTIF: [u64; MAX_SUP] = [0; MAX_SUP];
static mut SUP_DRAINED: [bool; MAX_SUP] = [false; MAX_SUP];

// Children reaped early by task_alive/task_state (waitpid WNOHANG) so a later
// wait_child(pid) still returns the real exit code: REAPED_PID[i]/REAPED_CODE[i].
const MAX_REAPED: usize = 128;
static mut REAPED_PID: [i64; MAX_REAPED] = [0; MAX_REAPED];
static mut REAPED_CODE: [i64; MAX_REAPED] = [0; MAX_REAPED];
unsafe fn reap_cache_put(pid: i64, code: i64) {
    let mut i = 0usize;
    while i < MAX_REAPED { if REAPED_PID[i] == pid { REAPED_CODE[i] = code; return; } i += 1; }
    let mut j = 0usize;
    while j < MAX_REAPED { if REAPED_PID[j] == 0 { REAPED_PID[j] = pid; REAPED_CODE[j] = code; return; } j += 1; }
}
unsafe fn reap_cache_get(pid: i64) -> Option<i64> {
    let mut i = 0usize;
    while i < MAX_REAPED { if REAPED_PID[i] == pid { return Some(REAPED_CODE[i]); } i += 1; }
    None
}
/// true if `pid` is a live (running) child. Uses waitpid(WNOHANG) to catch zombies:
/// an exited-but-unreaped child is NOT alive, and we cache its code for wait_child.
unsafe fn child_alive(pid: i64) -> bool {
    if pid <= 0 { return false; }
    if reap_cache_get(pid).is_some() { return false; }
    let mut status: i32 = 0;
    let r = sc6(SYS_WAIT4, pid as u64, status_ptr(&mut status), 1 /*WNOHANG*/, 0, 0, 0);
    if r == pid {
        // exited: cache exit code (bits 8..15) for a later wait_child.
        reap_cache_put(pid, ((status >> 8) & 0xff) as i64);
        return false;
    }
    if r == 0 { return true; } // still running
    // r<0: not our child / already reaped -> atomic fallback via kill(pid,0).
    sc1(SYS_KILL, pid as u64) == 0
}

unsafe fn sup_add(pid: i64, notif: u64) {
    let mut i = 0usize;
    while i < MAX_SUP {
        if SUP_PID[i] == pid { SUP_NOTIF[i] = notif; SUP_DRAINED[i] = false; return; }
        if SUP_PID[i] == 0 { SUP_PID[i] = pid; SUP_NOTIF[i] = notif; SUP_DRAINED[i] = false; return; }
        i += 1;
    }
}
unsafe fn sup_is_supervised(pid: i64) -> bool {
    let mut i = 0usize;
    while i < MAX_SUP { if SUP_PID[i] == pid && pid != 0 { return true; } i += 1; }
    false
}
unsafe fn sup_clear(pid: i64) {
    let mut i = 0usize;
    while i < MAX_SUP { if SUP_PID[i] == pid { SUP_PID[i] = 0; SUP_NOTIF[i] = 0; SUP_DRAINED[i] = false; } i += 1; }
}
// Any supervised child that has died but whose fault notif has not been drained?
unsafe fn sup_pending_fault() -> bool {
    let mut i = 0usize;
    while i < MAX_SUP {
        let pid = SUP_PID[i];
        if pid != 0 && !SUP_DRAINED[i] {
            if sc1(SYS_KILL, pid as u64) != 0 { SUP_DRAINED[i] = true; return true; }
        }
        i += 1;
    }
    false
}

/// seL4 CNode_Copy/CNode_Mint into a held (suspended) child: send the object's
/// fd via SCM_RIGHTS so the child installs it at the EXPLICIT destination slot
/// `dest` (u64::MAX = next free slot). `rights` decides which end of an endpoint
/// socketpair the child receives; `badge` is the minted badge. Returns true on
/// success.
pub fn grant_at(pid: u64, src_slot: usize, dest: u64, rights: u8, badge: u64) -> bool {
    if let Some(hi) = held_find(pid) {
        unsafe {
            let o = match obj_get(src_slot as u64) { Some(o) => o, None => return false };
            let tag = match o.kind { K_ENDPOINT => 0, K_PAGE => 1, K_REGION => 3, K_NOTIF => 4, K_FRAME => 5, K_VSPACE => 6, _ => 5 };
            // Endpoint = socketpair(o.a, o.len). Which end a party gets is decided by
            // the RIGHT it holds, not by grant order:
            //   RECV (server) -> o.a  (reads what senders write to the peer)
            //   SEND (client) -> o.len (writes into o.a, where the server reads)
            // rights==0 (inherit-all / unnamed) alternates.
            let fd = if o.kind == K_ENDPOINT && src_slot < MAX_OBJ {
                const R_RECV: u8 = 1 << 4; // CAP_RECV
                const R_SEND: u8 = 1 << 3; // CAP_SEND
                let recv = rights & R_RECV != 0;
                let send = rights & R_SEND != 0;
                if recv && !send {
                    o.a
                } else if send && !recv {
                    o.len
                } else {
                    let n = EP_GRANT_N[src_slot];
                    EP_GRANT_N[src_slot] = n + 1;
                    if n % 2 == 0 { o.a } else { o.len }
                }
            } else {
                o.a
            };
            let words = [CTRL_OP_GRANT, tag, dest, (rights as u64) | (badge << 8)];
            ctrl_send(HELD[hi].ctrl, fd as i64, &words)
        }
    } else { false }
}

/// Backwards-compatible alias: `hash` is ignored; grants at slot 0 (next free).
pub fn grant_hash(pid: u64, src_slot: usize, _hash: u64, rights: u8) -> bool {
    grant_at(pid, src_slot, u64::MAX, rights, 0)
}

/// Ungated self-grant used by CAP_COPY(src, target, rights).
pub fn grant_unnamed(pid: u64, src_slot: usize) -> bool {
    if held_find(pid).is_some() { grant_at(pid, src_slot, u64::MAX, 0, 0) }
    else { true } // local copy — the fd is already in our table
}


/// Fork the current process. Returns `Some(0)` in the child, `Some(pid)` in the
/// parent, or `None` on failure. This is base-linux's `spawn` primitive for a
/// child that runs the SAME image (a microkernel task is a separate ELF loaded
/// into a fresh vspace; here the analogue is fork + an in-image role dispatch).
pub fn fork() -> Option<isize> {
    let r = unsafe { arch_fork() };
    if r < 0 { None } else { Some(r as isize) }
}

/// Wait for child `pid`; returns its exit code (0..255), or -1 on error.
pub fn wait_child(pid: isize) -> i64 {
    if let Some(c) = unsafe { reap_cache_get(pid as i64) } { return c; }
    let mut status: i32 = 0;
    let r = unsafe { sc6(SYS_WAIT4, pid as u64, status_ptr(&mut status), 0, 0, 0, 0) };
    if r < 0 { return -1; }
    // WIFEXITED/WEXITSTATUS: exit code is bits 8..15.
    ((status >> 8) & 0xff) as i64
}

unsafe fn status_ptr(s: &mut i32) -> u64 { s as *mut i32 as u64 }

/// Pin an inherited fd to a fixed number via dup2 (used before exec when a child
/// image must find its capability at a known fd). Returns true on success.
pub fn dup_to(fd: u64, target: u64) -> bool {
    unsafe { sc3(SYS_DUP2, fd, target, 0) >= 0 }
}

// ---- A3: run a SEPARATE easyos ELF image as a Linux process -----------------
//
// On the microkernel `spawn(image)` loads an ELF into a fresh address space and
// jumps to its entry, handing it capabilities in its table. In base-linux the
// analogue is: fork, pin each granted capability fd to a fixed number, then
// execveat a memfd holding the image. execve resets the image's globals (its own
// .bss), so the child cannot inherit an in-memory slot->fd table — instead the
// SLOT NUMBER IS ENCODED IN THE FD RANGE, and the child rebuilds its table from
// the inherited fds at startup (`adopt()`), called by `easy_entry!`.
//
// A held child pins each capability to fd HOLD_FD_BASE + <slot> and, at GO time,
// serialises its exact object+name tables into NAMES_FD. `adopt()` (called by
// `easy_entry!` on startup) rebuilds them, so `cap_slot_named`/`endpoint_named`
// keep working — the Linux capability is just an fd, addressed by the slot the
// child was told about.

const NAMES_FD: u64 = 0x900;         // serialized object+name table for an exec'd child

/// Rebuild the object table from the inherited NAMES_FD record written by
/// child_hold. Format: [n] n*(kind_tag, slot, rights, badge).
pub fn adopt() {
    unsafe {
        if !fd_valid(NAMES_FD) { return; }
        sc3(SYS_LSEEK, NAMES_FD, 0, 0);
        let mut hdr = [0u64; 1];
        if read_fd(NAMES_FD, hdr.as_mut_ptr() as *mut u8, 8) != 8 { return; }
        let n = (hdr[0] as usize).min(256);
        for _ in 0..n {
            let mut rec = [0u64; 4]; // (tag, slot, rights, badge)
            if read_fd(NAMES_FD, rec.as_mut_ptr() as *mut u8, 32) != 32 { return; }
            let tag = rec[0]; let slot = rec[1] as usize;
            let rights = rec[2] as u8; let badge = rec[3];
            if slot >= MAX_OBJ { continue; }
            let fd = HOLD_FD_BASE + slot as u64;
            let okind = match tag { 0 => K_ENDPOINT, 1 => K_PAGE, 3 => K_REGION, 4 => K_NOTIF, 5 => K_FRAME, 6 => K_VSPACE, _ => K_FREE };
            if okind != K_FREE && fd_valid(fd) {
                let len = if okind == K_REGION { region_len(fd) } else if okind == K_PAGE { 4096 } else { 0 };
                OBJ[slot] = Obj { kind: okind, a: fd, len, rights, badge };
            }
        }
    }
}

/// Is `fd` open in this process? (fcntl F_GETFD returns >=0 if so.)
unsafe fn fd_valid(fd: u64) -> bool {
    sc3(SYS_FCNTL, fd, 1 /*F_GETFD*/, 0) >= 0
}
/// Best-effort length of a region fd (its original mmap size is not derivable
/// from the fd, so a spawned image re-mmaps on demand; report the page count via
/// stat size). Kept simple: assume the creator also passed the size out-of-band.
/// Length of a region's backing memfd: seek to end (SEEK_END=2), then back to 0.
unsafe fn region_len(fd: u64) -> u64 {
    let end = sc3(SYS_LSEEK, fd, 0, 2);
    sc3(SYS_LSEEK, fd, 0, 0);
    if end < 0 { 0 } else { end as u64 }
}

/// Write `image` into a fresh memfd and return its fd.
unsafe fn image_memfd(image: &[u8]) -> Option<u64> {
    let name = b"easy-image\0";
    // MFD_CLOEXEC (0x1) | MFD_EXEC (0x10): an exec-able memfd sealed for exec.
    // Without MFD_EXEC, modern kernels reject execveat of the memfd (EPERM).
    let fd = sc3(SYS_MEMFD_CREATE, name.as_ptr() as u64, 0x11, 0);
    if fd < 0 { return None; }
    let fd = fd as u64;
    if sc3(SYS_FTRUNCATE, fd, image.len() as u64, 0) < 0 { return None; }
    let mut off = 0usize;
    while off < image.len() {
        let n = write_fd(fd, image[off..].as_ptr(), (image.len() - off) as u64);
        if n <= 0 { return None; }
        off += n as usize;
    }
    Some(fd)
}

/// Spawn `image` and run it immediately (the simple A3 form). A thin wrapper over
/// `spawn_suspended`, but it first GRANTS every capability the parent currently
/// holds to the child — reproducing `fork`'s fd-table inheritance that the direct
/// A3 path relied on — preserving names, then releases it. One serialization
/// format (the child_hold/adopt contract) for both `spawn` and `spawn_suspended`.
pub fn spawn_image(image: &[u8]) -> Option<isize> {
    let pid = spawn_suspended(image)?;
    unsafe {
        // Inherit ALL parent caps, preserving each cap's slot number (dest=slot+1
        // so the 0 sentinel is avoided; adopt uses HOLD_FD_BASE+slot).
        for s in 0..MAX_OBJ {
            if OBJ[s].kind == K_FREE { continue; }
            // rights=0 keeps the alternating endpoint-end default for inherited fds
            grant_at(pid, s, s as u64, 0, OBJ[s].badge);
        }
    }
    release_child(pid);
    Some(pid as isize)
}

/// Spawn `image` as a child that will own EXACTLY the "session" wiring: one
/// endpoint pair where the child plays the server on `child_server_slot`'s fd
/// range. Convenience over `spawn_image` that also pins a chosen shared page.
/// Returns the child pid. (The child calls `easy_entry!` -> `adopt()` and finds
/// its endpoint at ENDPOINT_FD_BASE + child_server_slot.)
pub fn spawn_with_caps(image: &[u8]) -> Option<isize> {
    spawn_image(image)
}

/// Get the raw fd behind an endpoint slot's "object id" (cap_objid) — the value
/// `send`/`recv` operate on. Lets a test wire a specific end of a pair to a role.
pub fn endpoint_fd(slot: usize) -> Option<u64> {
    unsafe { obj_get(slot as u64).filter(|o| o.kind == K_ENDPOINT).map(|o| o.a) }
}

/// The peer fd of an endpoint pair (the *other* end). `create_endpoint` keeps
/// both ends in the object's `len` field so a same-image test can hand one end to
/// each forked role. Returns None if the slot is not an endpoint.
pub fn endpoint_peer_fd(slot: usize) -> Option<u64> {
    unsafe {
        let o = obj_get(slot as u64)?;
        if o.kind != K_ENDPOINT { return None; }
        Some(o.len)
    }
}

/// Send one word on a RAW endpoint fd (as returned by `endpoint_fd`/`peer_fd`).
/// This is exactly what the SEND dispatch does; exposed for A2 tests that hold a
/// specific end of a pair across a fork.
pub fn send_fd_word(fd: u64, word: u64) -> bool {
    unsafe { write_fd(fd, (&word as *const u64) as *const u8, 8) == 8 }
}

/// Receive one word from a RAW endpoint fd. None on EOF/error.
pub fn recv_fd_word(fd: u64) -> Option<u64> {
    let mut w = [0u64; 1];
    let r = unsafe { read_fd(fd, w.as_mut_ptr() as *mut u8, 8) };
    if r == 8 { Some(w[0]) } else { None }
}

/// Blocking multi-word receive on a RAW endpoint fd; returns the word count.
/// The Session server side uses this instead of the crate-private `recvv`.
pub fn recvv_fd(fd: u64, out: &mut [u64]) -> usize {
    let max = out.len().min(MSG_WORDS);
    let r = unsafe { read_fd(fd, out.as_mut_ptr() as *mut u8, (max * 8) as u64) };
    unsafe { LAST_RECV_FD = fd; }
    if r <= 0 { 0 } else { (r as u64 / 8) as usize }
}

/// Send a reply word back on `fd` (the peer of the session). Mirrors `reply()`.
pub fn reply_fd(fd: u64, word: u64) -> bool {
    unsafe { write_fd(fd, (&word as *const u64) as *const u8, 8) == 8 }
}

/// Send a multi-word message on a RAW endpoint fd (as `sendv` does).
pub fn sendv_fd(fd: u64, words: &[u64]) -> bool {
    let n = words.len().min(MSG_WORDS);
    unsafe { write_fd(fd, words.as_ptr() as *const u8, (n * 8) as u64) == (n * 8) as i64 }
}

/// base-linux: tell the v2 trap monitor that task `tid` is blocked inside the
/// server (e.g. wait4) and must not be reported as a pending trap.
pub fn set_task_blocked(tid: usize, blocked: bool) {
    unsafe { v2::set_blocked(tid, blocked); }
}

/// Monotonic nanoseconds (for clock_ticks/clock_millis in Linux mode).
pub fn mono_ns() -> u64 {
    let mut ts = [0u64; 2]; // (sec, nsec)
    unsafe {
        // Volatile accesses: LLVM can otherwise fold loads of buffers that are
        // only written through the syscall asm (observed with no_std builds,
        // where the syscall wrapper is a separate non-inlined function).
        core::ptr::write_volatile(&mut ts[0], 0);
        core::ptr::write_volatile(&mut ts[1], 0);
        sc3(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, ts.as_ptr() as u64, 0);
        let sec = core::ptr::read_volatile(&ts[0]);
        let nsec = core::ptr::read_volatile(&ts[1]);
        sec * 1_000_000_000 + nsec
    }
}

// ---- A6: HOST FILES — a host-backed block device / filesystem for base-linux --
//
// A real easyos block driver (virtio_blk) speaks a sector protocol backed by a
// virtio device. In base-linux the equivalent "device" is a HOST FILE: a driver
// (hostblk) opens a minix image on the host and serves the SAME sector protocol
// from it, so the real minixfs_rs runs unmodified. These are the host-file
// primitives that backend uses; they are Linux-only (a microkernel service cannot
// touch the host filesystem, which is exactly what makes this base-linux).

/// Open a host file by NUL-terminated path; `write` selects O_RDWR vs O_RDONLY.
/// Returns the fd, or None.
pub fn host_open(path: &[u8], write: bool) -> Option<u64> {
    // O_RDONLY=0, O_RDWR=2; O_CREAT=0o100 (=64) so a sink path that does not exist
    // yet is created; O_CLOEXEC=0x80000 so it never leaks across spawn. mode=0o644.
    let flags: u64 = if write { 2 | 0o100 } else { 0 } | 0x80000;
    let mode: u64 = if write { 0o644 } else { 0 };
    let r = unsafe { sc6(SYS_OPENAT, u64::MAX /*AT_FDCWD*/, path.as_ptr() as u64, flags, mode, 0, 0) };
    if r < 0 { None } else { Some(r as u64) }
}

/// Positioned read of up to `buf.len()` bytes at `off`. Returns bytes read, or 0.
pub fn host_pread(fd: u64, buf: &mut [u8], off: u64) -> usize {
    let r = unsafe { sc6(SYS_PREAD64, fd, buf.as_mut_ptr() as u64, buf.len() as u64, off, 0, 0) };
    if r <= 0 { 0 } else { r as usize }
}

/// Positioned write of `buf.len()` bytes at `off`. Returns bytes written, or 0.
pub fn host_pwrite(fd: u64, buf: &[u8], off: u64) -> usize {
    let r = unsafe { sc6(SYS_PWRITE64, fd, buf.as_ptr() as u64, buf.len() as u64, off, 0, 0) };
    if r <= 0 { 0 } else { r as usize }
}

/// Size of a host file in bytes (via fstat st_size at offset 48 in struct stat).
pub fn host_size(fd: u64) -> u64 {
    // struct stat (x86_64): st_size is a signed 64-bit at byte offset 48.
    let mut st = [0u8; 144];
    let r = unsafe { sc6(SYS_FSTAT, fd, st.as_mut_ptr() as u64, 0, 0, 0, 0) };
    if r != 0 { return 0; }
    u64::from_le_bytes([st[48], st[49], st[50], st[51], st[52], st[53], st[54], st[55]])
}

// ---- A7: HOST TCP SOCKETS — netstack over host sockets ---------------------
//
// A real easyos TCP terminal client (e::tcp_open/write/read) speaks a length-only
// RPC protocol; on the microkernel a userspace netstack service backs it with
// smoltcp + virtio-net. In base-linux the equivalent service backs the SAME
// protocol with a REAL Linux socket — so the client runs unmodified and traffic
// actually leaves the machine. These are the host-socket primitives it uses.

const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_CLOEXEC: u64 = 0x80000;

/// Dotted IPv4 + port -> a packed `sockaddr_in` (16 bytes) in `out`, returns len.
pub fn inet_addr(ip: [u8; 4], port: u16, out: &mut [u8; 16]) {
    out[0] = AF_INET as u8; out[1] = 0;
    out[2] = (port >> 8) as u8; out[3] = (port & 0xff) as u8; // sin_port BE
    out[4] = ip[0]; out[5] = ip[1]; out[6] = ip[2]; out[7] = ip[3]; // sin_addr BE
    for k in 8..16 { out[k] = 0; }
}

/// Create a TCP (SOCK_STREAM) socket; returns fd or None.
pub fn host_tcp_socket() -> Option<u64> {
    let r = unsafe { sc6(SYS_SOCKET, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0, 0, 0, 0) };
    if r < 0 { None } else { Some(r as u64) }
}

/// Connect TCP `fd` to the packed sockaddr in `sa[..l]`. Returns true on success.
pub fn host_connect(fd: u64, sa: &[u8; 16]) -> bool {
    unsafe { sc6(SYS_CONNECT, fd, sa.as_ptr() as u64, 16, 0, 0, 0) == 0 }
}

/// Non-blocking send/recv on a TCP fd. Returns bytes transferred (0 = would block /
/// closed / error). `recv` with flags=0 blocks; we use MSG_DONTWAIT (0x40) so the
/// terminal loop stays responsive like netstack's non-blocking poll.
pub fn host_send(fd: u64, buf: &[u8]) -> usize {
    let r = unsafe { sc6(SYS_SENDTO, fd, buf.as_ptr() as u64, buf.len() as u64, 0x4000 /*MSG_NOSIGNAL*/, 0, 0) };
    if r <= 0 { 0 } else { r as usize }
}
pub fn host_recv(fd: u64, buf: &mut [u8]) -> usize {
    let r = unsafe { sc6(SYS_RECVFROM, fd, buf.as_mut_ptr() as u64, buf.len() as u64, 0x40 /*MSG_DONTWAIT*/, 0, 0) };
    if r <= 0 { 0 } else { r as usize }
}
pub fn host_close(fd: u64) { unsafe { sc1(SYS_CLOSE, fd); } }

/// Drop this process's local endpoint fds for `slot` (object table) and free the
/// slot. Children that received the fd via SCM_RIGHTS keep their own copies, so the
/// channel survives only among the grantees — matching microkernel cap transfer.
/// Returns true if the slot held an endpoint.
pub fn relinquish(slot: usize) -> bool {
    unsafe {
        if slot >= MAX_OBJ || OBJ[slot].kind == K_FREE { return false; }
        let is_ep = OBJ[slot].kind == K_ENDPOINT;
        if is_ep {
            if OBJ[slot].a != 0 { sc1(SYS_CLOSE, OBJ[slot].a); }
            if OBJ[slot].len != 0 && OBJ[slot].len != OBJ[slot].a { sc1(SYS_CLOSE, OBJ[slot].len); }
        }
        OBJ[slot] = EMPTY_OBJ;
        true
    }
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
        #[cfg(target_arch = "x86_64")]
        core::arch::global_asm!(
            ".global _start",
            "_start:",
            "xor rbp, rbp",
            "and rsp, -16",
            "call __easy_program_main",
            "ud2",
        );
        #[cfg(target_arch = "aarch64")]
        core::arch::global_asm!(
            ".global _start",
            "_start:",
            "mov x29, xzr",
            "mov x9, sp",
            "and x9, x9, #-16",
            "mov sp, x9",
            "bl __easy_program_main",
            "brk #0",
        );
        #[cfg(target_arch = "riscv64")]
        core::arch::global_asm!(
            ".global _start",
            "_start:",
            "andi sp, sp, -16",
            "call __easy_program_main",
            "ebreak",
        );
        #[export_name = "__easy_program_main"]
        pub extern "C" fn __easy_program_main_shim() -> ! {
            // If this process was spawned by easyrt (execveat of a memfd), rebuild
            // the object table from the inherited fixed-range fds.
            $crate::linux::adopt();
            $real()
        }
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
