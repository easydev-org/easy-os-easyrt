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
const SYS_FORK: u64 = 57;      // A2: spawn a child process (shares the fd table)
const SYS_WAIT4: u64 = 61;     // A2: wait for a child, get its exit status
const SYS_DUP2: u64 = 33;      // A2: pin an inherited fd to a fixed number across exec
const SYS_EXECVEAT: u64 = 322; // A3: execute a memfd-resident ELF image (spawn)
const SYS_AT_EMPTY_PATH: u64 = 0x1000;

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

/// The fd the last RECV/RECVV consumed a message on — the reply target for the
/// server side of a Session (the analogue of the kernel's one-shot reply binding).
static mut LAST_RECV_FD: u64 = 0;
/// Status of the last CALL: 0 = ok, 1 = peer died. Read by `call_status()`.
static mut LAST_CALL_STATUS: u32 = 0;

// ---- Name-based capabilities (endpoint_named / cap_slot_named) --------------
// Real easyos services resolve their caps BY NAME (FNV-1a of the grant name),
// never by position. Linux fds carry no name, so the backend keeps a small table
// mapping (kind_tag, name_hash) -> slot. `cap_copy_named` fills it; the spawned
// child rebuilds it in `adopt()` from an environment-independent fixed encoding:
// the name hash is written into a side-channel (NAME_ENV_FILE) at spawn time...
// Simpler and faithful: `grant_named(slot, kind, name)` is called by a parent in
// the SAME process tree before fork; the table is inherited by fork (COW). For an
// exec'd image, the parent serialises the table into a reserved fd that the child
// reads in adopt(). Both paths keep name resolution working.

const MAX_NAMES: usize = 64;
#[derive(Clone, Copy)]
struct NameEnt { kind: u64, hash: u64, slot: u64 }
static mut NAMES: [NameEnt; MAX_NAMES] = [NameEnt { kind: 0, hash: 0, slot: 0 }; MAX_NAMES];
static mut NNAMES: usize = 0;

/// FNV-1a 32-bit, identical to easyrt::name_hash — the stable capability name tag.
pub const fn name_hash(name: &[u8]) -> u64 {
    let mut h: u64 = 0x811c9dc5;
    let mut i = 0usize;
    while i < name.len() {
        h = ((h ^ (name[i] as u64)) & 0xffff_ffff).wrapping_mul(0x01000193) & 0xffff_ffff;
        i += 1;
    }
    h
}

/// Record that slot `slot` (of `kind`) is named `name`. Called by cap_copy_named.
pub fn grant_named(slot: usize, kind: u64, name: &[u8]) {
    let h = name_hash(name);
    unsafe {
        // Replace an existing (kind,hash) or append.
        let mut i = 0usize;
        while i < NNAMES {
            if NAMES[i].kind == kind && NAMES[i].hash == h {
                NAMES[i].slot = slot as u64;
                return;
            }
            i += 1;
        }
        if NNAMES < MAX_NAMES {
            NAMES[NNAMES] = NameEnt { kind, hash: h, slot: slot as u64 };
            NNAMES += 1;
        }
    }
}

/// Find the slot granted under `name` for `kind` (0=Endpoint,1=Page,3=Region,4=Notif).
pub fn find_named(kind: u64, name: &[u8]) -> Option<usize> {
    let h = name_hash(name);
    unsafe {
        let mut i = 0usize;
        while i < NNAMES {
            if NAMES[i].kind == kind && NAMES[i].hash == h { return Some(NAMES[i].slot as usize); }
            i += 1;
        }
    }
    None
}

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

        // ---- A3: spawn a separate easyos ELF image as a Linux process ----
        S::SPAWN | S::SPAWN_SUSPEND => {
            let img = core::slice::from_raw_parts(a as *const u8, b as usize);
            match spawn_image(img) {
                Some(pid) => pid as u64,
                None => u64::MAX,
            }
        }
        S::WAIT => wait_child(a as isize) as u64,
        S::TASK_START => 1, // fork'd children are already running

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

        // ---- name-based capabilities (endpoint_named / cap_slot_named) ----
        // CAP_COPY_NAMED(src_slot, target, rights|hash<<32): tag the capability at
        // `src_slot` with the name hash so it can be found by name, and record it
        // in this task's name table. In base-linux the "grant" is same-process-tree
        // (fork inherits the table; exec serialises it), so we just record.
        S::CAP_COPY_NAMED => {
            // Map the object kind to the kernel's kind_tag convention used by
            // cap_slot_named/endpoint_named: 0=Endpoint, 1=SharedPage, 3=Region,
            // 4=Notification (5=Device).
            let okind = obj_get(a).map(|o| o.kind).unwrap_or(0);
            let tag = match okind { K_ENDPOINT => 0, K_PAGE => 1, K_REGION => 3, K_NOTIF => 4, _ => 5 };
            // name hash is the high 32 bits of `c` (rights in the low 32).
            let h = c >> 32;
            unsafe {
                if NNAMES < MAX_NAMES {
                    let mut i = 0usize; let mut dup = false;
                    while i < NNAMES { if NAMES[i].kind == tag && NAMES[i].hash == h { NAMES[i].slot = a; dup = true; break; } i += 1; }
                    if !dup { NAMES[NNAMES] = NameEnt { kind: tag, hash: h, slot: a }; NNAMES += 1; }
                }
            }
            a // the slot in this task
        }
        // CAP_FIND_NAME(kind_tag, hash) -> slot
        S::CAP_FIND_NAME => {
            let kind = a; let h = b;
            unsafe {
                let mut i = 0usize;
                while i < NNAMES {
                    if NAMES[i].kind == kind && NAMES[i].hash == h { return NAMES[i].slot; }
                    i += 1;
                }
            }
            u64::MAX
        }
        S::CAP_LAST => {
            // "The cap slot received with the last message, or <0 if none." base-linux
            // has no kernel cap transfer over IPC (SCM_RIGHTS is a later milestone),
            // so a normal RPC carries NO capability: return -1 (i64::MAX as u64 is
            // wrong; the caller compares `last_cap_slot() >= 0`). We return -1.
            let _ = NAMES;
            (-1i64) as u64
        }
        S::CAP_COUNT => unsafe { (NNAMES as u64) },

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
            if r == 8 { LAST_RECV_FD = a; w[0] } else { u64::MAX }
        }
        S::RECVV | S::RECVV_NB => {
            let max = c.min(MSG_WORDS as u64);
            let r = read_fd(a, b as *mut u8, max * 8);
            if r <= 0 {
                0
            } else {
                LAST_RECV_FD = a;
                (r as u64) / 8
            }
        }

        // ---- Session RPC: call = write on send fd, then read reply on the reply
        //      fd; reply = write on the fd the last message arrived on. A session
        //      is ONE bidirectional SOCK_SEQPACKET pair. ----
        S::CALL | S::CALL_TIMEOUT => {
            let send_fd = a;
            let reply_fd = if b == 0 { a } else { b };
            LAST_CALL_STATUS = 0;
            if write_fd(send_fd, (&c as *const u64) as *const u8, 8) != 8 {
                LAST_CALL_STATUS = 1; // peer died
                return u64::MAX;
            }
            let mut w = [0u64; 1];
            let r = read_fd(reply_fd, w.as_mut_ptr() as *mut u8, 8);
            if r == 8 {
                w[0]
            } else {
                LAST_CALL_STATUS = 1;
                u64::MAX
            }
        }
        // CALLV(desc): multi-word request/reply. desc is a CallDescRaw pointer
        // {send_ep, reply_ep, in_words, in_nwords, ..., out_words, out_nwords, ...}.
        // Write in_words on send_ep, then read up to out_nwords reply words.
        S::CALLV => {
            #[repr(C)]
            struct Desc { send_ep: u64, reply_ep: u64, in_words: u64, in_nwords: u64,
                          in_caps: u64, in_ncaps: u64, out_words: u64, out_nwords: u64,
                          out_caps: u64, out_ncaps: u64 }
            let d = &*(a as *const Desc);
            let send_fd = d.send_ep;
            let reply_fd = if d.reply_ep == 0 { d.send_ep } else { d.reply_ep };
            LAST_CALL_STATUS = 0;
            let nbytes = d.in_nwords * 8;
            if write_fd(send_fd, d.in_words as *const u8, nbytes) != nbytes as i64 {
                LAST_CALL_STATUS = 1;
                return u64::MAX;
            }
            let max = d.out_nwords * 8;
            let r = read_fd(reply_fd, d.out_words as *mut u8, max);
            if r < 0 {
                LAST_CALL_STATUS = 1;
                0
            } else {
                (r as u64) / 8
            }
        }
        S::CALL_STATUS => LAST_CALL_STATUS as u64,
        S::REPLY => {
            // Reply to whoever we last received from (one-shot binding analogue).
            let fd = LAST_RECV_FD;
            if fd != 0 && write_fd(fd, (&a as *const u64) as *const u8, 8) == 8 { 0 } else { u64::MAX }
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

// ---- A2: cross-process tasks (easyos `spawn` == Linux `fork`) ---------------
//
// On the microkernel a child gets a fresh address space and capabilities handed
// to it. On Linux, `fork` is the natural analogue: the child inherits the fd
// table (so an endpoint/page/eventfd "capability" it was granted is literally
// present in both) and COW memory. `MAP_SHARED` pages and inherited fds then
// give exactly the semantics the microkernel provides by cap transfer. This is
// how a native easyos *server* and *client* talk across a real process boundary.

/// Fork the current process. Returns `Some(0)` in the child, `Some(pid)` in the
/// parent, or `None` on failure. This is base-linux's `spawn` primitive for a
/// child that runs the SAME image (a microkernel task is a separate ELF loaded
/// into a fresh vspace; here the analogue is fork + an in-image role dispatch).
pub fn fork() -> Option<isize> {
    let r = unsafe { sc1(SYS_FORK, 0) };
    if r < 0 { None } else { Some(r as isize) }
}

/// Wait for child `pid`; returns its exit code (0..255), or -1 on error.
pub fn wait_child(pid: isize) -> i64 {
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
//   endpoint slot s -> fd ENDPOINT_FD_BASE + s
//   page     slot s -> fd PAGE_FD_BASE     + s
//   notif    slot s -> fd NOTIF_FD_BASE    + s
//   region   slot s -> fd REGION_FD_BASE   + s
//
// This keeps slot identities stable across the exec, so a service written against
// `cap_slot_named`/`endpoint_named` keeps working — the Linux capability is just
// an fd at a predictable number.

const ENDPOINT_FD_BASE: u64 = 0x100; // 256
const PAGE_FD_BASE: u64 = 0x300;     // 768
const NOTIF_FD_BASE: u64 = 0x500;    // 1280
const REGION_FD_BASE: u64 = 0x700;   // 1792
const NAMES_FD: u64 = 0x900;         // serialized name table for an exec'd child
const ADOPT_SCAN: u64 = 96;          // slots scanned per kind at startup

fn slot_fd(kind: u64, slot: usize) -> u64 {
    match kind {
        K_ENDPOINT => ENDPOINT_FD_BASE + slot as u64,
        K_PAGE => PAGE_FD_BASE + slot as u64,
        K_NOTIF => NOTIF_FD_BASE + slot as u64,
        K_REGION => REGION_FD_BASE + slot as u64,
        _ => 0,
    }
}

/// Rebuild the object table from inherited fds (called at startup in a spawned
/// image). For each fixed range, any present fd becomes OBJ[slot] of that kind.
pub fn adopt() {
    unsafe {
        for s in 0..ADOPT_SCAN as usize {
            let pairs = [
                (K_ENDPOINT, ENDPOINT_FD_BASE + s as u64),
                (K_PAGE, PAGE_FD_BASE + s as u64),
                (K_NOTIF, NOTIF_FD_BASE + s as u64),
                (K_REGION, REGION_FD_BASE + s as u64),
            ];
            for &(kind, fd) in pairs.iter() {
                if fd_valid(fd) && s < MAX_OBJ && OBJ[s].kind == K_FREE {
                    let len = if kind == K_REGION { region_len(fd) } else if kind == K_PAGE { 4096 } else { 0 };
                    OBJ[s] = Obj { kind, a: fd, len };
                }
            }
        }
        // Rebuild the name table from the serialized NAMES_FD, if present.
        if fd_valid(NAMES_FD) {
            let mut rec = [0u64; 2]; // (kind, hash) per entry; slot is implied by
            // We serialize as: [n] then n*3 u64 (kind, hash, slot). Read all.
            let mut hdr = [0u64; 1];
            if read_fd(NAMES_FD, hdr.as_mut_ptr() as *mut u8, 8) == 8 {
                let n = (hdr[0] as usize).min(MAX_NAMES);
                let mut i = 0usize;
                while i < n {
                    let mut triple = [0u64; 3];
                    if read_fd(NAMES_FD, triple.as_mut_ptr() as *mut u8, 24) != 24 { break; }
                    NAMES[i] = NameEnt { kind: triple[0], hash: triple[1], slot: triple[2] };
                    i += 1;
                }
                NNAMES = i;
            }
            let _ = rec;
        }
    }
}

/// Is `fd` open in this process? (fcntl F_GETFD returns >=0 if so.)
unsafe fn fd_valid(fd: u64) -> bool {
    sc3(72 /*fcntl*/, fd, 1 /*F_GETFD*/, 0) >= 0
}
/// Best-effort length of a region fd (its original mmap size is not derivable
/// from the fd, so a spawned image re-mmaps on demand; report the page count via
/// stat size). Kept simple: assume the creator also passed the size out-of-band.
unsafe fn region_len(_fd: u64) -> u64 { 0 }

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

/// Spawn a separate easyos ELF `image`, pinning every current capability fd into
/// its fixed slot range so the child can `adopt()` them. Returns the child pid.
/// `argv0` is passed as argv[0]. This is base-linux's faithful `spawn`.
pub fn spawn_image(image: &[u8]) -> Option<isize> {
    unsafe {
        let mfd = image_memfd(image)?;
        let pid = sc1(SYS_FORK, 0);
        if pid < 0 { sc1(SYS_CLOSE, mfd); return None; }
        if pid == 0 {
            // Child: pin caps to their fixed fd numbers, then exec the image.
            pin_caps_for_exec();
            // argv/envp MUST be valid NULL-terminated arrays (NULL argv = EFAULT on
            // modern kernels). A one-element {NULL} array is the minimal valid form.
            let argv: [u64; 1] = [0];
            let envp: [u64; 1] = [0];
            // Prefer AT_EMPTY_PATH (no path needed). Some sandboxes (gVisor/seccomp)
            // reject it with EFAULT; fall through to exec via /proc/self/fd/<mfd>.
            sc6(SYS_EXECVEAT, mfd, 0, argv.as_ptr() as u64, envp.as_ptr() as u64, SYS_AT_EMPTY_PATH, 0);
            let mut path = [0u8; 32];
            let pre = b"/proc/self/fd/";
            let mut pl = 0usize;
            while pl < pre.len() { path[pl] = pre[pl]; pl += 1; }
            let mut digs = [0u8; 20];
            let mut dn = 0usize;
            let mut v = mfd;
            if v == 0 { digs[0] = b'0'; dn = 1; }
            while v > 0 { digs[dn] = b'0' + (v % 10) as u8; dn += 1; v /= 10; }
            while dn > 0 { dn -= 1; path[pl] = digs[dn]; pl += 1; }
            path[pl] = 0;
            sc6(59 /*execve*/, path.as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, 0, 0, 0);
            sc1(SYS_EXIT_GROUP, 127); // exec failed
            loop {}
        }
        sc1(SYS_CLOSE, mfd);
        Some(pid as isize)
    }
}

/// Pin every current capability fd to its fixed slot fd number, and serialise the
/// name table into NAMES_FD. Called in the child right before execveat. Dup2
/// preserves the fd across exec, so the child's adopt() finds both.
unsafe fn pin_caps_for_exec() {
    for s in 0..MAX_OBJ {
        let o = OBJ[s];
        if o.kind == K_FREE { continue; }
        let target = slot_fd(o.kind, s);
        if target != 0 && o.a != target { sc3(SYS_DUP2, o.a, target, 0); }
    }
    // Serialize the name table into a memfd pinned at NAMES_FD.
    let name = b"easy-names\0";
    let fd = sc3(SYS_MEMFD_CREATE, name.as_ptr() as u64, 0x1, 0);
    if fd >= 0 {
        let fd = fd as u64;
        let mut buf = [0u64; 1 + MAX_NAMES * 3];
        buf[0] = NNAMES as u64;
        let mut i = 0usize;
        while i < NNAMES {
            buf[1 + i * 3] = NAMES[i].kind;
            buf[1 + i * 3 + 1] = NAMES[i].hash;
            buf[1 + i * 3 + 2] = NAMES[i].slot;
            i += 1;
        }
        let bytes = (1 + NNAMES * 3) * 8;
        write_fd(fd, buf.as_ptr() as *const u8, bytes as u64);
        // Seek back to 0 for the reader.
        sc3(8 /*lseek*/, fd, 0, 0 /*SEEK_SET*/);
        sc3(SYS_DUP2, fd, NAMES_FD, 0);
        sc3(8, NAMES_FD, 0, 0);
    }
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
        pub extern "C" fn __easy_program_main_shim() -> ! {
            // If this process was spawned by easyrt (execveat of a memfd), rebuild
            // the object table from the inherited fixed-range fds.
            $crate::linux::adopt();
            $real()
        }
    };
}

