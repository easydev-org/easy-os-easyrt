//! easyrt — safe Rust user-space runtime for the easyos microkernel.
//!
//! This is the *only* place unsafe lives in user space. It wraps the `int 0x80`
//! syscall ABI behind typed, safe APIs, so servers can be written with
//! `#![forbid(unsafe_code)]`. The unsafe here is small and auditable: raw syscall
//! asm, and the shared-page slice construction (whose safety is documented).
//!
//! Build: `rustc --edition 2021 --target x86_64-unknown-none -C panic=abort
//! -C relocation-model=static ...` (see userland/build.sh). Link with
//! `-Ttext-segment=0x8000000000`, entry `_start`.

#![no_std]
#![allow(dead_code)]

pub mod sys {
    //! Syscall numbers — ABI v2 (seL4/Genode-shaped).
    //!
    //! 25 core syscalls + a single `INVOKE` capability-invocation entrypoint.
    //! Object operations are INVOKE methods (see `m` below); the generic cap
    //! methods (copy/find/...) use a cap slot, and the kernel-root methods
    //! (task control, object creation, cap-table queries) use `INVOKE_ROOT`.
    pub const LOG: u64 = 1;
    pub const EXIT: u64 = 2;
    pub const YIELD: u64 = 3;
    pub const SLEEP: u64 = 4;
    pub const SEND: u64 = 5;
    pub const CALL: u64 = 7;
    pub const REPLY: u64 = 8;
    pub const REPLY_RECV: u64 = 9;
    pub const SENDV: u64 = 10;
    pub const RECVV: u64 = 11;
    pub const RECVV_NB: u64 = 12;
    pub const CALL_TIMEOUT: u64 = 13;
    pub const CALL_STATUS: u64 = 14;
    pub const NOTIFY: u64 = 15;
    pub const WAIT_NOTIFY: u64 = 16;
    pub const NOTIFY_TRY: u64 = 17;
    pub const SELF: u64 = 18;
    pub const INVOKE: u64 = 19;
    pub const CONSOLE_PUT: u64 = 21;
    pub const SPAWN: u64 = 22;
    pub const WAIT: u64 = 23;
    pub const SEND_CAPS: u64 = 24;
    pub const CALLV: u64 = 25;

    /// `INVOKE` slot sentinel for methods addressing the caller's own TCB or
    /// the kernel root (task control, object creation, cap-table queries).
    pub const INVOKE_ROOT: u64 = 0xffff_ffff;

    /// INVOKE method numbers (mirror of kernel src/syscall.rs).
    pub mod m {
        // generic cap methods (any cap slot)
        pub const CAP_COPY: u32 = 0x1001;
        pub const CAP_DERIVE: u32 = 0x1003;
        pub const CAP_REVOKE: u32 = 0x1004;
        pub const CAP_FIND: u32 = 0x1005;
        pub const CAP_OBJID: u32 = 0x1007;
        pub const CAP_LAST: u32 = 0x1008;
        pub const CAP_COUNT: u32 = 0x1009;
        pub const CAP_M_REPLY: u32 = 0x100a;
        // TCB methods (cap = Tcb object)
        pub const TCB_CONFIGURE: u32 = 10;
        pub const TCB_BIND_RUN: u32 = 11;
        // TCB methods (root; target tid is the first argument)
        pub const TCB_SET_PRIORITY: u32 = 61;
        pub const TCB_SET_SCHED_CONTEXT: u32 = 62;
        pub const TCB_TICKS_RUN: u32 = 63;
        pub const TCB_DISABLE_FPU: u32 = 64;
        /// Topology / placement (seL4_TCB_SetAffinity + read-only queries).
        pub const TCB_SET_AFFINITY: u32 = 65;
        pub const TCB_CPU_COUNT: u32 = 66;
        pub const TCB_CORE_ID: u32 = 67;
        pub const TCB_THREAD_CREATE: u32 = 16;
        pub const TCB_THREAD_PARK: u32 = 17;
        pub const TCB_THREAD_UNPARK: u32 = 18;
        pub const TCB_TASK_CREATE: u32 = 19;
        pub const TCB_SPAWN_SUSPEND: u32 = 20;
        pub const TCB_TASK_START: u32 = 21;
        pub const TCB_TASK_ALIVE: u32 = 22;
        pub const TCB_TASK_STATE: u32 = 23;
        pub const TCB_TASK_KILL: u32 = 24;
        pub const TCB_TASK_RESUME: u32 = 25;
        pub const TCB_FAULT_INFO: u32 = 27;
        /// seL4 TCB_SetFaultEndpoint (root method 69; a1=tid, a2=endpoint cap
        /// slot or u64::MAX to clear) and TCB_SetTimeoutEndpoint (70).
        pub const TCB_SET_FAULT_ENDPOINT: u32 = 69;
        pub const TCB_SET_TIMEOUT_ENDPOINT: u32 = 70;
        pub const TCB_MAP_INTO: u32 = 34;
        pub const TCB_SPAWN: u32 = 35;
        // seL4-style minimal task/delegation mechanism
        pub const TCB_CREATE: u32 = 50;
        pub const TCB_SET_TLS: u32 = 53;
        pub const TCB_RESUME: u32 = 54;
        pub const TCB_SET_SPACE: u32 = 55;
        pub const TCB_READ_REGS: u32 = 56;
        pub const TCB_WRITE_REGS: u32 = 57;
        pub const TCB_GET_TLS: u32 = 58;
        pub const TCB_TASK_EXIT_CODE: u32 = 59;
        /// Resume a parked client and block on the handler notification in one
        /// invoke (seL4 ReplyRecv analogue for trap-frame delegation).
        pub const TCB_SET_DELEGATE: u32 = 75;
        /// seL4 TCB_SaveCaller: turn the one-shot reply binding of the last
        /// received Call into a first-class Reply capability in our own table.
        pub const TCB_SAVE_CALLER: u32 = 68;
        // VSpace
        pub const VSPACE_MAP: u32 = 10;
        pub const VSPACE_UNMAP: u32 = 11;
        pub const VSPACE_PROTECT: u32 = 12;
        pub const VSPACE_UNMAP_FRAME: u32 = 13;
        /// Explicit huge-page split (2 MiB -> 512 x 4 KiB, 1 GiB -> 512 x 2 MiB).
        pub const VSPACE_SPLIT: u32 = 14;
        /// Batch map: (frame_slots_ptr, start_va, rights, count 1..=64). One TLB
        /// notification for the batch; all-or-nothing; returns pages mapped or 0.
        pub const VSPACE_MAP_RANGE: u32 = 15;
        /// Batch unmap: (start_va, count 1..=4096). One synchronous shootdown.
        pub const VSPACE_UNMAP_RANGE: u32 = 16;
        /// Batch protect: (start_va, count 1..=4096, rights). One shootdown.
        pub const VSPACE_PROTECT_RANGE: u32 = 17;
        // Frame
        pub const FRAME_MAP: u32 = 10;
        pub const FRAME_UNMAP: u32 = 11;
        // Untyped
        pub const UNTYPED_RETYPE: u32 = 10;
        pub const UNTYPED_SPLIT: u32 = 11;
        pub const UNTYPED_CREATE: u32 = 12;
        // Untyped_Retype object kinds (seL4 Untyped_Retype: every object comes
        // from untyped memory; the retyped capability starts with ALL rights).
        pub const RT_FRAME: u64 = 0;
        pub const RT_TCB: u64 = 1;
        pub const RT_SCHED_CONTEXT: u64 = 2;
        pub const RT_VSPACE: u64 = 3;
        pub const RT_ENDPOINT: u64 = 4;
        pub const RT_NOTIFICATION: u64 = 5;
        pub const RT_REPLY: u64 = 6;
        pub const RT_CNODE: u64 = 7;
        pub const RT_SHARED_PAGE: u64 = 8;
        pub const RT_IRQ_HANDLER: u64 = 9;
        // SchedContext
        pub const SC_CONFIGURE: u32 = 10;
        // SharedRegion
        pub const REGION_MAP: u32 = 10;
        pub const REGION_PHYS: u32 = 11;
        pub const REGION_FRAME: u32 = 12;
        pub const REGION_PAGES: u32 = 13;
        pub const REGION_CREATE: u32 = 14;
        // SharedPage
        pub const PAGE_MAP: u32 = 10;
        pub const PAGE_PHYS: u32 = 11;
        // Device
        pub const DEVICE_MAP: u32 = 10;
        pub const DEVICE_PLATFORM: u32 = 11;
        // IrqHandler (seL4 IRQHandler_*); IRQ_M_GET is the root IRQControl_Get.
        pub const IRQ_GET: u32 = 74;
        pub const IRQ_BIND_NOTIFICATION: u32 = 10;
        pub const IRQ_UNBIND: u32 = 11;
        // Vcpu
        pub const VCPU_CREATE: u32 = 10;
        pub const VCPU_VMWRITE: u32 = 11;
        pub const VCPU_VMREAD: u32 = 12;
        pub const VCPU_RUN: u32 = 13;
        pub const VCPU_EXITINFO: u32 = 14;
        pub const VCPU_CAPMSR: u32 = 15;
        pub const VCPU_SETESI: u32 = 16;
        pub const VCPU_GETGPR: u32 = 17;
        pub const VCPU_SETGPR: u32 = 18;
        pub const VCPU_TRAPIO: u32 = 19;
        pub const VCPU_MSR_PASSTHRU: u32 = 20;
        pub const VCPU_SETMSRSHADOW: u32 = 21;
        // kernel root methods
        // Generic capability method: change the rights/badge of a capability in
        // the caller's own table (windows -> weaker only, no amplification).
        pub const CAP_MUTATE: u32 = 0x100c;
        pub const CAP_DELETE: u32 = 0x100e;
        pub const CAP_KIND: u32 = 0x1010;
        pub const OBJ_MSR: u32 = 43;
    }

    /// Raw syscall with up to 4 arguments.
    #[cfg(not(target_os = "linux"))]
    #[inline]
    pub unsafe fn raw4(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
        crate::baremetal::raw4(n, a, b, c, d)
    }

    /// Raw syscall with up to 3 arguments.
    #[cfg(not(target_os = "linux"))]
    #[inline]
    pub unsafe fn raw3(n: u64, a: u64, b: u64, c: u64) -> u64 {
        crate::baremetal::raw3(n, a, b, c)
    }

    /// Raw syscall with up to 5 arguments (ABI v2: a4 in r8 / x4 / a4).
    #[cfg(not(target_os = "linux"))]
    #[inline]
    pub unsafe fn raw5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
        crate::baremetal::raw5(n, a, b, c, d, e)
    }

    /// base-linux: same numbers, dispatched to real Linux mechanisms.
    #[cfg(target_os = "linux")]
    #[inline]
    pub unsafe fn raw4(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
        crate::linux::dispatch(n, a, b, c, d, 0)
    }
    #[cfg(target_os = "linux")]
    #[inline]
    pub unsafe fn raw3(n: u64, a: u64, b: u64, c: u64) -> u64 {
        crate::linux::dispatch(n, a, b, c, 0, 0)
    }
    #[cfg(target_os = "linux")]
    #[inline]
    pub unsafe fn raw5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
        crate::linux::dispatch(n, a, b, c, d, e)
    }

    /// Build the `a0` word for an INVOKE on a capability slot.
    #[inline]
    pub const fn inv(slot: u64, method: u32) -> u64 {
        (slot & 0xffff_ffff) | ((method as u64) << 32)
    }
    /// Build the `a0` word for an INVOKE root (self/TCB/kernel) method.
    #[inline]
    pub const fn inv_root(method: u32) -> u64 {
        INVOKE_ROOT | ((method as u64) << 32)
    }

    /// INVOKE with 1..4 arguments after the a0 selector word.
    ///
    /// The 5th argument travels in `r8` (x86_64) / `x4` (aarch64) / `a4`
    /// (riscv64); the kernel's trap shims read it from the saved frame.
    #[inline]
    pub unsafe fn invoke(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
        raw5(INVOKE, a0, a1, a2, a3, a4)
    }
    #[inline]
    pub unsafe fn invoke0(a0: u64) -> u64 { invoke(a0, 0, 0, 0, 0) }
    #[inline]
    pub unsafe fn invoke1(a0: u64, a1: u64) -> u64 { invoke(a0, a1, 0, 0, 0) }
    #[inline]
    pub unsafe fn invoke2(a0: u64, a1: u64, a2: u64) -> u64 { invoke(a0, a1, a2, 0, 0) }
    #[inline]
    pub unsafe fn invoke3(a0: u64, a1: u64, a2: u64, a3: u64) -> u64 { invoke(a0, a1, a2, a3, 0) }
    #[inline]
    pub unsafe fn invoke4(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 { invoke(a0, a1, a2, a3, a4) }
}

/// Bare-metal syscall entry per CPU architecture (the only arch-specific code).
#[cfg(not(target_os = "linux"))]
pub mod baremetal;

pub use sys as nr;

/// Cross-world entry point. A program writes its entry as `fn main() -> !` and
/// declares `easyrt::easy_entry!(main);` at module scope. On the microkernel this
/// emits `_start` forwarding to `main` (the kernel jumps to `_start` with a ready
/// stack). On the base-linux target the Linux variant (in `linux.rs`) emits a
/// stack-realigning `_start` shim + `adopt()`; see docs/base-linux.md.
#[cfg(not(target_os = "linux"))]
#[macro_export]
macro_rules! easy_entry {
    ($real:ident) => {
        #[export_name = "_start"]
        pub extern "C" fn __easy_program_start_shim() -> ! { $real() }
    };
}

/// base-linux backend: only compiled for the Linux user-space target. Everything
/// else (the microkernel target) uses the `int 0x80` bodies above.
#[cfg(target_os = "linux")]
pub mod linux;

/// Panic handler for no_std user programs: log and exit non-zero (a faulting
/// server must not take the system down; the kernel kills only this task).
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { sys::raw3(sys::LOG, 0xDEAD_0000, 0, 0) };
    unsafe { sys::raw3(sys::EXIT, 1, 0, 0) };
    loop {}
}

// ---- Safe wrappers (servers call these; no unsafe needed above this line) ----

/// Emit a diagnostic tag to the kernel log (SYS_LOG).
pub fn log(tag: u64) {
    unsafe { sys::raw3(sys::LOG, tag, 0, 0) };
}

/// Write one character to the console (kernel arch primitive).
pub fn console_put(c: u8) {
    unsafe { sys::raw3(sys::CONSOLE_PUT, c as u64, 0, 0) };
}

/// Write a string via the one-byte console primitive (policy stays in user space:
/// callers own buffering/serialization; this is just the sink).
pub fn console_write(s: &[u8]) {
    for &b in s {
        console_put(b);
    }
}

/// Exit the current task with `code`.
pub fn exit(code: i64) -> ! {
    unsafe { sys::raw3(sys::EXIT, code as u64, 0, 0) };
    loop {}
}

/// Yield the CPU.
pub fn yield_now() {
    unsafe { sys::raw3(sys::YIELD, 0, 0, 0) };
}

/// Sleep `ticks` timer ticks.
pub fn sleep(ticks: u64) {
    unsafe { sys::raw3(sys::SLEEP, ticks, 0, 0) };
}

/// Blocking send of a single word to endpoint `ep` (no cap transfer).
pub fn send(ep: u64, word: u64) {
    unsafe { sys::raw3(sys::SEND, ep, word, u64::MAX) };
}

/// Blocking receive of one word from endpoint `ep` (via SYS_RECVV). Also
/// records the sender's badge (seL4 seL4_Recv badge; see `msg_badge`).
pub fn recv(ep: u64) -> u64 {
    let mut out = [0u64; 1];
    let mut badge = [0u64; 1];
    let n = unsafe { sys::raw4(sys::RECVV, ep, out.as_mut_ptr() as u64, 1, badge.as_mut_ptr() as u64) };
    if n != u64::MAX && n != 0 { unsafe { LAST_BADGE = badge[0]; } }
    if n == u64::MAX { u64::MAX } else if n == 0 { 0 } else { out[0] }
}

/// Blocking send of multiple words (up to MSG_WORDS) to endpoint `ep`.
pub fn sendv(ep: u64, words: &[u64]) {
    unsafe { sys::raw3(sys::SENDV, ep, words.as_ptr() as u64, words.len() as u64) };
}

/// Badge of the sender of the most recently received message (seL4 capability
/// badge delivered by the receive itself; replaces the old OBJ_MSG_BADGE query).
static mut LAST_BADGE: u64 = 0;

/// Blocking receive of up to `out.len()` words into `out`; returns the count.
pub fn recvv(ep: u64, out: &mut [u64]) -> usize {
    let mut badge = [0u64; 1];
    let n = unsafe { sys::raw4(sys::RECVV, ep, out.as_mut_ptr() as u64, out.len() as u64, badge.as_mut_ptr() as u64) } as usize;
    if n != 0 && n != usize::MAX { unsafe { LAST_BADGE = badge[0]; } }
    n
}

/// NON-BLOCKING receive attempt: returns the count copied, or 0 if no sender is
/// waiting. Never blocks — lets a server multiplex several endpoints in one loop.
pub fn recvv_nb(ep: u64, out: &mut [u64]) -> usize {
    let mut badge = [0u64; 1];
    let n = unsafe { sys::raw4(sys::RECVV_NB, ep, out.as_mut_ptr() as u64, out.len() as u64, badge.as_mut_ptr() as u64) } as usize;
    if n != 0 && n != usize::MAX { unsafe { LAST_BADGE = badge[0]; } }
    n
}

// ---- Virtualization mechanism (drives ring-0 VT-x; all guest policy is ours) ----
pub fn vcpu_create() -> Option<usize> {
    let s = unsafe { sys::invoke0(sys::inv_root(sys::m::VCPU_CREATE)) };
    if s == u64::MAX { None } else { Some(s as usize) }
}
pub fn vcpu_vmwrite(slot: usize, field: u32, value: u64) -> bool {
    (unsafe { sys::invoke2(sys::inv(slot as u64, sys::m::VCPU_VMWRITE), field as u64, value) }) == 0
}
pub fn vcpu_vmread(slot: usize, field: u32) -> u64 {
    unsafe { sys::invoke1(sys::inv(slot as u64, sys::m::VCPU_VMREAD), field as u64) }
}
pub fn vcpu_run(slot: usize) -> u64 {
    unsafe { sys::invoke0(sys::inv(slot as u64, sys::m::VCPU_RUN)) }
}
pub fn vcpu_exitinfo(slot: usize, which: u64) -> u64 {
    unsafe { sys::invoke1(sys::inv(slot as u64, sys::m::VCPU_EXITINFO), which) }
}
pub fn vcpu_capmsr(slot: usize, msr: u32) -> u64 {
    unsafe { sys::invoke1(sys::inv(slot as u64, sys::m::VCPU_CAPMSR), msr as u64) }
}
pub fn vcpu_setesi(slot: usize, val: u64) -> bool { (unsafe { sys::invoke1(sys::inv(slot as u64, sys::m::VCPU_SETESI), val) }) == 0 }
/// Read a guest GPR (idx: Intel order rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8..r15)
/// captured at the last VM-exit. Pure mechanism.
pub fn vcpu_getgpr(slot: usize, idx: u64) -> u64 {
    unsafe { sys::invoke1(sys::inv(slot as u64, sys::m::VCPU_GETGPR), idx) }
}
/// Set a guest GPR (loaded at the next VM-entry).
pub fn vcpu_setgpr(slot: usize, idx: u64, val: u64) {
    unsafe { sys::invoke2(sys::inv(slot as u64, sys::m::VCPU_SETGPR), idx, val) };
}
/// Generic host MSR read (mechanism, ring-0 in kernel).
pub fn msr_read(msr: u32) -> u64 {
    unsafe { sys::invoke2(sys::inv_root(sys::m::OBJ_MSR), 0, msr as u64) }
}
/// Generic host MSR write (mechanism).
pub fn msr_write(msr: u32, val: u64) {
    unsafe { sys::invoke2(sys::inv_root(sys::m::OBJ_MSR), 1, (msr as u64) | (val << 32)) };
}
/// Trap (or pass) an I/O port in the VMCS I/O bitmap (mechanism).
pub fn vcpu_trapio(slot: usize, port: u16, trap: bool) {
    unsafe { sys::invoke2(sys::inv(slot as u64, sys::m::VCPU_TRAPIO), port as u64, trap as u64) };
}
/// Stop intercepting `msr` in the VMCS MSR bitmap so L0 virtualizes it natively
/// (needed for GS_BASE/KERNEL_GS_BASE so the guest's swapgs works).
pub fn vcpu_msr_passthru(slot: usize, msr: u32) {
    unsafe { sys::invoke1(sys::inv(slot as u64, sys::m::VCPU_MSR_PASSTHRU), msr as u64) };
}
/// Set guest GS/KERNEL_GS/FS base shadow (which: 0=GS,1=KERNEL_GS,2=FS).
pub fn vcpu_setmsrshadow(slot: usize, which: u32, val: u64) {
    unsafe { sys::invoke2(sys::inv(slot as u64, sys::m::VCPU_SETMSRSHADOW), which as u64, val) };
}



/// Slot of the most recently received transferred capability, or -1.
pub fn last_cap_slot() -> i64 {
    (unsafe { sys::invoke0(sys::inv_root(sys::m::CAP_LAST)) }) as i64
}

/// Allocate a fresh object of untyped retype kind `kind` with exactly `rights`
/// (seL4 model: every kernel object is retyped from an untyped region; the
/// retyped capability starts with ALL rights and is then weakened to `rights`
/// with CAP_MUTATE). The backing untyped regions are kept alive in a small
/// bump-allocated arena; destroying an object returns its page to the untyped
/// bitmap so a wrapped cursor can retype it again.
fn make_object(kind: u64, rights: u8) -> Option<usize> {
    // Large enough for real linuxserver workloads (jq creates 5129 live Frames):
    // 1024 arenas x 64 pages = 65536 object slots. Arenas are allocated large
    // (64 pages) and fall back to 32/16/8/4/2/1 under PMM fragmentation.
    const MAX_ARENAS: usize = 1024;
    const ARENA_PAGES: u64 = 64;
    static mut ARENAS: [usize; MAX_ARENAS] = [usize::MAX; MAX_ARENAS];
    static mut ACAP: [u64; MAX_ARENAS] = [0; MAX_ARENAS];
    static mut CURSOR: usize = 0;
    let total = MAX_ARENAS * (ARENA_PAGES as usize);
    let mut new_arena = false;
    for _ in 0..total {
        let idx = unsafe { CURSOR };
        unsafe { CURSOR = (CURSOR + 1) % total; }
        let ai = idx / (ARENA_PAGES as usize);
        let page = (idx % (ARENA_PAGES as usize)) as u64;
        let u = unsafe { ARENAS[ai] };
        if u == usize::MAX || unsafe { ACAP[ai] } == 0 {
            // Allocate a new arena (largest contiguous run that fits).
            let mut cap = ARENA_PAGES;
            let mut nu = untyped_create(ARENA_PAGES);
            if nu.is_none() { nu = untyped_create(32); cap = 32; }
            if nu.is_none() { nu = untyped_create(16); cap = 16; }
            if nu.is_none() { nu = untyped_create(8); cap = 8; }
            if nu.is_none() { nu = untyped_create(4); cap = 4; }
            if nu.is_none() { nu = untyped_create(2); cap = 2; }
            if nu.is_none() { nu = untyped_create(1); cap = 1; }
            let nu = match nu { Some(s) => s, None => return None };
            unsafe { ARENAS[ai] = nu; ACAP[ai] = cap; }
            unsafe { CURSOR = ai * (ARENA_PAGES as usize); } // retry this arena at page 0
            continue;
        }
        if page >= unsafe { ACAP[ai] } { continue; }
        let c = unsafe {
            sys::invoke3(sys::inv(u as u64, sys::m::UNTYPED_RETYPE), page * FRAME_SIZE_4K, kind, 0)
        };
        if c == u64::MAX {
            // The page is occupied (or the arena cap slot became stale). Only on
            // failure check whether the arena is still an Untyped cap; if stale,
            // drop it so a fresh arena is allocated on the next pass. This keeps
            // the hot path to 2 invokes (retype + mutate) instead of 3.
            if unsafe { sys::invoke1(sys::inv(u as u64, sys::m::CAP_KIND), u as u64) } != 7 {
                unsafe { ARENAS[ai] = usize::MAX; ACAP[ai] = 0; }
                let _ = new_arena;
                new_arena = true;
            }
            continue;
        }
        // Weaken the retyped cap to the caller's requested rights (no amplification).
        if rights != 0 && unsafe { sys::invoke2(sys::inv(c, sys::m::CAP_MUTATE), rights as u64, u64::MAX) } != 0 {
            return None;
        }
        return Some(c as usize);
    }
    None
}

#[cfg(not(target_os = "linux"))]
const KIND_ENDPOINT: u64 = sys::m::RT_ENDPOINT;
#[cfg(target_os = "linux")]
const KIND_ENDPOINT: u64 = sys::m::RT_ENDPOINT;
#[cfg(not(target_os = "linux"))]
const KIND_SHARED_PAGE: u64 = sys::m::RT_SHARED_PAGE;
#[cfg(target_os = "linux")]
const KIND_SHARED_PAGE: u64 = sys::m::RT_SHARED_PAGE;
#[cfg(not(target_os = "linux"))]
const KIND_NOTIFICATION: u64 = sys::m::RT_NOTIFICATION;
#[cfg(target_os = "linux")]
const KIND_NOTIFICATION: u64 = sys::m::RT_NOTIFICATION;
#[cfg(not(target_os = "linux"))]
const KIND_FRAME: u64 = sys::m::RT_FRAME;
#[cfg(target_os = "linux")]
const KIND_FRAME: u64 = sys::m::RT_FRAME;
#[cfg(not(target_os = "linux"))]
const KIND_VSPACE: u64 = sys::m::RT_VSPACE;
#[cfg(target_os = "linux")]
const KIND_VSPACE: u64 = sys::m::RT_VSPACE;

/// Create an Endpoint object; returns its capability slot, or None.
pub fn create_endpoint(rights: u8) -> Option<usize> {
    make_object(KIND_ENDPOINT, rights)
}

/// Create a SharedPage object; returns its capability slot, or None. Map it with
/// `map_shared` to get a writable/readable view (one 4 KiB frame).
pub fn create_shared_page(rights: u8) -> Option<usize> {
    make_object(KIND_SHARED_PAGE, rights)
}

/// Send `word` on `ep` transferring the capability in `cap_slot`. Used to hand a
/// capability to a peer over IPC (the reply of a capability-bearing RPC).
pub fn send_cap(ep: u64, word: u64, cap_slot: usize) {
    let slots = [cap_slot as u64];
    unsafe { sys::raw4(sys::SEND_CAPS, ep, word, slots.as_ptr() as u64, 1) };
}


/// Atomic Call: send `word` on `send_ep`, receive the reply on `reply_ep`.
pub fn call(send_ep: u64, reply_ep: u64, word: u64) -> u64 {
    unsafe { sys::raw3(sys::CALL, send_ep, reply_ep, word) }
}

/// Call status codes returned by `call_status()` — synced with the kernel's
/// CALL_STATUS_* constants.
pub const CALL_OK: u32 = 0;
pub const CALL_PEER_DIED: u32 = 1;
pub const CALL_TIMEOUT: u32 = 2;

/// A checked Call result: `Ok(word)` on a real reply, or `Err(status)` when the
/// server died / the deadline elapsed (the kernel then returned u64::MAX).
pub type CallResult = Result<u64, u32>;

/// Call that fails cleanly instead of blocking forever: returns the reply word, or
/// `u64::MAX` if the peer died or `timeout_ticks` elapsed. Pair with
/// `call_status()` to distinguish "the server returned 0xFFFF..." from an error.
pub(crate) fn call_timeout(send_ep: u64, reply_ep: u64, word: u64, timeout_ticks: u64) -> u64 {
    unsafe { sys::raw4(sys::CALL_TIMEOUT, send_ep, reply_ep, word, timeout_ticks) }
}

/// Why the last Call returned: `CALL_OK` (real reply), `CALL_PEER_DIED`, or
/// `CALL_TIMEOUT`. Zero-cost; reads the TCB's stamped status.
pub fn call_status() -> u32 {
    (unsafe { sys::raw3(sys::CALL_STATUS, 0, 0, 0) }) as u32
}

/// Checked Call: `Err(CALL_PEER_DIED | CALL_TIMEOUT)` on a synthesized failure,
/// `Ok(word)` when the server really replied. THE recommended client entrypoint —
/// it makes "the service crashed / hung" a normal, recoverable error rather than a
/// permanent block (the liveness guarantee the SDK now provides).
pub fn call_checked(send_ep: u64, reply_ep: u64, word: u64, timeout_ticks: u64) -> CallResult {
    let w = call_timeout(send_ep, reply_ep, word, timeout_ticks);
    let st = call_status();
    if st == CALL_OK {
        Ok(w)
    } else {
        Err(st)
    }
}

/// Is task `tid` still alive? A server uses this to reap a per-client session whose
/// client crashed without sending CLOSE (no leaked session slots).
pub fn task_alive(tid: usize) -> bool {
    (unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_TASK_ALIVE), tid as u64) }) == 1
}

/// Raw task state: 0 unused, 1 runnable, 2 blocked, 3 dead, 4 faulted. A supervisor
/// uses this to tell a faulted (restartable) service from a cleanly-dead one.
pub fn task_state(tid: usize) -> u8 {
    (unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_TASK_STATE), tid as u64) }) as u8
}
pub const TASK_UNUSED: u8 = 0;
pub const TASK_RUNNABLE: u8 = 1;
pub const TASK_BLOCKED: u8 = 2;
pub const TASK_DEAD: u8 = 3;
pub const TASK_FAULTED: u8 = 4;

/// Non-blocking notification consume: the pending bits on the Notification cap in
/// `notif_slot`, or 0 if none. Lets a supervisor poll for faults in its own loop
/// (alongside non-blocking endpoint receives) instead of blocking on one source.
pub fn notify_try(notif_slot: usize) -> u64 {
    unsafe { sys::raw3(sys::NOTIFY_TRY, notif_slot as u64, 0, 0) }
}

/// seL4-style Call carrying ONE input capability + the op word, returns the reply
/// word. The server receives the cap (last_cap_slot) and replies to THIS caller
/// via the kernel one-shot reply binding. Used for dataspace READ_INTO/WRITE_FROM.
// SAFETY: SYS_CALLV reads a CallDescRaw we fully initialise here.


/// Reply to the caller of the last received `Call` via the kernel's one-shot
/// reply capability. No endpoint argument — the destination is fixed to the
/// actual caller, so a server cannot reply to an arbitrary endpoint. Returns true
/// if a call was pending (single use).
pub fn reply(word: u64) -> bool {
    (unsafe { sys::raw3(sys::REPLY, word, 0, 0) }) == 0
}

/// seL4 TCB_SaveCaller: consume the implicit one-shot reply binding of the last
/// received Call/fault message and save it as a first-class Reply capability in
/// our own capability table. Returns its cap slot, or None if there is no
/// pending reply. Reply later with `reply_cap(slot, word)`.
pub fn save_caller() -> Option<usize> {
    let r = unsafe { sys::invoke0(sys::inv_root(sys::m::TCB_SAVE_CALLER)) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Reply through a saved one-shot Reply capability (seL4 CNode_Invoke on a Reply
/// object). Delivers `word` to the caller that was saved by `save_caller` and
/// consumes the Reply capability. Returns true if the reply was delivered.
pub fn reply_cap(cap_slot: usize, word: u64) -> bool {
    (unsafe { sys::invoke1(sys::inv(cap_slot as u64, sys::m::CAP_M_REPLY), word) }) == 0
}

/// Create `pages` pages of untyped memory; returns a cap slot to the region
/// (READ|WRITE|GRANT). Carve frames from it with `untyped_retype_frame`.
pub fn untyped_create(pages: u64) -> Option<usize> {
    let r = unsafe { sys::invoke1(sys::inv_root(sys::m::UNTYPED_CREATE), pages) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Carve a 4 KiB Frame from untyped `untyped_slot` at byte `offset`; returns a
/// Frame cap slot (map it with `map_frame`).
pub fn untyped_retype_frame(untyped_slot: usize, offset: u64) -> Option<usize> {
    let r = unsafe { sys::invoke2(sys::inv(untyped_slot as u64, sys::m::UNTYPED_RETYPE), offset, 0) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Frame object sizes (bytes) for seL4-style sized frames.
pub const FRAME_SIZE_4K: u64 = 4096;
pub const FRAME_SIZE_2M: u64 = 0x20_0000;
pub const FRAME_SIZE_1G: u64 = 0x4000_0000;

/// Carve a Frame of `size` bytes (4096 / 2 MiB / 1 GiB) from untyped
/// `untyped_slot` at byte `offset` (aligned to `size`); returns its Frame cap
/// slot. Map it with `vspace_map_rights` at a VA aligned to `size`.
pub fn untyped_retype_frame_sized(untyped_slot: usize, offset: u64, size: u64) -> Option<usize> {
    let r = unsafe {
        sys::invoke3(sys::inv(untyped_slot as u64, sys::m::UNTYPED_RETYPE), offset, 0, size)
    };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Retype a first-class TCB object (type=1) from untyped at `offset`.
pub fn untyped_retype_tcb(untyped_slot: usize, offset: u64) -> Option<usize> {
    let r = unsafe { sys::invoke2(sys::inv(untyped_slot as u64, sys::m::UNTYPED_RETYPE), offset, 1) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Retype a first-class SchedContext object (type=2) from untyped at `offset`.
pub fn untyped_retype_sched_context(untyped_slot: usize, offset: u64) -> Option<usize> {
    let r = unsafe { sys::invoke2(sys::inv(untyped_slot as u64, sys::m::UNTYPED_RETYPE), offset, 2) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Split a child Untyped object from a parent untyped (hierarchical retype):
/// `pages` pages at byte `offset`. Returns the child untyped cap slot. Pages are
/// returned to the parent when the child is destroyed.
pub fn untyped_split(parent_slot: usize, offset: u64, pages: u64) -> Option<usize> {
    let r = unsafe { sys::invoke2(sys::inv(parent_slot as u64, sys::m::UNTYPED_SPLIT), offset, pages) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Retype a first-class VSpace object (type=3) from untyped at `offset`.
pub fn untyped_retype_vspace(untyped_slot: usize, offset: u64) -> Option<usize> {
    let r = unsafe { sys::invoke2(sys::inv(untyped_slot as u64, sys::m::UNTYPED_RETYPE), offset, 3) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Map a Frame cap into a VSpace object at `vaddr` (through the VSpace cap).
pub fn vspace_map(vspace_slot: usize, frame_slot: usize, vaddr: u64) -> bool {
    (unsafe { sys::invoke2(sys::inv(vspace_slot as u64, sys::m::VSPACE_MAP), frame_slot as u64, vaddr) }) == 0
}

/// Unmap a Frame cap's page from a VSpace object; returns cleared-mapping count.
pub fn vspace_unmap(vspace_slot: usize, frame_slot: usize) -> u64 {
    unsafe { sys::invoke1(sys::inv(vspace_slot as u64, sys::m::VSPACE_UNMAP), frame_slot as u64) }
}

/// Configure a retyped TCB object with its entry point and stack top.
pub fn tcb_configure(tcb_slot: usize, entry: u64, stack: u64) -> bool {
    (unsafe { sys::invoke2(sys::inv(tcb_slot as u64, sys::m::TCB_CONFIGURE), entry, stack) }) == 0
}

/// Configure a retyped SchedContext object with budget/period (ticks).
pub fn sc_configure(sc_slot: usize, budget: u64, period: u64) -> bool {
    (unsafe { sys::invoke2(sys::inv(sc_slot as u64, sys::m::SC_CONFIGURE), budget, period) }) == 0
}

/// Bind a retyped TCB + SchedContext to task `target` (applies the SC's
/// budget/period to it). Returns true on success.
pub fn tcb_bind_run(tcb_slot: usize, sc_slot: usize, target: usize) -> bool {
    (unsafe { sys::invoke2(sys::inv(tcb_slot as u64, sys::m::TCB_BIND_RUN), sc_slot as u64, target as u64) }) == 0
}

/// This task's own id.
pub fn self_tid() -> u64 {
    unsafe { sys::raw3(sys::SELF, 0, 0, 0) }
}

/// Map a Frame cap into this task; returns the VA (page-aligned), or None.
pub fn map_frame(frame_slot: usize) -> Option<usize> {
    let r = unsafe { sys::invoke0(sys::inv(frame_slot as u64, sys::m::FRAME_MAP)) };
    if r == u64::MAX || r == 0 { None } else { Some(r as usize) }
}

/// Unmap a Frame cap's physical page from this task (VSpace unmap); returns the
/// number of mappings cleared, or u64::MAX on error.
pub fn unmap_frame(frame_slot: usize) -> u64 {
    unsafe { sys::invoke0(sys::inv(frame_slot as u64, sys::m::FRAME_UNMAP)) }
}

/// Carve a SharedRegion of `pages` pages from untyped `untyped_slot` at byte
/// `offset` (seL4-style: the caller supplies the memory). Returns a region cap
/// slot. This is the untyped-backed form of region creation.
pub fn region_create_from_untyped(untyped_slot: usize, offset: u64, pages: u64) -> Option<usize> {
    let r = unsafe {
        sys::invoke3(sys::inv_root(sys::m::REGION_CREATE), pages, untyped_slot as u64, offset)
    };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Map the shared page behind `cap_slot`; returns the base address, or None.
pub fn map_shared(cap_slot: usize) -> Option<usize> {
    let va = unsafe { sys::invoke0(sys::inv(cap_slot as u64, sys::m::PAGE_MAP)) };
    if va == u64::MAX || va == 0 {
        None
    } else {
        Some(va as usize)
    }
}

/// Map a SharedRegion capability `cap_slot` into this task; returns its base VA.
pub fn region_map(cap_slot: usize) -> Option<usize> {
    let va = unsafe { sys::invoke0(sys::inv(cap_slot as u64, sys::m::REGION_MAP)) };
    if va == u64::MAX || va == 0 {
        None
    } else {
        Some(va as usize)
    }
}

/// Mint a Device capability for virtio-mmio slot `slot` into this task; returns
/// the cap slot, or None.
pub fn platform_device(slot: u64) -> Option<usize> {
    let s = unsafe { sys::invoke1(sys::inv_root(sys::m::DEVICE_PLATFORM), slot) };
    if s == u64::MAX { None } else { Some(s as usize) }
}

/// Map a Device capability's MMIO window into this task; returns the base VA.
pub fn device_map(cap_slot: usize) -> Option<usize> {
    let va = unsafe { sys::invoke0(sys::inv(cap_slot as u64, sys::m::DEVICE_MAP)) };
    if va == u64::MAX || va == 0 { None } else { Some(va as usize) }
}

/// Physical base of a SharedPage/Region capability `cap_slot` (for DMA); returns
/// 0 on failure.
pub fn shared_phys(cap_slot: usize) -> u64 {
    unsafe { sys::invoke0(sys::inv(cap_slot as u64, sys::m::PAGE_PHYS)) }
}

/// Physical base of a SharedRegion capability `cap_slot` (for DMA); returns 0 on
/// failure.
pub fn region_phys(cap_slot: usize) -> u64 {
    unsafe { sys::invoke0(sys::inv(cap_slot as u64, sys::m::REGION_PHYS)) }
}

/// Host-physical address of page `p` of a SharedRegion capability. Uniform for
/// contiguous and non-contiguous (scatter) regions — lets a VMM build a page-level
/// EPT over a guest RAM region that is not physically contiguous (issue #1).
pub fn region_frame(cap_slot: usize, p: usize) -> u64 {
    unsafe { sys::invoke1(sys::inv(cap_slot as u64, sys::m::REGION_FRAME), p as u64) }
}

/// Number of 4 KiB pages in a SharedRegion capability (`cap_slot`), or 0 on
/// error. Lets a VMM size its EPT to the actual guest-RAM region it was granted.
pub fn region_pages(cap_slot: usize) -> usize {
    unsafe { sys::invoke0(sys::inv(cap_slot as u64, sys::m::REGION_PAGES)) as usize }
}

/// Create a shared region that does NOT require a physically contiguous run: the
/// kernel backs it with individual frames. Prefer this for large guest RAM.
/// Returns the region cap slot, or None.
pub fn region_create_scatter(pages: u64) -> Option<usize> {
    if pages == 0 { return None; }
    let r = unsafe { sys::invoke3(sys::inv_root(sys::m::REGION_CREATE), pages, u64::MAX, 0) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// A shared page mapped into this task. Constructing one requires a cap slot that
/// A bounded variable-length byte buffer carried inside an RPC message — the
/// safe analogue of Genode's Rpc_in_buffer/Rpc_out_buffer. Up to BUFFER_MAX
/// bytes travel in the multi-word message itself; larger data should use a
/// shared page (zero-copy) instead.
pub(crate) const BUFFER_MAX: usize = (MSG_WORDS - 1) * 8; // 56 bytes

#[derive(Clone, Copy)]
pub(crate) struct Buffer {
    data: [u8; BUFFER_MAX],
    len: usize,
}

impl Buffer {
    pub const fn new() -> Buffer {
        Buffer { data: [0; BUFFER_MAX], len: 0 }
    }
    pub fn from_bytes(s: &[u8]) -> Buffer {
        let mut b = Buffer::new();
        let n = s.len().min(BUFFER_MAX);
        b.data[..n].copy_from_slice(&s[..n]);
        b.len = n;
        b
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }
    pub fn len(&self) -> usize {
        self.len
    }
}

/// refers to a SharedPage; the resulting `bytes`/`bytes_mut` are safe to use for
/// the life of the `SharedPage` (the kernel keeps the frame mapped until the
/// task exits). The single unsafe (raw pointer) is here, with its invariant:
/// the kernel guarantees the mapping is valid and page-sized.
pub struct SharedPage {
    base: *mut u8,
    len: usize,
}

impl SharedPage {
    /// Map a shared-page capability (slot) into this task. `len` is the usable
    /// byte count (page size = 4096).
    pub fn map(cap_slot: usize, len: usize) -> Option<SharedPage> {
        let base = map_shared(cap_slot)? as *mut u8;
        Some(SharedPage { base, len })
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the kernel mapped a valid page at `base` for at least `len`.
        unsafe { core::slice::from_raw_parts(self.base, self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above; exclusive access via &mut self.
        unsafe { core::slice::from_raw_parts_mut(self.base, self.len) }
    }

    pub fn base(&self) -> usize {
        self.base as usize
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

/// Spawn a child from an ELF image in this task's memory. Returns child tid.
pub fn spawn(image: &[u8]) -> Option<usize> {
    let t = unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_SPAWN), image.as_ptr() as u64, image.len() as u64) };
    if t == u64::MAX {
        None
    } else {
        Some(t as usize)
    }
}

/// Spawn a child that is fully constructed but STOPPED (not on any run queue). The
/// caller can grant it capabilities (including name-based session routing) and then
/// call `start_task` to release it. This is how a resource manager (init) wires a
/// child before it runs — eliminating the boot race where a child executes before
/// its capabilities are granted.
pub fn spawn_suspended(image: &[u8]) -> Option<usize> {
    let t = unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_SPAWN_SUSPEND), image.as_ptr() as u64, image.len() as u64) };
    if t == u64::MAX { None } else { Some(t as usize) }
}

/// Release a suspended task so it starts running. Returns true if it was suspended.
pub fn start_task(tid: usize) -> bool {
    (unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_TASK_START), tid as u64) }) == 1
}

// ---- Syscall/fault delegation via the seL4 fault endpoint ----------------
// A task with a fault endpoint (TCB.SetFaultEndpoint) delivers every user fault
// to it as a one-shot IPC Call carrying the faulting tid as the message badge.
// With syscall delegation enabled (TCB.SetDelegate) its syscalls are saved into
// the TCB register context and delivered the same way with word 0 = 3. The
// handler reads/edits registers with read_regs/write_regs (seL4 TCB
// Read/WriteRegisters) and answers with `reply` to resume the task.

/// Fault-endpoint message kinds (word 0 of the fault Call message, kernel
/// FAULT_KIND_*).
pub const FAULT_VM: u64 = 1;
pub const FAULT_USER: u64 = 2;
pub const FAULT_SYSCALL: u64 = 3;

/// Register indices inside the TCB register context, per architecture.
pub mod reg {
    #[cfg(target_arch = "x86_64")]
    pub mod x86 {
        pub const RAX: usize = 14; pub const RIP: usize = 17;
        pub const RDI: usize = 9; pub const RSI: usize = 10; pub const RDX: usize = 11;
        pub const R10: usize = 5; pub const R8: usize = 7;
    }
    #[cfg(target_arch = "aarch64")]
    pub mod arm {
        pub const X0: usize = 0; pub const X1: usize = 1; pub const X2: usize = 2;
        pub const X3: usize = 3; pub const X4: usize = 4; pub const X8: usize = 8;
        pub const ELR: usize = 31;
    }
    #[cfg(target_arch = "riscv64")]
    pub mod rv {
        pub const A0: usize = 9; pub const A1: usize = 10; pub const A2: usize = 11;
        pub const A7: usize = 16; pub const MEPC: usize = 31;
    }
}

/// Enable (or clear) syscall delegation for task `tid`: its syscalls are saved
/// into the TCB register context and delivered to its fault endpoint as kind-3
/// messages (seL4-style OS-server syscall delegation).
pub fn set_delegate(tid: usize, on: bool) -> bool {
    (unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_SET_DELEGATE), tid as u64, on as u64) }) == 0
}

/// Set a task's TLS base (x86 FS_BASE / aarch64 TPIDR_EL0 / riscv tp).
pub fn set_tls(tid: usize, base: u64) -> bool {
    (unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_SET_TLS), tid as u64, base) }) == 0
}

/// Resume a task parked on a delegated syscall/fault (after editing its TCB
/// register context). Prefer replying to the fault-endpoint message (`reply`),
/// which consumes the handler's one-shot reply capability; this is the
/// explicit TCB_Resume form. Returns true if the task was parked.
pub fn resume_task(tid: usize) -> bool {
    (unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_RESUME), tid as u64) }) == 1
}

/// Read the full TCB register context of a delegated/faulted task into `out`
/// (seL4 TCB.ReadRegisters). Returns the number of words copied, or None.
pub fn read_regs(tid: usize, out: &mut [u64]) -> Option<usize> {
    let n = out.len().min(64);
    let r = unsafe { sys::invoke3(sys::inv_root(sys::m::TCB_READ_REGS), tid as u64, out.as_mut_ptr() as u64, n as u64) };
    if r == u64::MAX { None } else { Some(n.min(r as usize)) }
}

/// Write the full TCB register context of a delegated/faulted task from `words`
/// (seL4 TCB.WriteRegisters). Also seeds the initial register context of a
/// fresh task before its first start. Returns the number of words written.
pub fn write_regs(tid: usize, words: &[u64]) -> Option<usize> {
    let n = words.len().min(64);
    let r = unsafe { sys::invoke3(sys::inv_root(sys::m::TCB_WRITE_REGS), tid as u64, words.as_ptr() as u64, n as u64) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// User TLS base of a task (x86 FS_BASE / aarch64 TPIDR_EL0 / riscv tp).
pub fn get_tls(tid: usize) -> Option<u64> {
    let r = unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_GET_TLS), tid as u64) };
    if r == u64::MAX { None } else { Some(r) }
}

/// Exit code of a dead task (non-blocking); None while alive.
pub fn task_exit_code(tid: usize) -> Option<u64> {
    let r = unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_TASK_EXIT_CODE), tid as u64) };
    if r == u64::MAX { None } else { Some(r) }
}

/// Create a task in an existing VSpace (cap slot) — the caller builds the
/// address space from Frames with `vspace_map`, then creates the TCB bound to
/// it. The task starts suspended; wire caps and call `resume_task`/`start_task`.
pub fn create_task_in_vspace(vspace_slot: usize, entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    let r = unsafe { sys::invoke4(sys::inv_root(sys::m::TCB_CREATE), vspace_slot as u64, entry, stack_top, arg) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Switch a task's address space to a VSpace cap slot.
pub fn set_space(tid: usize, vspace_slot: usize) -> bool {
    (unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_SET_SPACE), tid as u64, vspace_slot as u64) }) == 0
}

/// Map `frame_slot` into `vspace_slot` at `va` with rights (CAP_READ|CAP_WRITE;
/// CAP_USER is implied). Returns true on success.
pub fn vspace_map_rights(vspace_slot: usize, frame_slot: usize, va: u64, rights: u8) -> bool {
    // CAP_* rights bits are the same low bits as the kernel map:: bits, except
    // CAP_EXEC (bit 5) which maps to map::EXEC (bit 3).
    let k = (rights & 0x0f) as u64 | if rights & CAP_EXEC != 0 { 8 } else { 0 };
    (unsafe { sys::invoke3(sys::inv(vspace_slot as u64, sys::m::VSPACE_MAP), frame_slot as u64, va, k) }) == 0
}

/// Unmap the page at `va` from the VSpace. Returns true if a mapping existed.
pub fn vspace_unmap_va(vspace_slot: usize, va: u64) -> bool {
    (unsafe { sys::invoke1(sys::inv(vspace_slot as u64, sys::m::VSPACE_UNMAP), va) }) == 1
}

/// Change permissions of the page at `va` in the VSpace (CAP_READ|CAP_WRITE).
pub fn vspace_protect(vspace_slot: usize, va: u64, rights: u8) -> bool {
    let k = (rights & 0x0f) as u64 | if rights & CAP_EXEC != 0 { 8 } else { 0 };
    (unsafe { sys::invoke2(sys::inv(vspace_slot as u64, sys::m::VSPACE_PROTECT), va, k) }) == 1
}

/// Batch map `frame_slots` as consecutive 4 KiB pages starting at `va`
/// (seL4 mechanism batching: one invoke + one TLB notification for the batch,
/// each Frame cap's rights are checked by the kernel, all-or-nothing).
/// Returns the number of pages mapped, or 0 on failure (nothing mapped).
pub fn vspace_map_range(vspace_slot: usize, frame_slots: &[usize], va: u64, rights: u8) -> u64 {
    if frame_slots.is_empty() || frame_slots.len() > 64 { return 0; }
    let k = (rights & 0x0f) as u64 | if rights & CAP_EXEC != 0 { 8 } else { 0 };
    let mut slots = [0u64; 64];
    for (i, &s) in frame_slots.iter().enumerate() { slots[i] = s as u64; }
    let r = unsafe {
        sys::invoke4(sys::inv(vspace_slot as u64, sys::m::VSPACE_MAP_RANGE),
                     slots.as_ptr() as u64, va, k, frame_slots.len() as u64)
    };
    if r == u64::MAX { 0 } else { r }
}

/// Batch unmap `count` consecutive 4 KiB pages starting at `va` with ONE
/// synchronous TLB shootdown. Returns the number of pages unmapped.
pub fn vspace_unmap_range(vspace_slot: usize, va: u64, count: u64) -> u64 {
    let r = unsafe {
        sys::invoke2(sys::inv(vspace_slot as u64, sys::m::VSPACE_UNMAP_RANGE), va, count)
    };
    if r == u64::MAX { 0 } else { r }
}

/// Batch protect `count` consecutive 4 KiB pages starting at `va` with ONE
/// synchronous TLB shootdown. Returns the number of pages changed.
pub fn vspace_protect_range(vspace_slot: usize, va: u64, count: u64, rights: u8) -> u64 {
    let k = (rights & 0x0f) as u64 | if rights & CAP_EXEC != 0 { 8 } else { 0 };
    let r = unsafe {
        sys::invoke3(sys::inv(vspace_slot as u64, sys::m::VSPACE_PROTECT_RANGE), va, count, k)
    };
    if r == u64::MAX { 0 } else { r }
}

/// Explicitly split the huge (2 MiB / 1 GiB) leaf covering `va` one level
/// (2 MiB -> 512 x 4 KiB pages, 1 GiB -> 512 x 2 MiB blocks), preserving
/// backing and permissions. No operation splits implicitly.
pub fn vspace_split(vspace_slot: usize, va: u64) -> bool {
    (unsafe { sys::invoke1(sys::inv(vspace_slot as u64, sys::m::VSPACE_SPLIT), va) }) == 1
}

/// Unmap every mapping of `frame_slot` from the VSpace; returns cleared count.
pub fn vspace_unmap_frame(vspace_slot: usize, frame_slot: usize) -> u64 {
    unsafe { sys::invoke1(sys::inv(vspace_slot as u64, sys::m::VSPACE_UNMAP_FRAME), frame_slot as u64) }
}

/// Create a fresh zeroed Frame object (4 KiB) and return its cap slot.
pub fn frame_create() -> Option<usize> {
    make_object(KIND_FRAME, CAP_READ | CAP_WRITE | CAP_GRANT)
}

/// seL4 batched Untyped_Retype: carve `count` 4 KiB Frames from the caller's
/// Untyped capability `untyped_slot` starting at byte `offset`. The caller
/// supplies BOTH the Untyped capability and the memory range (seL4
/// Untyped_Retype takes the untyped cap, offset, type and numObjects); this
/// wrapper adds no hidden arena. The retyped caps are installed in a
/// contiguous range starting at the returned slot (ALL rights, as seL4
/// Untyped_Retype yields). Returns the first cap slot, or None on failure.
pub fn untyped_retype_frames(untyped_slot: usize, offset: u64, count: u64) -> Option<usize> {
    if count == 0 || count > 256 { return None; }
    let r = unsafe {
        sys::invoke4(sys::inv(untyped_slot as u64, sys::m::UNTYPED_RETYPE),
                     offset, sys::m::RT_FRAME, 0, count)
    };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Create a fresh VSpace object (page-table root) and return its cap slot.
pub fn vspace_create() -> Option<usize> {
    make_object(KIND_VSPACE, CAP_READ | CAP_WRITE | CAP_GRANT)
}

/// Arch GPR indices for the current target so supervisors name registers, not
/// numbers. Excluded on base-linux (x86_64+linux) where delegation is unused and
/// the arch cfg would otherwise collide.
pub mod unix_reg {
    // x86_64 TrapFrame word layout: rax=14, rip=17, cs=18, rflags=19 (the
    // kernel's arch::UNIX_PC_IDX is 17; 18 is CS, not RIP — easyrt #3).
    #[cfg(all(target_arch = "x86_64", not(target_os = "linux")))]
    pub const RET: usize = 14; // rax
    #[cfg(all(target_arch = "x86_64", not(target_os = "linux")))]
    pub const PC: usize = 17;  // rip
    #[cfg(all(target_arch = "x86_64", not(target_os = "linux")))]
    pub const CS: usize = 18;  // cs
    #[cfg(all(target_arch = "x86_64", not(target_os = "linux")))]
    pub const FLAGS: usize = 19; // rflags
    #[cfg(all(target_arch = "aarch64", not(target_os = "linux")))]
    pub const RET: usize = 0;  // x[0] (a0)
    #[cfg(all(target_arch = "aarch64", not(target_os = "linux")))]
    pub const PC: usize = 31;  // elr
    #[cfg(all(target_arch = "aarch64", not(target_os = "linux")))]
    pub const FLAGS: usize = 32; // spsr
    #[cfg(all(target_arch = "riscv64", not(target_os = "linux")))]
    pub const RET: usize = 9;  // regs[9] = x10 (a0)
    #[cfg(all(target_arch = "riscv64", not(target_os = "linux")))]
    pub const PC: usize = 31;  // mepc
    #[cfg(all(target_arch = "riscv64", not(target_os = "linux")))]
    pub const FLAGS: usize = 32; // mstatus
    // base-linux: delegation unused; keep the same x86 word indices.
    #[cfg(target_os = "linux")]
    pub const RET: usize = 14;
    #[cfg(target_os = "linux")]
    pub const PC: usize = 17;
    #[cfg(target_os = "linux")]
    pub const CS: usize = 18;
    #[cfg(target_os = "linux")]
    pub const FLAGS: usize = 19;
}

/// Wait for child `tid`; returns its exit code.
/// Create a thread that shares the CALLER's address space (same memory).
/// `entry` is an `extern "C" fn(arg: u64)`; the new thread gets an independent
/// user stack at `stack_top`. Returns the new tid, or None.
pub fn thread_create(entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    let r = unsafe { sys::invoke3(sys::inv_root(sys::m::TCB_THREAD_CREATE), entry, stack_top, arg) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// Block the current thread until another thread calls thread_unpark on it.
/// Lost-wakeup-safe: an unpark that arrived earlier makes this return at once.
pub fn thread_park() {
    unsafe { sys::invoke0(sys::inv_root(sys::m::TCB_THREAD_PARK)) };
}

/// Wake thread `tid` (if parked, wake it; else latch a pending unpark).
pub fn thread_unpark(tid: usize) -> bool {
    (unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_THREAD_UNPARK), tid as u64) }) != u64::MAX
}

pub fn wait(tid: usize) -> i64 {
    (unsafe { sys::raw3(sys::WAIT, tid as u64, 0, 0) }) as i64
}

/// Number of capabilities this task holds.
pub fn cap_count() -> u64 {
    unsafe { sys::invoke0(sys::inv_root(sys::m::CAP_COUNT)) }
}

/// Create a Notification object; returns its capability slot, or None.
pub fn create_notification(rights: u8) -> Option<usize> {
    make_object(KIND_NOTIFICATION, rights)
}

/// seL4 `IRQControl_Get`: mint an IRQHandler capability for IRQ line `irq`
/// (capability = authority over that line). Returns its cap slot, or None.
pub fn irq_handler_get(irq: u8) -> Option<usize> {
    let r = unsafe { sys::invoke1(sys::inv_root(sys::m::IRQ_GET), irq as u64) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// seL4 `IRQHandler_SetNotification`: bind the Notification capability in
/// `notif_slot` to the IRQ line owned by `handler_slot`, replacing any prior
/// notification on that line. Returns true on success.
pub fn irq_bind_notification(handler_slot: usize, notif_slot: usize) -> bool {
    (unsafe { sys::invoke1(sys::inv(handler_slot as u64, sys::m::IRQ_BIND_NOTIFICATION), notif_slot as u64) }) == 0
}

/// seL4 `IRQHandler_Clear`: detach the Notification bound to the IRQ line owned
/// by `handler_slot`. Returns true on success.
pub fn irq_handler_clear(handler_slot: usize, notif_slot: usize) -> bool {
    (unsafe { sys::invoke1(sys::inv(handler_slot as u64, sys::m::IRQ_UNBIND), notif_slot as u64) }) == 0
}

/// Bind IRQ `irq` to the notification capability in `notif_slot` via the seL4
/// IRQHandler model: mint a handler capability for the line and bind the
/// Notification to it. Returns true on success. (Callers that need to unbind
/// or reuse the handler should call `irq_handler_get` +
/// `irq_bind_notification` themselves.)
pub fn irq_bind(notif_slot: usize, irq: u8) -> bool {
    match irq_handler_get(irq) {
        Some(h) => irq_bind_notification(h, notif_slot),
        None => false,
    }
}

/// Block until the notification in `notif_slot` is signaled; returns the pending
/// bit word (OR-accumulated since the last wait — seL4-style).
pub fn wait_notify(notif_slot: usize) -> u64 {
    unsafe { sys::raw3(sys::WAIT_NOTIFY, notif_slot as u64, 0, 0) }
}

/// Signal the notification in `notif_slot` with `bits` (default wait uses bit 0).
pub fn notify_bits(notif_slot: usize, bits: u64) -> bool {
    (unsafe { sys::raw3(sys::NOTIFY, notif_slot as u64, bits, 0) }) == 0
}

/// Create a Notification object and install a capability to it; returns its slot
/// (or None). Wait on it with `wait_notify`, bind an IRQ with `irq_bind`, or
/// drive delegation via the fault endpoint (`set_delegate`).
pub fn create_fault_notification(rights: u8) -> Option<usize> {
    make_object(KIND_NOTIFICATION, rights)
}

/// Register the seL4 fault endpoint of `child`: `ep_slot` is the caller's
/// Endpoint capability slot. When `child` faults, the fault is delivered as a
/// one-shot IPC Call on that endpoint: message words [type (1=VM fault / 2=user
/// exception), addr, rip, err] and the faulting tid as the message badge
/// (`msg_badge()`), with a one-shot reply capability on the handler. The handler
/// replies (resume -> re-fault) or kills the task. `None` clears the binding.
/// Returns true on success.
pub fn set_fault_endpoint(child: usize, ep_slot: Option<usize>) -> bool {
    let slot = match ep_slot { Some(s) => s as u64, None => u64::MAX };
    (unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_SET_FAULT_ENDPOINT), child as u64, slot) }) == 0
}

/// Register the seL4 MCS timeout endpoint of `child` (a Call deadline expiry is
/// delivered there as a Timeout message [3,0,0,0]). `None` clears it.
pub fn set_timeout_endpoint(child: usize, ep_slot: Option<usize>) -> bool {
    let slot = match ep_slot { Some(s) => s as u64, None => u64::MAX };
    (unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_SET_TIMEOUT_ENDPOINT), child as u64, slot) }) == 0
}

/// Fault info of a parked task: (addr, rip, err), or None if not faulted.
pub fn fault_info(tid: usize) -> Option<(u64, u64, u64)> {
    let mut out = [0u64; 3];
    let r = unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_FAULT_INFO), tid as u64, out.as_mut_ptr() as u64) };
    if r == 1 { Some((out[0], out[1], out[2])) } else { None }
}

/// Kill task `tid` (supervisor action). Returns true if it was live.
pub fn task_kill(tid: usize) -> bool {
    (unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_TASK_KILL), tid as u64) }) == 0
}

/// Resume a parked (faulted) task `tid`, restarting it at the faulting
/// instruction. Returns true if it was faulted.
pub fn task_resume(tid: usize) -> bool {
    (unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_TASK_RESUME), tid as u64) }) == 0
}

/// Map the caller's SharedPage (capability `page_slot`) into task `tid` at virtual
/// address `va` (page-aligned). Zero-copy fix-up a fault supervisor performs before
/// resuming a faulted child. Returns the VA, or None.
pub fn map_into(tid: usize, page_slot: usize, va: u64) -> Option<u64> {
    let r = unsafe { sys::invoke3(sys::inv_root(sys::m::TCB_MAP_INTO), tid as u64, page_slot as u64, va) };
    if r == u64::MAX { None } else { Some(r) }
}

// ============================================================================
// STARTUP CHANNEL — how a child receives argv/env/inherited-handle ids.
// The kernel's iretq carries no argument, so launch parameters travel through a
// shared page the parent MAP_INTOs at STARTUP_VA before the child runs.
//
// Page layout (all u64 little-endian, page-aligned base STARTUP_VA):
//   [0]  magic  = STARTUP_MAGIC
//   [8]  argc
//   [16] env_count
//   [24] handle_count
//   [32..] argc   x {off,len}   offsets into the string blob
//   ...    envc   x {off,len}
//   ...    hndl   x u64          inherited handle tokens (e.g. fs tokens)
//   [BLOB_OFF..] string blob (argv then env, NUL-free; {off,len} index into it)
// ============================================================================

/// Fixed VA a child maps its startup page at (must match kernel user::STARTUP_VA).
#[cfg(target_arch = "riscv64")]
pub const STARTUP_VA: u64 = 0x2C_0000_0000;
#[cfg(not(target_arch = "riscv64"))]
pub const STARTUP_VA: u64 = 0x86_0000_0000;
pub const STARTUP_MAGIC: u64 = 0x5354_4152_5455_5031; // "STARTUP1"
const BL_OFF: usize = 1024; // string blob begins here within the page


#[inline]
fn w64(p: *mut u8, off: usize, v: u64) {
    let mut x = v;
    for i in 0..8usize { unsafe { *p.add(off + i) = (x & 0xff) as u8; } x >>= 8; }
}
#[inline]
fn r64(p: *const u8, off: usize) -> u64 {
    let mut v = 0u64; let mut i = 7i32;
    while i >= 0 { v = (v << 8) | unsafe { *p.add(off + i as usize) } as u64; i -= 1; }
    v
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn startup_argc() -> usize { unsafe { r64(STARTUP_VA as *const u8, 8) as usize } }
#[cfg(not(target_os = "linux"))]
pub(crate) fn startup_envc() -> usize { unsafe { r64(STARTUP_VA as *const u8, 16) as usize } }
#[cfg(target_os = "linux")]
pub(crate) fn startup_argc() -> usize { 0 }
#[cfg(target_os = "linux")]
pub(crate) fn startup_envc() -> usize { 0 }

#[cfg(not(target_os = "linux"))]
fn read_entry(argv_base_entries: usize, i: usize, dst: &mut [u8]) -> usize {
    let hdr = 32 + (argv_base_entries + i) * 16;
    let off = unsafe { r64(STARTUP_VA as *const u8, hdr) } as usize;
    let len = unsafe { r64(STARTUP_VA as *const u8, hdr + 8) } as usize;
    let n = core::cmp::min(len, dst.len());
    unsafe { core::ptr::copy_nonoverlapping((STARTUP_VA as usize + off) as *const u8, dst.as_mut_ptr(), n) };
    n
}
#[cfg(target_os = "linux")]
fn read_entry(_argv_base_entries: usize, _i: usize, _dst: &mut [u8]) -> usize { 0 }

/// Number of argv entries delivered through the startup page (0 if none).
pub fn startup_arg_count() -> usize {
    #[cfg(not(target_os = "linux"))]
    { unsafe { if r64(STARTUP_VA as *const u8, 0) != STARTUP_MAGIC { return 0; } } }
    startup_argc()
}
/// Number of env entries delivered through the startup page (0 if none).
pub fn startup_env_count() -> usize {
    #[cfg(not(target_os = "linux"))]
    { unsafe { if r64(STARTUP_VA as *const u8, 0) != STARTUP_MAGIC { return 0; } } }
    startup_envc()
}
/// Copy argv[i] into `dst`; returns its length (0 if absent).
pub fn startup_argv(i: usize, dst: &mut [u8]) -> usize {
    if i >= startup_arg_count() { return 0; }
    read_entry(0, i, dst)
}
/// Copy env[i] into `dst`; returns its length (0 if absent).
pub fn startup_env(i: usize, dst: &mut [u8]) -> usize {
    let argc = startup_arg_count();
    if i >= startup_env_count() { return 0; }
    read_entry(argc, i, dst)
}

/// Parent side: fill a fresh startup SharedPage with argv/env (and optionally
/// handle tokens) and return its cap slot. The caller maps it into the child at
/// `STARTUP_VA` with `map_into(child, slot, STARTUP_VA)` before `start_task`.
/// Returns None if the data does not fit in one page.
pub fn build_startup_page(argv: &[&[u8]], env: &[&[u8]], handles: &[u64]) -> Option<usize> {
    let slot = create_shared_page(CAP_READ | CAP_WRITE | CAP_GRANT)?;
    let va = map_shared(slot)?;
    let p = va as *mut u8;
    let mut off = BL_OFF;
    let mut entries = [0u64; 64]; // pairs (off,len) for argv then env
    let mut nent = 0usize;
    for (kind, list) in [(0usize, argv), (1usize, env)] {
        let _ = kind;
        for s in list.iter() {
            if nent >= 32 { return None; }
            let l = s.len();
            if off + l > 4096 { return None; }
            unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), p.add(off), l) };
            entries[nent * 2] = off as u64;
            entries[nent * 2 + 1] = l as u64;
            nent += 1;
            off += l;
        }
        if kind == 0 { /* argv done; env follows */ }
    }
    let argc = argv.len();
    let envc = env.len();
    unsafe {
        core::ptr::write_bytes(p, 0, 32);
        w64(p, 0, STARTUP_MAGIC);
        w64(p, 8, argc as u64);
        w64(p, 16, envc as u64);
        w64(p, 24, handles.len() as u64);
        // entry table: argv entries then env entries
        let mut e = 0usize;
        for i in 0..argc { w64(p, 32 + e * 16, entries[i * 2]); w64(p, 32 + e * 16 + 8, entries[i * 2 + 1]); e += 1; }
        for i in 0..envc { let j = argc + i; w64(p, 32 + e * 16, entries[j * 2]); w64(p, 32 + e * 16 + 8, entries[j * 2 + 1]); e += 1; }
        let mut ho = 32 + e * 16;
        for &h in handles.iter() { w64(p, ho, h); ho += 8; }
    }
    Some(slot)
}

/// The object id behind a capability slot (e.g. an Endpoint id you can send to
/// with `send`/`recv`). Returns None for slots without a backing object.
pub fn cap_objid(cap_slot: usize) -> Option<u64> {
    let r = unsafe { sys::invoke0(sys::inv(cap_slot as u64, sys::m::CAP_OBJID)) };
    if r == u64::MAX { None } else { Some(r) }
}

/// Delete the object referenced by `cap_slot` and revoke every capability to it
/// (seL4 CNode_Delete / finalise). Holding the cap is the authority. Returns the
/// number of capabilities revoked (0 on failure).
pub fn cap_delete(cap_slot: usize) -> u64 {
    unsafe { sys::invoke0(sys::inv(cap_slot as u64, sys::m::CAP_DELETE)) }
}

/// Backwards-compatible helper: destroy the object referenced by the closed
/// capability `cap_slot`. (The old id-addressed OBJ_DESTROY is gone; deletion is
/// authorized by holding the capability.)
pub fn obj_destroy_slot(cap_slot: usize) -> u64 {
    cap_delete(cap_slot)
}

/// Badge of the sender of the most recently received message. Lets one server
/// endpoint demultiplex many clients (each client holds a distinctly-badged cap
/// to the same endpoint). Delivered by the receive itself (RECVV badge out-ptr).
pub fn msg_badge() -> u64 {
    unsafe { LAST_BADGE }
}

/// Cap-kind tags for `cap_find`.
pub const CAP_ENDPOINT: u64 = 0;
pub const CAP_SHAREDPAGE: u64 = 1;
pub const CAP_REGION: u64 = 3;
pub const CAP_NOTIFICATION: u64 = 4;
pub const CAP_DEVICE: u64 = 5;

/// Find this task's first capability of a given kind (any object id). Services use
/// this to discover the caps init granted them without hard-coding slot numbers.
/// The FIRST capability of a given kind (e.g. "the clock page", "the one fs data
/// page"). This is the recommended way to grab a singleton capability by kind.
pub fn find_cap_kind(tag: u64) -> Option<usize> {
    find_cap_nth(tag, 0)
}
/// Find the `nth` (0-based) capability of a kind. Services use this to pick, e.g.,
/// the 2nd SharedPage they were granted, without knowing slot numbers.
/// The  capability of a given kind, in **cap-table slot order** (NOT grant
/// order — slot reuse can reorder it). LOW-LEVEL: only a boot launcher that
/// enumerates its OWN kernel-granted caps by bootstrap order should use this.
/// Services must resolve caps BY NAME () or, for singletons,
/// .
pub fn find_cap_nth(tag: u64, nth: usize) -> Option<usize> {
    let r = unsafe { sys::invoke3(sys::inv_root(sys::m::CAP_FIND), tag, u64::MAX, nth as u64) };
    if r == u64::MAX { None } else { Some(r as usize) }
}
/// Convenience: first Device cap (MMIO window) held by this task.
pub fn find_device() -> Option<usize> { find_cap_kind(CAP_DEVICE) }
/// Convenience: first Notification cap.
pub fn find_notification() -> Option<usize> { find_cap_kind(CAP_NOTIFICATION) }
/// Convenience: first SharedRegion cap.
pub fn find_region() -> Option<usize> { find_cap_kind(CAP_REGION) }
/// Convenience: first SharedPage cap.
pub fn find_shared_page() -> Option<usize> { find_cap_kind(CAP_SHAREDPAGE) }

/// Endpoint ID behind this task's first Endpoint capability, if any. A server or
/// client that was handed a fresh endpoint as a capability (rather than using a
/// hard-coded id) resolves it here and then send/recv on that id.
pub fn find_endpoint() -> Option<u64> {
    let slot = find_cap_kind(CAP_ENDPOINT)?;
    cap_objid(slot)
}
/// Rights bits (mirror of the kernel's Rights mask).
pub const CAP_READ: u8 = 1 << 0;
pub const CAP_WRITE: u8 = 1 << 1;
pub const CAP_GRANT: u8 = 1 << 2;
pub const CAP_SEND: u8 = 1 << 3;
pub const CAP_RECV: u8 = 1 << 4;
/// Request executable permission on a VSPACE_MAP/VSPACE_PROTECT mapping
/// (arch map::EXEC = 8; mapped from CAP_* right bits by VSPACE_MAP).
pub const CAP_EXEC: u8 = 1 << 5;

/// Find a capability slot of the given kind tag, optionally matching an object id
/// (`u64::MAX` = any). Returns the slot, or None.
pub fn cap_find(tag: u64, id: u64) -> Option<u64> {
    let r = unsafe { sys::invoke3(sys::inv_root(sys::m::CAP_FIND), tag, id, 0) };
    if r == u64::MAX { None } else { Some(r) }
}

/// Set task `tid`'s scheduling priority (0 = highest). Returns true on success.
pub fn set_priority(tid: usize, prio: u8) -> bool {
    (unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_SET_PRIORITY), tid as u64, prio as u64) }) == 0
}

/// Pin task `tid` to CPU core `cpu` (0..cpu_count()), or pass `0xff` to make
/// it pooled (scheduler picks any core). Requires control over `tid`.
pub fn set_affinity(tid: usize, cpu: u8) -> bool {
    (unsafe { sys::invoke2(sys::inv_root(sys::m::TCB_SET_AFFINITY), tid as u64, cpu as u64) }) == 0
}

/// Number of online CPU cores.
pub fn cpu_count() -> u64 {
    unsafe { sys::invoke0(sys::inv_root(sys::m::TCB_CPU_COUNT)) }
}

/// Core the calling task is currently running on.
pub fn core_id() -> u64 {
    unsafe { sys::invoke0(sys::inv_root(sys::m::TCB_CORE_ID)) }
}

/// Bind an MCS-style scheduling context to task `tid`: it may run at most
/// `budget` timer ticks per `period` ticks (0 = unbounded).
pub fn set_sched_context(tid: usize, budget: u64, period: u64) -> bool {
    (unsafe { sys::invoke3(sys::inv_root(sys::m::TCB_SET_SCHED_CONTEXT), tid as u64, budget, period) }) == 0
}

/// Timer ticks task `tid` has actually run (MCS accounting).
pub fn ticks_run(tid: usize) -> u64 {
    unsafe { sys::invoke1(sys::inv_root(sys::m::TCB_TICKS_RUN), tid as u64) }
}

/// Copy (grant) our capability `src_slot` to task `target` with `rights` bits,
/// returning the slot in the target's table. Requires the source cap to carry
/// GRANT (seL4 rule) and rights ⊆ source. Lets a userspace init hand services
/// the capabilities they need.
pub fn cap_copy(src_slot: usize, target: usize, rights: u8) -> Option<usize> {
    let r = unsafe { sys::invoke2(sys::inv(src_slot as u64, sys::m::CAP_COPY), target as u64, rights as u64) };
    if r == u64::MAX { None } else { Some(r as usize) }
}

/// seL4 CNode_Copy / CNode_Mint: copy `src_slot` into task `target` at the
/// caller-chosen destination slot `dest` with `rights` and an explicit `badge`
/// (0 = keep the source badge). Returns Some(dest) on success.
pub fn cap_mint_at(src_slot: usize, target: usize, dest: usize, rights: u8, badge: u64) -> Option<usize> {
    let r = unsafe {
        sys::invoke4(sys::inv(src_slot as u64, sys::m::CAP_COPY), target as u64, rights as u64, badge, dest as u64)
    };
    if r == u64::MAX || r != dest as u64 { None } else { Some(dest) }
}

// ---- Named capabilities as a CNode slot convention (ring-3 only) ---------
// Services agree on capability names, but naming is a pure ring-3 convention:
// each well-known name maps to a FIXED slot number (see NAMED_TABLE below), and
// grants place the capability there with `cap_copy_named` (CAP_M_COPY to an
// explicit destination slot). A receiver just looks at its slot — same idea as
// a static capDL slot address. The microkernel has no notion of names or hashes.
/// Fixed CNode slots for named capabilities (ring-3 convention only; the
/// kernel has no name/hash awareness). Both granter and receiver derive the
/// same slot from the name, so no kernel-side name lookup is needed.
pub const NAMED_BASE: usize = 512;
pub const NAMED_DYNAMIC_BASE: usize = NAMED_BASE + 512;
pub const NAMED_DYNAMIC_LEN: usize = 1024;

/// Stable name -> fixed slot table (sorted). Covers every capability name the
/// system's services agree on (manifest interfaces, endpoint contracts,
/// generated scratch pages). Unknown names hash into a fallback range.
pub const NAMED_TABLE: &[(&[u8], u16)] = &[
    (b"a", 0),
    (b"b", 1),
    (b"blk-data", 2),
    (b"blk-data-rw", 3),
    (b"blk-device", 4),
    (b"blk-queue", 5),
    (b"blk-rep", 6),
    (b"blk-req", 7),
    (b"c", 8),
    (b"calc-req", 9),
    (b"client-ep-recv", 10),
    (b"client-ep-send", 11),
    (b"compositor", 12),
    (b"disk-region", 13),
    (b"display-notif-recv", 14),
    (b"display-notif-send", 15),
    (b"dyn", 16),
    (b"echo", 17),
    (b"echo2", 18),
    (b"framebuffer-rw", 19),
    (b"fs-ctl-page-rw", 20),
    (b"fs-open", 21),
    (b"fs-open-send", 22),
    (b"gpu-device", 23),
    (b"guest-ram-region", 24),
    (b"init-ctl", 25),
    (b"input", 26),
    (b"input-cfg-page", 27),
    (b"input-device", 28),
    (b"input-notif-recv", 29),
    (b"input-notif-send", 30),
    (b"input-ring-rw", 31),
    (b"irq-notif-recv", 32),
    (b"manifest-ctl", 33),
    (b"manifest-region", 34),
    (b"net", 35),
    (b"net-device", 36),
    (b"notif", 37),
    (b"rep", 38),
    (b"req", 39),
    (b"scratch-page-rw", 40),
    (b"scratch-page-rw.0", 41),
    (b"scratch-page-rw.1", 42),
    (b"scratch-page-rw.10", 43),
    (b"scratch-page-rw.11", 44),
    (b"scratch-page-rw.12", 45),
    (b"scratch-page-rw.13", 46),
    (b"scratch-page-rw.14", 47),
    (b"scratch-page-rw.15", 48),
    (b"scratch-page-rw.16", 49),
    (b"scratch-page-rw.17", 50),
    (b"scratch-page-rw.18", 51),
    (b"scratch-page-rw.19", 52),
    (b"scratch-page-rw.2", 53),
    (b"scratch-page-rw.20", 54),
    (b"scratch-page-rw.21", 55),
    (b"scratch-page-rw.22", 56),
    (b"scratch-page-rw.23", 57),
    (b"scratch-page-rw.24", 58),
    (b"scratch-page-rw.25", 59),
    (b"scratch-page-rw.26", 60),
    (b"scratch-page-rw.27", 61),
    (b"scratch-page-rw.28", 62),
    (b"scratch-page-rw.29", 63),
    (b"scratch-page-rw.3", 64),
    (b"scratch-page-rw.30", 65),
    (b"scratch-page-rw.31", 66),
    (b"scratch-page-rw.32", 67),
    (b"scratch-page-rw.33", 68),
    (b"scratch-page-rw.34", 69),
    (b"scratch-page-rw.35", 70),
    (b"scratch-page-rw.36", 71),
    (b"scratch-page-rw.37", 72),
    (b"scratch-page-rw.38", 73),
    (b"scratch-page-rw.39", 74),
    (b"scratch-page-rw.4", 75),
    (b"scratch-page-rw.40", 76),
    (b"scratch-page-rw.41", 77),
    (b"scratch-page-rw.42", 78),
    (b"scratch-page-rw.43", 79),
    (b"scratch-page-rw.44", 80),
    (b"scratch-page-rw.45", 81),
    (b"scratch-page-rw.46", 82),
    (b"scratch-page-rw.47", 83),
    (b"scratch-page-rw.48", 84),
    (b"scratch-page-rw.49", 85),
    (b"scratch-page-rw.5", 86),
    (b"scratch-page-rw.50", 87),
    (b"scratch-page-rw.51", 88),
    (b"scratch-page-rw.52", 89),
    (b"scratch-page-rw.53", 90),
    (b"scratch-page-rw.54", 91),
    (b"scratch-page-rw.55", 92),
    (b"scratch-page-rw.56", 93),
    (b"scratch-page-rw.57", 94),
    (b"scratch-page-rw.58", 95),
    (b"scratch-page-rw.59", 96),
    (b"scratch-page-rw.6", 97),
    (b"scratch-page-rw.60", 98),
    (b"scratch-page-rw.61", 99),
    (b"scratch-page-rw.62", 100),
    (b"scratch-page-rw.63", 101),
    (b"scratch-page-rw.64", 102),
    (b"scratch-page-rw.65", 103),
    (b"scratch-page-rw.66", 104),
    (b"scratch-page-rw.67", 105),
    (b"scratch-page-rw.68", 106),
    (b"scratch-page-rw.69", 107),
    (b"scratch-page-rw.7", 108),
    (b"scratch-page-rw.70", 109),
    (b"scratch-page-rw.71", 110),
    (b"scratch-page-rw.72", 111),
    (b"scratch-page-rw.73", 112),
    (b"scratch-page-rw.74", 113),
    (b"scratch-page-rw.75", 114),
    (b"scratch-page-rw.76", 115),
    (b"scratch-page-rw.77", 116),
    (b"scratch-page-rw.78", 117),
    (b"scratch-page-rw.79", 118),
    (b"scratch-page-rw.8", 119),
    (b"scratch-page-rw.80", 120),
    (b"scratch-page-rw.81", 121),
    (b"scratch-page-rw.82", 122),
    (b"scratch-page-rw.83", 123),
    (b"scratch-page-rw.84", 124),
    (b"scratch-page-rw.85", 125),
    (b"scratch-page-rw.86", 126),
    (b"scratch-page-rw.87", 127),
    (b"scratch-page-rw.88", 128),
    (b"scratch-page-rw.89", 129),
    (b"scratch-page-rw.9", 130),
    (b"scratch-page-rw.90", 131),
    (b"scratch-page-rw.91", 132),
    (b"scratch-page-rw.92", 133),
    (b"scratch-page-rw.93", 134),
    (b"scratch-page-rw.94", 135),
    (b"scratch-page-rw.95", 136),
    (b"scratch-page-rw.96", 137),
    (b"scratch-page-rw.97", 138),
    (b"scratch-page-rw.98", 139),
    (b"scratch-page-rw.99", 140),
    (b"sub", 141),
    (b"tcp-rep-recv", 142),
    (b"tcp-rep-send", 143),
    (b"tcp-req-recv", 144),
    (b"tcp-req-send", 145),
    (b"zone-cfg", 146),
    (b"zone-ctl", 147),
];

/// Slot for capability name `name`: table lookup first, then a deterministic
/// fallback into the dynamic range (so arbitrary session names still agree
/// between granter and receiver).
pub fn named_slot(name: &[u8]) -> usize {
    let mut i = 0usize;
    while i < NAMED_TABLE.len() {
        let (n, s) = NAMED_TABLE[i];
        if n.len() == name.len() && n == name {
            return NAMED_BASE + s as usize;
        }
        i += 1;
    }
    NAMED_DYNAMIC_BASE + (name_hash(name) as usize % NAMED_DYNAMIC_LEN)
}

/// Kernel CAP_KIND tag for a named-cap kind tag used by services:
/// 0=Endpoint, 1=SharedPage, 3=SharedRegion, 4=Notification, 5=Device.
fn named_kind_matches(kind_tag: u64, slot: usize) -> bool {
    let k = unsafe { sys::invoke1(sys::inv(slot as u64, sys::m::CAP_KIND), slot as u64) };
    match kind_tag {
        0 => k == 1,   // Endpoint
        1 => k == 11,  // SharedPage
        3 => k == 15,  // SharedRegion
        4 => k == 2,   // Notification
        5 => k == 10,  // Device
        _ => k != 0,
    }
}

/// Grant `src_slot` to `target` into the fixed slot agreed for `name`.
/// The receiver resolves it with `endpoint_named(name)` / `cap_slot_named(...)`.
pub fn cap_copy_named(src_slot: usize, target: usize, rights: u8, name: &[u8]) -> Option<usize> {
    let dest = named_slot(name);
    if let Some(s) = cap_mint_at(src_slot, target, dest, rights, 0) { return Some(s); }
    // Idempotent re-grant: the fixed slot already holds the same object.
    if let (Some(a), Some(b)) = (cap_objid(dest), cap_objid(src_slot)) {
        if a == b && cap_slot_named(dest_kind_of(src_slot), name).is_some() { return Some(dest); }
    }
    None
}

/// Grant `src_slot` to `target` into the fixed slot for `name` with an explicit
/// BADGE (seL4 mint badge) so the receiver's messages carry it (e.g. the zone
/// manager labels a zone's fs-open cap with the zone id).
pub fn cap_copy_named_badged(src_slot: usize, target: usize, rights: u8, name: &[u8], badge: u64) -> Option<usize> {
    let dest = named_slot(name);
    if let Some(s) = cap_mint_at(src_slot, target, dest, rights, badge) { return Some(s); }
    let _ = badge;
    None
}

fn dest_kind_of(slot: usize) -> u64 {
    match unsafe { sys::invoke1(sys::inv(slot as u64, sys::m::CAP_KIND), slot as u64) } {
        1 => 0, 11 => 1, 15 => 3, 2 => 4, 10 => 5, _ => u64::MAX,
    }
}

/// FNV-1a 32-bit hash used as the zone/session LABEL (badge) by the zone
/// manager and fs servers (`name_hash("/z/<zone>")`). Pure ring-3 computation;
/// unrelated to capability lookup.
pub const fn name_hash(name: &[u8]) -> u64 {
    let mut h: u64 = 0x811c9dc5;
    let mut i = 0usize;
    while i < name.len() {
        h = ((h ^ (name[i] as u64)) & 0xffff_ffff).wrapping_mul(0x01000193) & 0xffff_ffff;
        i += 1;
    }
    h
}

/// Resolve an Endpoint capability at the fixed slot agreed for `name`; returns
/// the endpoint object id, or None if no matching cap is present.
pub fn endpoint_named(name: &[u8]) -> Option<u64> {
    let slot = cap_slot_named(0, name)?;
    cap_objid(slot)
}

/// The capability SLOT (not objid) for `name`, if the fixed slot holds a cap of
/// the requested kind. `kind_tag`: 0=Endpoint, 1=SharedPage, 3=Region, 4=Notif, 5=Device.
pub fn cap_slot_named(kind_tag: u64, name: &[u8]) -> Option<usize> {
    let slot = named_slot(name);
    if named_kind_matches(kind_tag, slot) { Some(slot) } else { None }
}

// ---- Session / RPC abstraction (Genode-style) ----------------------------
//
// A `Session` is a typed handle to a service: a pair of endpoints (the service's
// request endpoint + the client's reply endpoint) plus an RPC helper. Instead of
// servers and clients hard-coding endpoint numbers and ad-hoc word layouts, they
// speak through `Session::rpc(op, arg)` / `Server::serve`, which pack an opcode +
// argument and use the atomic `SYS_CALL` (send + reply-recv in one syscall).
//
// This mirrors Genode's Session + RPC design at the level our kernel primitives
// support: the capability that authorizes the session is the endpoint cap the
// client holds (granted by init); the Session just wraps it in a typed API.

/// A packed RPC request: opcode in the high 32 bits, argument in the low 32.
#[inline]
pub(crate) fn pack(op: u32, arg: u32) -> u64 {
    ((op as u64) << 32) | (arg as u64)
}
#[inline]
pub(crate) fn unpack_op(word: u64) -> u32 {
    (word >> 32) as u32
}
#[inline]
pub(crate) fn unpack_arg(word: u64) -> u32 {
    (word & 0xFFFF_FFFF) as u32
}

// ---- Fallible-RPC reply encoding (Rust Result over the wire) -------------
// A reply word = [status: high 8 bits][value: low 56 bits]. status 0 = Ok, N>0 =
// the Err variant with code N. This is the zero-runtime analogue of Genode's
// C++ RPC exceptions: typed errors, but just a status byte on the wire.

/// Encode an Ok(value) reply.
#[inline]
pub fn reply_ok(value: u64) -> u64 {
    value & 0x00FF_FFFF_FFFF_FFFF
}
/// Encode an Err(code) reply (code 1..=255).
#[inline]
pub fn reply_err(code: u8) -> u64 {
    ((code as u64) << 56)
}
/// The status byte of a reply (0 = Ok).
#[inline]
pub fn reply_status(reply: u64) -> u8 {
    (reply >> 56) as u8
}
/// The value payload of a reply (ignoring status).
#[inline]
pub fn reply_value(reply: u64) -> u64 {
    reply & 0x00FF_FFFF_FFFF_FFFF
}

/// Client-side handle to a service session.
pub struct Session {
    send_ep: u64,
    reply_ep: u64,
}

impl Session {
    /// Wrap a service endpoint pair (request ep the client sends to, reply ep the
    /// client receives on). The client must hold SEND on `send_ep` and RECV on
    /// `reply_ep` (granted by init).
    pub const fn new(send_ep: u64, reply_ep: u64) -> Session {
        Session { send_ep, reply_ep }
    }

    /// Perform one RPC round-trip: send (op, arg), return the reply word.
    pub fn rpc(&self, op: u32, arg: u32) -> u64 {
        call(self.send_ep, self.reply_ep, pack(op, arg))
    }

    /// Multi-word RPC round-trip: word[0]=op, word[1..]=payload words; returns
    /// the number of reply words written into `out` and copies them. Used for
    /// arguments/results larger than one 64-bit word (structs > 32 bits, multiple
    /// values). The reply is a raw word stream (no status byte unless encoded).
    pub fn rpc_v(&self, op: u32, in_words: &[u64], out: &mut [u64]) -> usize {
        let mut oc = [0usize; 0];
        self.rpc_v_caps(op, in_words, &[], out, &mut oc)
    }

    /// Like `rpc_v` but also carries capabilities: `in_caps` are cap slots the
    /// caller owns (transferred to the server), and up to one capability returned
    /// with the reply is written as a slot into `out_caps[0]`. Returns reply word
    /// count.
    pub fn rpc_v_caps(
        &self,
        op: u32,
        in_words: &[u64],
        in_caps: &[usize],
        out: &mut [u64],
        out_caps: &mut [usize],
    ) -> usize {
        let mut full = [0u64; MSG_WORDS];
        full[0] = op as u64;
        let n = in_words.len().min(MSG_WORDS - 1);
        for i in 0..n {
            full[1 + i] = in_words[i];
        }
        self.callv(&full[..1 + n], in_caps, out, out_caps).unwrap_or(0)
    }

    /// Transfer a shared page by capability and call: the caller fills a SharedPage
    /// (created via `create_shared_page`, mapped via `SharedPage::map`) with up to
    /// a page of data, then this sends (op, len) + the page's cap to the server,
    /// which maps the SAME frame (zero-copy) and reads `len` bytes. This carries
    /// arbitrary data larger than one IPC message. Returns the reply word.
    pub fn call_shared(&self, op: u32, page_slot: usize, len: usize) -> u64 {
        let mut out = [0u64; 1];
        let mut inw = [len as u64];
        let _ = self.rpc_v_caps(op, {
            inw[0] = len as u64;
            &inw
        }, &[page_slot], &mut out, &mut []);
        out[0]
    }
}

/// Implement a generated service `Client` trait for `Session` by forwarding to
/// `Session::rpc`. Usage (in client code):
///   `e::impl_client_for_session!(calc_rpc::Client);`
#[macro_export]
macro_rules! impl_client_for_session {
    ($client_trait:path) => {
        impl $client_trait for $crate::Session {
            fn rpc(&self, op: u32, arg: u32) -> u64 {
                $crate::Session::rpc(self, op, arg)
            }
            fn rpc_v(&self, op: u32, in_words: &[u64], out: &mut [u64]) -> usize {
                $crate::Session::rpc_v(self, op, in_words, out)
            }
            fn rpc_v_caps(&self, op: u32, in_words: &[u64], in_caps: &[usize], out: &mut [u64], out_caps: &mut [usize]) -> usize {
                $crate::Session::rpc_v_caps(self, op, in_words, in_caps, out, out_caps)
            }
        }
    };
}

/// Maximum words per vector RPC (must match the kernel's MSG_WORDS).
pub const MSG_WORDS: usize = 8;

/// Kernel-side call descriptor for SYS_CALLV. Layout must match src/idt.rs.
#[repr(C)]
struct CallDescRaw {
    send_ep: u64,
    reply_ep: u64,
    in_words: u64,
    in_nwords: u64,
    in_caps: u64,
    in_ncaps: u64,
    out_words: u64,
    out_nwords: u64,
    out_caps: u64,
    out_ncaps: u64,
}

impl Session {
    /// Vector Call: send up to `MSG_WORDS` words and up to 4 capability slots,
    /// receive up to `MSG_WORDS` reply words (+ an optional reply cap). This is
    /// the multi-word / cap-carrying form of Call used by generated RPC code for
    /// structs, multiple results, and capability passing.
    pub fn callv(
        &self,
        in_words: &[u64],
        in_caps: &[usize],
        out_words: &mut [u64],
        out_caps: &mut [usize],
    ) -> Option<usize> {
        let mut incaps = [0u64; 4];
        for (i, &c) in in_caps.iter().take(4).enumerate() {
            incaps[i] = c as u64;
        }
        let mut outcaps = [0u64; 1];
        let d = CallDescRaw {
            send_ep: self.send_ep,
            reply_ep: self.reply_ep,
            in_words: in_words.as_ptr() as u64,
            in_nwords: in_words.len() as u64,
            in_caps: incaps.as_ptr() as u64,
            in_ncaps: in_caps.len() as u64,
            out_words: out_words.as_mut_ptr() as u64,
            out_nwords: out_words.len() as u64,
            out_caps: outcaps.as_mut_ptr() as u64,
            out_ncaps: out_caps.len().min(1) as u64,
        };
        let n = unsafe { sys::raw3(sys::CALLV, &d as *const _ as u64, 0, 0) };
        if !out_caps.is_empty() && outcaps[0] != 0 {
            out_caps[0] = outcaps[0] as usize;
        }
        Some(n as usize)
    }
}


/// Cap-aware mixed serve loop. Like serve_mixed but the handler also receives the
/// delivered input capability slot (or -1) and can return an output capability
/// slot (or -1) to transfer back with the reply. `capn(op,words,out,in_cap)->Option<(out_len, out_cap)>`
/// handles multi-word/cap requests; `narrow` handles single-word ones.
pub fn serve_caps<FN, FC>(req_ep: u64, reply_ep: u64, narrow: FN, capn: FC) -> !
where
    FN: FnMut(u32, u32) -> Option<u64>,
    FC: FnMut(u32, &[u64], &mut [u64], i64) -> Option<(usize, i64)>,
{
    // Unified core: forward to the single Server transport.
    serve_server(req_ep, reply_ep, FnServer { narrow, wide: capn })
}

// ---- Name service (Fuchsia NameLookup / Genode label routing analogue) ------
//
// A registry component (see the `nameserver` service) maps a NAME (a byte string)
// to a capability it can mint on demand. Providers REGISTER a name pointing at an
// endpoint they own; clients RESOLVE a name to get a capability to it. This is the
// generic "service discovery" layer that replaces handing every service its peers'
// endpoints statically in the manifest: a component can ask for a service by name.
//
// Wire (all through the fixed-endpoint Server transport, one word op + buffer):
//   REGISTER: op=NS_REGISTER, dataspace = [name NUL]; server records the name ->
//             the caller's reply-endpoint capability delivered with the request.
//   RESOLVE : op=NS_RESOLVE,  dataspace = [name NUL]; the server sends the
//             registered endpoint capability back on the client's OPEN reply ep.
// This needs the registry to hold GRANT on deposited caps and the client to pass a
// private reply endpoint (same handshake as Session open).
pub mod name {
    pub const NS_REGISTER: u32 = 0x7100; // dataspace=name -> reply 1/0
    pub const NS_RESOLVE: u32  = 0x7101; // dataspace=name -> reply 1, cap on reply ep
    pub const NS_UNREGISTER: u32 = 0x7102;
    /// Max service-name length (bytes, NUL-terminated in the dataspace).
    pub const NAME_MAX: usize = 64;
}

// ---- Unified Server abstraction ---------------------------------------------
//
// One trait, one handler shape, one runtime — replacing the fragmented
// serve/serve_v/serve_caps/serve_mixed/serve_session entrypoints. A component
// implements `Server::handle(&mut self, req) -> Action`; the SDK owns the receive
// loop and the reply, so the component never touches raw endpoints or reply caps.
//
// The SAME trait is exposed over two transports:
//   * fixed endpoint      -> serve_server(req_ep, reply_ep, srv)
//   * per-client sessions -> serve_server_session(open_ep, srv)
// so a service is written once (e.g. calc, fs) and mounted either way.

/// A decoded request handed to a `Server`. `data` is the caller's dataspace when
/// the request carried a shared-buffer capability (zero-copy bulk transfer).
pub struct Request<'a> {
    pub session: usize,
    pub op: u32,
    pub arg: u32,
    pub data: Option<SharedBuffer>,
    pub words: &'a [u64],
    /// Per-session label captured when this session was OPENed: the delivery
    /// badge of the caller's open-endpoint capability (seL4 badge demux). A
    /// server uses it as per-session policy state — e.g. the fs server maps a
    /// zone's badge to that zone's root directory. The kernel stamps the badge;
    /// the client cannot forge it. 0 = unbadged / root.
    pub label: u64,
    /// Monotonic session id (unique per accepted session; distinguishes a reused
    /// slot index from a new session). Per-session server state keys off this.
    pub session_id: u64,
}

/// What a `Server` wants the runtime to do after handling a request.
pub enum Action {
    Reply(u64),
    Stop,
}

/// The single service abstraction. Implement `handle`; the SDK runs the loop.
pub trait Server {
    fn handle(&mut self, req: Request) -> Action;
}

/// Run a `Server` over a FIXED request/reply endpoint pair. All callers share one
/// endpoint; replies use the one-shot Call binding, so concurrent Callers are
/// still demultiplexed. A request is `[op, word1.., buflen]` when it carries a
/// buffer cap, else `[op, arg]`.
pub(crate) fn serve_server<S: Server>(req_ep: u64, reply_ep: u64, mut srv: S) -> ! {
    let _ = reply_ep; // replies ride the one-shot binding (seL4); kept for API parity
    loop {
        let mut inw = [0u64; MSG_WORDS];
        let n = recvv(req_ep, &mut inw);
        if n == 0 { exit(0); }
        let op = inw[0] as u32;
        let cap_slot = last_cap_slot();
        let (data, arg, end) = if cap_slot >= 0 {
            let buflen = inw[n - 1] as u32;
            (recv_buffer(buflen as usize), buflen, n.saturating_sub(1))
        } else {
            (None, if n >= 2 { inw[1] as u32 } else { 0 }, n)
        };
        let words: &[u64] = if end > 2 { &inw[2..end] } else { &[] };
        match srv.handle(Request { session: 0, op, arg, data, words, label: 0, session_id: 0 }) {
            Action::Reply(rep) => { let _ = reply(rep); }
            Action::Stop => exit(0),
        }
    }
}

/// Run a `Server` as a PER-CLIENT SESSION server on `open_ep`.
pub fn serve_server_session<S: Server>(open_ep: u64, mut srv: S) -> ! {
    let mut table = SessionTable::new(open_ep);
    loop {
        while table.accept().is_some() {}
        let mut served = false;
        for i in 0..MAX_SESSIONS {
            if !table.sessions[i].live { continue; }
            let mut w = [0u64; MSG_WORDS];
            let n = recvv_nb(table.sessions[i].ep, &mut w);
            if n == 0 { continue; }
            let op = w[0] as u32;
            if op == OP_CLOSE_SESSION {
                table.sessions[i].live = false;
                let _ = reply(0);
                served = true;
                break;
            }
            let cap_slot = last_cap_slot();
            let (data, arg, end) = if cap_slot >= 0 {
                let buflen = w[n - 1] as u32;
                (recv_buffer(buflen as usize), buflen, n.saturating_sub(1))
            } else {
                (None, if n >= 2 { w[1] as u32 } else { 0 }, n)
            };
            let words: &[u64] = if end > 2 { &w[2..end] } else { &[] };
            match srv.handle(Request { session: i, op, arg, data, words, label: table.sessions[i].label, session_id: table.sessions[i].id }) {
                Action::Reply(rep) => { let _ = reply(rep); }
                Action::Stop => { table.sessions[i].live = false; let _ = reply(0); }
            }
            served = true;
            break;
        }
        if !served { sleep(1); }
    }
}

/// Blanket `Server` impl for a `(narrow, cap/wide)` closure pair — lets an
/// existing `serve_caps`-style handler run through the unified `Server` core
/// unchanged. `narrow(op,arg)` handles single-word requests; `wide(op,words,out,
/// in_cap)` handles multi-word/data requests and may return an output cap slot.
pub(crate) struct FnServer<FN, FC> {
    pub narrow: FN,
    pub wide: FC,
}
impl<FN, FC> Server for FnServer<FN, FC>
where
    FN: FnMut(u32, u32) -> Option<u64>,
    FC: FnMut(u32, &[u64], &mut [u64], i64) -> Option<(usize, i64)>,
{
    fn handle(&mut self, req: Request) -> Action {
        // Single-word, no-dataspace -> narrow dispatch.
        if req.data.is_none() && req.words.is_empty() {
            return match (self.narrow)(req.op, req.arg) {
                Some(r) => Action::Reply(r),
                None => Action::Stop,
            };
        }
        // Multi-word / dataspace -> wide dispatch. (Output-cap transfer is not used
        // by the unified core; capability-returning methods keep their own loop.)
        let mut inw = [0u64; MSG_WORDS];
        inw[0] = req.op as u64;
        let mut k = 1usize;
        for &w in req.words.iter() { if k < MSG_WORDS { inw[k] = w; k += 1; } }
        if req.data.is_some() { inw[k] = req.arg as u64; k += 1; }
        let in_cap = if req.data.is_some() { 0 } else { -1 };
        let mut outw = [0u64; MSG_WORDS];
        match (self.wide)(req.op, &inw[1..k], &mut outw, in_cap) {
            Some((n, _cap)) => Action::Reply(if n >= 1 { outw[0] } else { 0 }),
            None => Action::Stop,
        }
    }
}

// ---- Safe little-endian codecs over byte slices ----
//
// Every server used to redefine its own `fn rd64(p: *const u8, off)` / `wr64(...)`
// over raw pointers, forcing each call site into `unsafe`. These operate on plain
// `&[u8]` / `&mut [u8]` (a `SharedPage`/`SharedBuffer` slice or a parsed buffer)
// and are fully safe: reads past the end return 0 (never fault); writes past the
// end are ignored.

#[inline]
pub fn rd_u8(b: &[u8], o: usize) -> u8 { *b.get(o).unwrap_or(&0) }

#[inline]

#[inline]

#[inline]
pub fn rd_u64(b: &[u8], o: usize) -> u64 {
    if o + 8 > b.len() { return 0; }
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

#[inline]

#[inline]

#[inline]

#[inline]
pub fn wr_u64(b: &mut [u8], o: usize, v: u64) {
    if o + 8 <= b.len() { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }
}

/// Read a NUL-terminated string starting at `off` (max 255 bytes), no NUL.
#[inline]
pub fn rd_cstr(b: &[u8], off: usize) -> &[u8] {
    if off >= b.len() { return &[]; }
    let s = &b[off..];
    let n = core::cmp::min(s.len(), 255);
    let mut end = 0usize;
    while end < n { if s[end] == 0 { break; } end += 1; }
    &s[..end]
}

/// Write `s` + NUL at `off` in `b`.
#[inline]
pub fn wr_cstr(b: &mut [u8], off: usize, s: &[u8]) {
    let n = core::cmp::min(s.len(), 255);
    if off + n + 1 > b.len() { return; }
    b[off..off + n].copy_from_slice(&s[..n]);
    b[off + n] = 0;
}

// ---- SharedBuffer: a multi-page zero-copy data channel (no 4 KiB limit) ----
//
// seL4/Genode-style large-data transport: the whole buffer lives in shared
// memory. The creator allocates it from untyped memory; its capability can be
// handed to the peer over RPC (it carries GRANT). Both sides map the SAME
// physical pages, so reads/writes are zero-copy and size is bounded only by
// memory, not by MSG_WORDS or one page. IPC carries only the control words + the
// buffer capability; the bytes never travel through the message.

/// A multi-page shared byte buffer backed by a SharedRegion.
pub struct SharedBuffer {
    cap_slot: usize,
    base: *mut u8,
    len: usize,
    /// True when this buffer CREATED (owns) its region object; on drop it is
    /// destroyed so a long-lived client that allocates a buffer per call (e.g. the
    /// concurrent fs workers) does not leak a kernel region + VA slot every call.
    /// `from_cap` buffers borrow a peer-owned region and must NOT be destroyed.
    owned: bool,
}

impl Drop for SharedBuffer {
    fn drop(&mut self) {
        if self.owned {
            let _ = cap_delete(self.cap_slot);
        }
    }
}

impl SharedBuffer {
    /// Create a shared buffer of at least `bytes` bytes (page-rounded), backed by
    /// fresh untyped memory, mapped read/write.
    pub fn create(bytes: usize) -> Option<SharedBuffer> {
        if bytes == 0 { return None; }
        let pages = ((bytes + 4095) / 4096) as u64;
        // Prefer a scatter region (frames allocated individually) so a multi-MB
        // buffer does not require one physically-contiguous run — fragmentation
        // must not block, e.g., a 1.6 MB VMM image. Fall back to a contiguous
        // untyped only if scatter is unavailable. The client still sees one
        // contiguous VA (region_map guarantees that); only the physical backing
        // may be scattered.
        let r = region_create_scatter(pages)
            .or_else(|| untyped_create(pages)
                .and_then(|u| region_create_from_untyped(u, 0, pages)))?;
        let base = region_map(r)? as *mut u8;
        Some(SharedBuffer { cap_slot: r, base, len: bytes, owned: true })
    }

    /// Map an existing SharedRegion capability (delivered with an RPC by the peer)
    /// read/write as a buffer of `len` usable bytes.
    pub fn from_cap(cap_slot: usize, len: usize) -> Option<SharedBuffer> {
        let base = region_map(cap_slot)? as *mut u8;
        Some(SharedBuffer { cap_slot, base, len, owned: false })
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the kernel mapped `len` bytes at `base` (region is >= len).
        unsafe { core::slice::from_raw_parts(self.base, self.len) }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above; exclusive access via &mut self.
        unsafe { core::slice::from_raw_parts_mut(self.base, self.len) }
    }

    #[inline]
    pub fn base(&self) -> usize { self.base as usize }
    #[inline]
    pub fn len(&self) -> usize { self.len }
    #[inline]
    pub fn is_empty(&self) -> bool { self.len == 0 }
    #[inline]
    pub fn cap_slot(&self) -> usize { self.cap_slot }
}

impl Session {
    /// Call a server passing a shared buffer BY CAPABILITY (zero-copy). `words`
    /// carries the opcode and small scalar params; the buffer's region cap is
    /// attached as the input capability and `buf.len()` is appended as the last
    /// word. The server maps the SAME pages (`recv_buffer`) and reads/writes them.
    pub fn call_buffer(&self, op: u32, words: &[u64], buf: &SharedBuffer) -> u64 {
        let mut inw = [0u64; MSG_WORDS - 1];
        let mut n = 0usize;
        for &w in words.iter().take(MSG_WORDS - 2) { inw[n] = w; n += 1; }
        inw[n] = buf.len() as u64; n += 1;
        let mut out = [0u64; 1];
        let in_caps = [buf.cap_slot()];
        let _ = self.rpc_v_caps(op, &inw[..n], &in_caps, &mut out, &mut []);
        out[0]
    }
}

/// Server-side: map the shared buffer capability delivered with the most recent
/// request (obtained via `last_cap_slot`), of `len` usable bytes, read/write.
pub fn recv_buffer(len: usize) -> Option<SharedBuffer> {
    let slot = last_cap_slot();
    if slot < 0 { return None; }
    SharedBuffer::from_cap(slot as usize, len)
}



/// Volatile 64-bit read from `base + off` (for shared rings/registers written by
/// another agent or hardware; the compiler must not cache the value). Safe wrapper
/// — the caller guarantees `base + off` is mapped and 8-byte aligned.
#[inline]
pub fn volatile_read_u64(base: usize, off: usize) -> u64 {
    // SAFETY: caller guarantees a valid, aligned mapping at base+off.
    unsafe { core::ptr::read_volatile((base + off) as *const u64) }
}

/// Volatile 32-bit read from `base + off`. See `volatile_read_u64`.
#[inline]
pub fn volatile_read_u32(base: usize, off: usize) -> u32 {
    // SAFETY: caller guarantees a valid, aligned mapping at base+off.
    unsafe { core::ptr::read_volatile((base + off) as *const u32) }
}

/// Borrow `len` bytes at an already-mapped VA as a mutable slice. Used for memory
/// returned by `map_frame`/`region_map` when the caller has a raw VA. Encapsulates
/// the single `from_raw_parts_mut` so callers stay safe.
#[inline]
pub fn slice_at_mut(va: usize, len: usize) -> &'static mut [u8] {
    // SAFETY: caller guarantees `va` is a valid mapping of `len` bytes owned here.
    unsafe { core::slice::from_raw_parts_mut(va as *mut u8, len) }
}

/// Borrow `len` bytes at an already-mapped VA as a read-only slice.
#[inline]
pub fn slice_at(va: usize, len: usize) -> &'static [u8] {
    // SAFETY: caller guarantees `va` is a valid mapping of `len` bytes.
    unsafe { core::slice::from_raw_parts(va as *const u8, len) }
}

/// Borrow an already-mapped, 4-byte-aligned region as a `&mut [u32]` of `n`
/// pixels (framebuffer/scanout buffers). Encapsulates the reinterpret cast.
#[inline]
pub fn u32_slice_at_mut(va: usize, n: usize) -> &'static mut [u32] {
    // SAFETY: caller guarantees va maps >= n*4 bytes, 4-byte aligned.
    unsafe { core::slice::from_raw_parts_mut(va as *mut u32, n) }
}

// ---- Filesystem client/server protocol (single source of truth) ----
//
// Dataspace model (seL4/Genode): BULK file data travels through a SharedBuffer
// (a shared-region capability the client passes to the fs server), NOT through
// per-chunk IPC. Only small control (path + length) goes in the shared control
// page and the IPC word. These constants live here so the fs server and every
// client agree and cannot drift.
/// TCP "terminal" session protocol (single source of truth) — Genode-style
/// synchronous bulk transfer. The netstack is a separate component exposing a
/// byte stream over TCP. A client shares ONE data dataspace (SharedBuffer) with
/// it; `read`/`write` RPCs carry only a LENGTH, and the bytes move through the
/// shared buffer — never through the IPC message. Control RPCs (open/close) are
/// plain synchronous calls with the open spec string in the control page.
pub mod tcp {
    // TCP-terminal RPC opcodes. Small tags (not u64::MAX-n) so a READ/WRITE can
    // pack the byte count into the high 32 bits of the request word:
    //   w = OP | (len << 32)
    pub const OP_OPEN: u64 = 0x7401;  // words[1..] = NUL-terminated open spec
    pub const OP_CLOSE: u64 = 0x7402; // -> 0
    pub const OP_READ: u64 = 0x7403;  // +SharedBuffer cap, len high32 -> bytes read
    pub const OP_WRITE: u64 = 0x7404; // +SharedBuffer cap, len high32 -> bytes written
    pub const OP_STATE: u64 = 0x7405; // -> 1 connected / 0 not

    // ---- Per-session TCP terminal (multi-session netstack + per-zone ACL) ----
    // A client opens a session on the netstack "net-open-recv" endpoint (it may
    // hold a BADGED copy of that cap, minted by the zone manager). Every request
    // runs over the client's own session endpoint via Call (one-shot reply).
    // The netstack checks an ACL keyed by the session's badge (label): a connect
    // or listen is allowed only if (label, port) was registered by the zone
    // manager's policy call. Requests are [op, port/len] (+ ip word for CONNECT,
    // + SharedBuffer cap for READ/WRITE).
    pub const SOP_CONNECT: u32 = 0x7410; // arg=port, words[0]=ipv4 little-endian -> 1/0
    pub const SOP_LISTEN: u32 = 0x7411;  // arg=port -> 1/0
    pub const SOP_STATE: u32 = 0x7412;   // -> 1 established / 0
    pub const SOP_CLOSE: u32 = 0x7413;   // -> 0
    pub const SOP_WRITE: u32 = 0x7414;   // +SharedBuffer cap, arg=len -> bytes written
    pub const SOP_READ: u32 = 0x7415;    // +SharedBuffer cap, arg=len -> bytes read
    pub const SOP_SHUTDOWN: u32 = 0x7416; // half-close TX (send FIN), keep RX -> 1/0
    pub const SOP_LISTEN_LOCAL: u32 = 0x7417; // arg=port: listen on the zone's private loopback ip -> 1/0
    pub const SOP_CONNECT_LOCAL: u32 = 0x7418; // arg=port: connect to the zone's private loopback ip -> 1/0
}

/// Client: open a TCP terminal. `spec` = "listen:PORT" or "connect:IP:PORT".
/// Returns true if the session is up (listening / connected).
/// Client: open a TCP terminal. `spec` = "listen:PORT" or "connect:IP:PORT"
/// (dotted IPv4). Encoded in two words (spec <= 15 bytes). Returns true if up.
pub fn tcp_open(req_ep: u64, rep_ep: u64, spec: &[u8]) -> bool {
    let n = core::cmp::min(spec.len(), 31);
    let mut w = [tcp::OP_OPEN, 0u64, 0u64, 0u64, 0u64];
    for (i, &b) in spec[..n].iter().enumerate() { w[1 + i/8] |= (b as u64) << ((i % 8) * 8); }
    sendv(req_ep, &w[..5]);
    recv(rep_ep) != 0
}

/// Client: write `n` bytes from the SHARED buffer to the TCP stream. Returns bytes
/// accepted (0 = would block / closed).
pub fn tcp_write(req_ep: u64, rep_ep: u64, buf: &SharedBuffer, n: usize) -> u64 {
    send_cap(req_ep, tcp::OP_WRITE | ((n as u64) << 32), buf.cap_slot());
    recv(rep_ep)
}

/// Client: read up to `n` bytes from the TCP stream into the SHARED buffer.
/// Returns bytes read (0 = nothing available).
pub fn tcp_read(req_ep: u64, rep_ep: u64, buf: &SharedBuffer, n: usize) -> u64 {
    send_cap(req_ep, tcp::OP_READ | ((n as u64) << 32), buf.cap_slot());
    recv(rep_ep)
}

/// Per-session TCP terminal client (netstack multi-session / per-zone ACL).
/// Open on the netstack `net-open-recv` endpoint (possibly a BADGED copy from
/// the zone manager, which carries the zone label the netstack checks its ACL
/// against). All traffic runs over the returned session endpoint.
pub struct TcpSession {
    pub sess: ClientSession,
}
impl TcpSession {
    /// Open a TCP terminal session against `open_ep`.
    pub fn open(open_ep: u64) -> Option<TcpSession> {
        let rep_slot = create_endpoint(CAP_RECV | CAP_SEND | CAP_GRANT)?;
        let rep_ep = cap_objid(rep_slot)?;
        let sess = ClientSession::open(open_ep, rep_ep)?;
        Some(TcpSession { sess })
    }
    /// Connect to `10.0.2.15`-style IPv4 `ip` (host byte order) on `port`.
    /// The netstack ACL must allow (session label, port).
    pub fn connect(&self, ip: [u8; 4], port: u16) -> bool {
        let ipw = u32::from_le_bytes(ip) as u64;
        let inw = [port as u64 | (ipw << 16)];
        let mut out = [0u64; 1];
        let _ = self.sess.rpc_v(tcp::SOP_CONNECT, &inw, &mut out);
        out[0] != 0
    }
    pub fn listen(&self, port: u16) -> bool {
        let mut out = [0u64; 1];
        let _ = self.sess.rpc_v(tcp::SOP_LISTEN, &[port as u64], &mut out);
        out[0] != 0
    }
    /// Listen on the zone's private loopback address at `port`. The address is
    /// derived from the zone cap badge by netstack, so a service only needs its
    /// internal port; the external published port is never exposed to it.
    pub fn listen_local(&self, port: u16) -> bool {
        let mut out = [0u64; 1];
        let _ = self.sess.rpc_v(tcp::SOP_LISTEN_LOCAL, &[port as u64], &mut out);
        out[0] != 0
    }
    /// Connect to another service inside the SAME zone via the zone's private
    /// loopback address at `port` (the address is derived by netstack from the
    /// zone cap badge). The manager's loopback ACL must allow (zone, port).
    pub fn connect_local(&self, port: u16) -> bool {
        let mut out = [0u64; 1];
        let _ = self.sess.rpc_v(tcp::SOP_CONNECT_LOCAL, &[port as u64], &mut out);
        out[0] != 0
    }
    pub fn connected(&self) -> bool {
        let mut out = [0u64; 1];
        let _ = self.sess.rpc_v(tcp::SOP_STATE, &[], &mut out);
        out[0] != 0
    }
    pub fn write(&self, buf: &SharedBuffer) -> u64 {
        decode_reply(self.sess.call_buffer(tcp::SOP_WRITE, &[], buf)).unwrap_or(0)
    }
    pub fn read(&self, buf: &SharedBuffer) -> u64 {
        decode_reply(self.sess.call_buffer(tcp::SOP_READ, &[], buf)).unwrap_or(0)
    }
    pub fn close(&self) {
        let mut out = [0u64; 1];
        let _ = self.sess.rpc_v(tcp::SOP_CLOSE, &[], &mut out);
    }
    /// Half-close: queue a FIN after pending TX data (HTTP responses) while
    /// still receiving the peer's ACK/FIN. Returns true if a connection was open.
    pub fn shutdown(&self) -> bool {
        let mut out = [0u64; 1];
        let _ = self.sess.rpc_v(tcp::SOP_SHUTDOWN, &[], &mut out);
        out[0] != 0
    }
}

/// Client: is the session connected?
pub fn tcp_connected(req_ep: u64, rep_ep: u64) -> bool {
    send(req_ep, tcp::OP_STATE);
    recv(rep_ep) != 0
}

/// Client: close the TCP terminal.
pub fn tcp_close(req_ep: u64, rep_ep: u64) { send(req_ep, tcp::OP_CLOSE); let _ = recv(rep_ep); }

pub mod fs {
    // ---- Per-client SESSION protocol (the only fs protocol) ------------------
    // A client OPENs a session against the fs server's OPEN endpoint, then uses
    // these ops on its OWN session endpoint. Each session has its own open-file
    // handle table (per-session state), so concurrent clients stream independently.
    // A request is ONE packed word (op<<32 | arg) + (for data ops) the caller's
    // SharedBuffer capability. The buffer holds: [path NUL][payload...].
    pub const SOP_OPEN_READ: u32 = 0x51;   // arg=buf_len; buffer[0..]=path -> reply handle (0=fail)
    pub const SOP_SIZE: u32     = 0x52;    // arg=buf_len; buffer[0..]=path -> reply file size
    pub const SOP_READ: u32     = 0x53;    // arg=buf_len; handle at buffer[0..8], read offset at [8..16]; file bytes -> buffer; reply n
    pub const SOP_WRITE: u32    = 0x54;    // arg=buf_len; path@[0..], data@[256..]; reply bytes written
    pub const SOP_CLOSE: u32    = 0x55;    // arg=handle -> reply 0
    pub const SOP_STAT: u32     = 0x56;    // arg=buf_len; path@[0..] -> reply Stat{is_dir,size}
    /// Bind this session's root directory (per-session view): path@buffer[0..].
    /// The server only accepts it when the caller's open-endpoint badge equals
    /// `name_hash(path)` (a root delegated by the zone manager); unbadged
    /// sessions cannot leave the global root. Reply ok(1) / err(ERR_INVAL).
    pub const SOP_SET_ROOT: u32 = 0x50;
    /// Bytes reserved at the start of a data buffer for the path / handle header.
    pub const SESS_HDR: usize = 256;

    // ---- Unified reply envelope (status vs data separated) -------------------
    //
    // A session reply is ONE word. To make "the call failed" distinguishable from
    // "the call returned 0" (a 0-byte file vs a missing file), every reply is an
    // envelope:
    //
    //   bit 63      = error flag
    //   error:       low 32 bits = errno (ERR_*)
    //   ok:          low 63 bits = the value (size / bytes written / handle)
    //
    // `Reply::ok(v)` / `Reply::err(e)` build it; `decode_reply(word)` splits it. The
    // STAT reply packs is_dir into bit 62 (inside the OK value), so it coexists.
    pub const REPLY_ERR: u64 = 1 << 63;
    /// STAT: directory flag lives at bit 62 of an OK reply (below the error bit).
    pub const STAT_DIR: u64 = 1 << 62;
    /// Mask for the payload of an OK reply (all bits except the error flag).
    pub const REPLY_VALUE_MASK: u64 = !REPLY_ERR;

    // errno values (kept small + stable; the subset fs ops need).
    pub const ERR_NONE: u32 = 0;
    pub const ERR_NOENT: u32 = 2;   // no such file or directory
    pub const ERR_IO: u32 = 5;      // I/O error
    pub const ERR_NOTDIR: u32 = 20; // not a directory
    pub const ERR_ISDIR: u32 = 21;  // is a directory
    pub const ERR_INVAL: u32 = 22;  // invalid argument
    pub const ERR_NOSPC: u32 = 28;  // no space left
    pub const ERR_ROFS: u32 = 30;   // read-only filesystem
}

/// Build/parse the one-word fs reply envelope. `ok(v)` sets the value bits,
/// `err(e)` sets the error flag + errno; `decode` returns Ok(value) / Err(errno).
#[derive(Clone, Copy)]
pub struct Reply(pub u64);
impl Reply {
    #[inline]
    pub fn ok(v: u64) -> Reply { Reply(v & fs::REPLY_VALUE_MASK) }
    #[inline]
    pub fn err(e: u32) -> Reply { Reply(fs::REPLY_ERR | (e as u64)) }
    #[inline]
    pub fn word(self) -> u64 { self.0 }
    #[inline]
    pub fn decode(self) -> Result<u64, u32> {
        if self.0 & fs::REPLY_ERR != 0 { Err((self.0 & 0xffff_ffff) as u32) } else { Ok(self.0) }
    }
}

/// Decode a raw fs reply word into Ok(value) / Err(errno).
#[inline]
pub(crate) fn decode_reply(word: u64) -> Result<u64, u32> {
    Reply(word).decode()
}

/// A STAT result: directory flag + size, carried in an OK reply envelope.
#[derive(Clone, Copy)]
pub struct Stat {
    pub is_dir: bool,
    pub size: u64,
}
impl Stat {
    #[inline]
    pub fn to_word(self) -> u64 {
        let mut w = self.size & !fs::STAT_DIR;
        if self.is_dir { w |= fs::STAT_DIR; }
        w
    }
    #[inline]
    pub fn from_word(w: u64) -> Stat {
        Stat { is_dir: w & fs::STAT_DIR != 0, size: w & !fs::STAT_DIR & fs::REPLY_VALUE_MASK }
    }
}

/// A per-client filesystem SESSION (the recommended fs client). Open once against
/// the fs server's OPEN endpoint; then read/write whole files, each request on
/// your OWN session endpoint with your OWN buffer. The server keeps per-session
/// open-file state, so concurrent clients stream independently.
pub struct FsSession {
    sess: ClientSession,
}

impl FsSession {
    /// Open a session against the fs server. `open_ep` = the server's OPEN endpoint
    /// (SEND cap). Mints a private reply endpoint internally and returns the bound
    /// session, or None if the server refused.
    pub fn open(open_ep: u64) -> Option<FsSession> {
        let rep_slot = create_endpoint(CAP_RECV | CAP_SEND | CAP_GRANT)?;
        let rep_ep = cap_objid(rep_slot)?;
        let sess = ClientSession::open(open_ep, rep_ep)?;
        Some(FsSession { sess })
    }

    /// Open a session rooted at `root` (e.g. b"/z/a"). The fs server honours the
    /// root only if the open-endpoint cap carries the matching zone badge
    /// (FNV-1a hash of `root`, minted by the zone manager). The root is set by a
    /// `SOP_SET_ROOT` request on the session; a client without a badge cannot
    /// set a root and stays at the server's global root.
    pub fn open_root(open_ep: u64, root: &[u8]) -> Option<FsSession> {
        let s = Self::open(open_ep)?;
        if !root.is_empty() {
            let mut q = SharedBuffer::create(fs::SESS_HDR)?;
            wr_cstr(q.as_mut_slice(), 0, root);
            let r = decode_reply(s.sess.call_buffer(fs::SOP_SET_ROOT, &[], &q));
            if r.is_err() { return None; }
        }
        Some(s)
    }

    /// Read the whole file at `path`. Returns (buffer, len) on success. Fails if the
    /// file does not exist OR is unreadable — both now surfaced as errors (not a
    /// confusing "size 0"), and a genuinely 0-byte file returns Ok(len 0).
    pub fn read_all(&self, path: &[u8]) -> Option<(SharedBuffer, usize)> {
        match self.try_read_all(path) {
            Ok(v) => Some(v),
            Err(_) => None,
        }
    }

    /// Error-aware `read_all`: `Err(errno)` distinguishes "missing" (ERR_NOENT) from
    /// "empty" (Ok with len 0) and other failures — the mature-reply path.
    pub fn try_read_all(&self, path: &[u8]) -> Result<(SharedBuffer, usize), u32> {
        if path.len() + 1 > fs::SESS_HDR { return Err(fs::ERR_INVAL); }
        // Size query (error-aware: a missing file is ERR_NOENT, not size 0).
        let mut q = SharedBuffer::create(fs::SESS_HDR).ok_or(fs::ERR_NOSPC)?;
        wr_cstr(q.as_mut_slice(), 0, path);
        let size = decode_reply(self.sess.call_buffer(fs::SOP_SIZE, &[], &q))? as usize;
        // A genuine 0-byte file: return an empty buffer with Ok(0).
        let cap = fs::SESS_HDR + size;
        let mut buf = SharedBuffer::create(cap).ok_or(fs::ERR_NOSPC)?;
        wr_cstr(buf.as_mut_slice(), 0, path);
        if size == 0 {
            return Ok((buf, 0));
        }
        let got = decode_reply(self.sess.call_buffer(fs::SOP_READ, &[size as u64], &buf))? as usize;
        if got != size { return Err(fs::ERR_IO); }
        // Move the payload to the front so callers see bytes [0..size].
        buf.as_mut_slice().copy_within(fs::SESS_HDR..fs::SESS_HDR + size, 0);
        Ok((buf, size))
    }

    /// Write `data` to `path`. Returns true if the whole file was written.
    pub fn write_all(&self, path: &[u8], data: &[u8]) -> bool {
        self.try_write_all(path, data).is_ok()
    }

    /// Error-aware `write_all`: `Err(errno)` says why (ERR_NOSPC, ERR_ROFS, ...).
    pub fn try_write_all(&self, path: &[u8], data: &[u8]) -> Result<(), u32> {
        let len = data.len();
        if len == 0 || path.len() + 1 > fs::SESS_HDR { return Err(fs::ERR_INVAL); }
        let cap = fs::SESS_HDR + len;
        let mut buf = SharedBuffer::create(cap).ok_or(fs::ERR_NOSPC)?;
        wr_cstr(buf.as_mut_slice(), 0, path);
        buf.as_mut_slice()[fs::SESS_HDR..fs::SESS_HDR + len].copy_from_slice(data);
        let wrote = decode_reply(self.sess.call_buffer(fs::SOP_WRITE, &[len as u64], &buf))? as usize;
        if wrote == len { Ok(()) } else { Err(fs::ERR_NOSPC) }
    }

    /// Stat a path: Ok(Stat{is_dir,size}) or Err(errno). Distinguishes "missing"
    /// (Err(NOENT)) from "0-byte file" (Ok size 0) — impossible with the old raw 0.
    pub fn try_stat(&self, path: &[u8]) -> Result<Stat, u32> {
        if path.len() + 1 > fs::SESS_HDR { return Err(fs::ERR_INVAL); }
        let mut q = SharedBuffer::create(fs::SESS_HDR).ok_or(fs::ERR_NOSPC)?;
        wr_cstr(q.as_mut_slice(), 0, path);
        let w = decode_reply(self.sess.call_buffer(fs::SOP_STAT, &[], &q))?;
        Ok(Stat::from_word(w))
    }
}

// ---- Per-client Sessions (Genode-style) ----------------------------------
//
// The fixed-endpoint model (`serve_*`) lets MANY clients share one request
// endpoint. This module adds the Genode `Session` lifecycle on top of the
// capability primitives: a client OPENs a session by sending one of ITS OWN reply
// endpoint capabilities; the server MINTS a fresh Endpoint OBJECT for that client
// and hands it back as a capability. Each client then talks to the server on its
// OWN endpoint, so sessions are isolated, independently authorizable, and can be
// closed without affecting other clients.
//
// Wire (client -> server, a Call so the server knows the reply binding):
//   in_caps = [client_reply_ep_slot]        (the client's private reply endpoint)
//   words   = [OP_OPEN]
// Server:
//   let sess_slot = create_endpoint(SEND|RECV|GRANT)   // this client's endpoint
//   send_cap(client_reply_ep, session_id, sess_slot)   // hand it to the client
// Client:
//   session_id = recv(client_reply_ep)
//   sess_ep    = cap_objid(last_cap_slot())            // the server's ep object
//   ... then Session::rpc(sess_ep, client_reply_ep, op, arg) ...
//
// This is the same shape as Genode's `Session_capability` handshake, expressed
// with the kernel's endpoint + capability primitives.

/// Opcode a client sends to OPEN a per-client session (high 32 bits).
pub(crate) const OP_OPEN_SESSION: u32 = 0xFFFF_FF00;
/// Opcode a client sends to CLOSE its session (high 32 bits).
pub(crate) const OP_CLOSE_SESSION: u32 = 0xFFFF_FF01;

/// The maximum number of simultaneous per-client sessions a server tracks.
// Per-server concurrent session cap. Raised from 16: a boot with many zones
// opens one long-lived fs session per zone manager plus per-service sessions
// (init + managers + zone services + subzone managers quickly exceed 16).
pub const MAX_SESSIONS: usize = 64;

/// One server-side session: the endpoint the server receives this client's
/// requests on, the id it handed the client, and a per-session opaque state word
/// the server may use to key client context.
#[derive(Clone, Copy)]
pub(crate) struct SessionSlot {
    pub ep: u64,
    pub id: u64,
    pub state: u64,
    pub live: bool,
    /// Caller's open-endpoint delivery badge captured at OPEN (server-side
    /// per-session policy label, e.g. the zone name badge for an fs root).
    pub label: u64,
    /// The opening client's task id, so the server can reap this session when the
    /// client dies WITHOUT sending CLOSE (crashed clients must not leak slots).
    /// 0 = unknown (kernel-granted/open-by-hand session).
    pub client: u64,
}
impl SessionSlot {
    pub const EMPTY: SessionSlot = SessionSlot { ep: 0, id: 0, state: 0, live: false, label: 0, client: 0 };
}

/// Client side: open a session against a service whose OPEN endpoint is
/// `open_ep`. The client supplies a private reply endpoint it mints itself and
/// holds RECV on. Returns a `ClientSession` bound to the minted per-client
/// endpoint, or None if the server refused.
pub struct ClientSession {
    pub id: u64,
    pub ep: u64,        // the server-provided session endpoint object id
    reply_ep: u64,      // the client's private reply endpoint (RECV here)
}

impl ClientSession {
    /// Open a session. `open_ep` = service OPEN endpoint (SEND cap); `reply_ep` =
    /// the client's OWN reply endpoint object id (must hold RECV on it).
    pub fn open(open_ep: u64, reply_ep: u64) -> Option<ClientSession> {
        // Send the OPEN call carrying our reply-endpoint cap; the arg word carries
        // our tid so the server can reap the session if we die without CLOSE.
        let reply_slot = find_cap_of_obj(reply_ep)?;
        send_cap(open_ep, pack(OP_OPEN_SESSION, self_tid() as u32), reply_slot);
        let id = recv(reply_ep);
        let sess_slot = last_cap_slot();
        if id == 0 || id == u64::MAX || sess_slot < 0 {
            return None;
        }
        let ep = cap_objid(sess_slot as usize)?;
        Some(ClientSession { id, ep, reply_ep })
    }
    /// One RPC to the session endpoint. Wire = [op, arg] (op is word0, arg word1)
    /// so it matches the dataspace request encoding ([op, ..., buflen]).
    pub fn rpc(&self, op: u32, arg: u32) -> u64 {
        let mut out = [0u64; 1];
        let inw = [op as u64, arg as u64];
        let _ = Session::new(self.ep, self.reply_ep).rpc_v_caps(op, &inw[1..], &[], &mut out, &mut []);
        out[0]
    }
    /// Multi-word RPC on this session (Call with no input/output caps): words
    /// follow the opcode. Used by protocols with a small multi-word request
    /// (e.g. TCP SOP_CONNECT carrying [port, ip]).
    pub fn rpc_v(&self, op: u32, in_words: &[u64], out: &mut [u64]) -> usize {
        Session::new(self.ep, self.reply_ep).rpc_v_caps(op, in_words, &[], out, &mut [])
    }
    /// From a shared control page the client filled, issue a dataspace RPC that
    /// carries a buffer capability (zero-copy), on this session.
    pub fn call_buffer(&self, op: u32, words: &[u64], buf: &SharedBuffer) -> u64 {
        let mut inw = [0u64; MSG_WORDS - 1];
        let mut n = 0usize;
        for &w in words.iter().take(MSG_WORDS - 2) { inw[n] = w; n += 1; }
        inw[n] = buf.len() as u64; n += 1;
        let mut out = [0u64; 1];
        let _ = Session::new(self.ep, self.reply_ep)
            .rpc_v_caps(op, &inw[..n], &[buf.cap_slot()], &mut out, &mut []);
        out[0]
    }
}

/// Find the capability slot whose object id equals `objid` (so a client can hand
/// the server a cap to an endpoint it already holds). Scans Endpoint caps.
fn find_cap_of_obj(objid: u64) -> Option<usize> {
    let mut i = 0usize;
    while let Some(slot) = find_cap_nth(CAP_ENDPOINT, i) {
        if cap_objid(slot) == Some(objid) {
            return Some(slot);
        }
        i += 1;
    }
    None
}

/// Server side: a per-client session manager. The server registers ONE OPEN
/// endpoint (clients send OPEN calls there); `accept()` turns an OPEN request into
/// a live per-client endpoint. After accepting, the server polls all live session
/// endpoints with `poll()` (non-blocking) and can serve each client independently.
pub struct SessionTable {
    pub open_ep: u64,
    pub sessions: [SessionSlot; MAX_SESSIONS],
    next_id: u64,
}

impl SessionTable {
    pub const fn new(open_ep: u64) -> SessionTable {
        SessionTable { open_ep, sessions: [SessionSlot::EMPTY; MAX_SESSIONS], next_id: 1 }
    }

    /// Try to accept one pending OPEN request on the open endpoint. If a client is
    /// opening, mint its per-client endpoint, hand it back on the client's reply
    /// endpoint (the cap delivered with the OPEN), and record the session.
    /// Returns the accepted session id, or None if nobody is opening.
    pub fn accept(&mut self) -> Option<u64> {
        // Reap crashed clients first, so a dead client never permanently consumes
        // a session slot (and MAX_SESSIONS can't fill with zombies).
        self.reap_dead();
        let mut w = [0u64; 1];
        let n = recvv_nb(self.open_ep, &mut w);
        if n == 0 {
            return None;
        }
        let op = unpack_op(w[0]);
        if op != OP_OPEN_SESSION {
            return None;
        }
        // The OPEN carried the client's reply-endpoint cap (last_cap_slot) and the
        // client's tid in the arg word (so we can reap it if it dies without CLOSE).
        let client_reply_slot = last_cap_slot();
        if client_reply_slot < 0 {
            return None;
        }
        let client_tid = unpack_arg(w[0]) as u64;
        // seL4-style badge demux: the badge of the client's OPEN-endpoint cap
        // becomes this session's label (kernel-stamped, unforgeable).
        let client_label = msg_badge();
        let client_reply_ep = cap_objid(client_reply_slot as usize)?;
        // Mint this client's private endpoint (SEND so the client can send to it,
        // RECV so we can receive, GRANT so we may hand it out).
        let sess_slot = create_endpoint(CAP_READ | CAP_WRITE | CAP_SEND | CAP_RECV | CAP_GRANT)?;
        let ep = cap_objid(sess_slot)?;
        // Find a free slot.
        let mut idx = None;
        for (i, s) in self.sessions.iter().enumerate() {
            if !s.live { idx = Some(i); break; }
        }
        let i = idx?;
        let id = self.next_id;
        self.next_id += 1;
        self.sessions[i] = SessionSlot { ep, id, state: 0, live: true, label: client_label, client: client_tid };
        // Hand the session id + the new endpoint cap to the client on ITS reply ep.
        send_cap(client_reply_ep, id, sess_slot);
        Some(id)
    }

    /// Reap sessions whose client task has died. A client that crashes (rather than
    /// sending CLOSE) would otherwise leak its slot forever; the server calls this
    /// periodically (each accept pass / poll) so `MAX_SESSIONS` never fills with
    /// dead clients. Returns how many sessions were reaped.
    pub fn reap_dead(&mut self) -> usize {
        let mut n = 0;
        for i in 0..MAX_SESSIONS {
            let s = &self.sessions[i];
            if s.live && s.client != 0 && !task_alive(s.client as usize) {
                self.sessions[i].live = false;
                self.sessions[i].client = 0;
                n += 1;
            }
        }
        n
    }

    /// Non-blocking poll: if any live session has a pending request, run
    /// `handler(session, op, arg)` and reply on that session's endpoint. Returns
    /// Some((session_index, op, arg)) served, or None if nothing was pending.
    pub fn poll<F>(&mut self, mut handler: F) -> Option<(usize, u32, u32)>
    where
        F: FnMut(&mut SessionSlot, u32, u32) -> Option<u64>,
    {
        for i in 0..MAX_SESSIONS {
            if !self.sessions[i].live { continue; }
            let mut w = [0u64; 1];
            if recvv_nb(self.sessions[i].ep, &mut w) == 0 { continue; }
            let op = unpack_op(w[0]);
            let arg = unpack_arg(w[0]);
            if op == OP_CLOSE_SESSION {
                self.sessions[i].live = false;
                let _ = reply(0);
                return Some((i, op, arg));
            }
            match handler(&mut self.sessions[i], op, arg) {
                Some(rep) => { let _ = reply(rep); }
                None => { self.sessions[i].live = false; let _ = reply(0); }
            }
            return Some((i, op, arg));
        }
        None
    }

    pub fn live_count(&self) -> usize {
        self.sessions.iter().filter(|s| s.live).count()
    }

    /// Is session slot `i` still live? (server-side cleanup keyed by index)
    pub fn is_live(&self, i: usize) -> bool {
        i < MAX_SESSIONS && self.sessions[i].live
    }

    /// Policy label (caller open-endpoint badge) of session slot `i`.
    pub fn label_of(&self, i: usize) -> u64 {
        if i < MAX_SESSIONS { self.sessions[i].label } else { 0 }
    }

    /// Full multi-word + capability poll on live sessions: returns a decoded
    /// `Request` (op, arg, words, data buffer, session index/label/id) to the
    /// closure. This is the TCP-terminal server shape: a request can be
    /// multi-word (OPEN spec) and carry a SharedBuffer (READ/WRITE) on the
    /// session's own endpoint.
    pub fn poll_req<F>(&mut self, mut handler: F) -> Option<(usize, u32, u32)>
    where
        F: FnMut(Request) -> Option<u64>,
    {
        for i in 0..MAX_SESSIONS {
            if !self.sessions[i].live { continue; }
            let mut w = [0u64; MSG_WORDS];
            let n = recvv_nb(self.sessions[i].ep, &mut w);
            if n == 0 { continue; }
            let op0 = w[0] as u32;
            if op0 == OP_CLOSE_SESSION {
                self.sessions[i].live = false;
                let _ = reply(0);
                return Some((i, op0, 0));
            }
            let cap_slot = last_cap_slot();
            let (data, arg, end) = if cap_slot >= 0 {
                let buflen = w[n - 1] as u32;
                (recv_buffer(buflen as usize), buflen, n.saturating_sub(1))
            } else {
                (None, if n >= 2 { w[1] as u32 } else { 0 }, n)
            };
            let words: &[u64] = if end > 2 { &w[2..end] } else { &[] };
            let label = self.sessions[i].label;
            let sid = self.sessions[i].id;
            let req = Request { session: i, op: op0, arg, data, words, label, session_id: sid };
            match handler(req) {
                Some(rep) => { let _ = reply(rep); }
                None => { self.sessions[i].live = false; let _ = reply(0); }
            }
            return Some((i, op0, arg));
        }
        None
    }

    /// Dataspace-capable poll: like `poll`, but a request may carry a shared-buffer
    /// capability (delivered with the call). The handler receives the request word,
    /// the delivered buffer length (from the op word's low 32 bits) and the mapped
    /// `SharedBuffer` (if a cap arrived). This is what a per-client FILE-SYSTEM
    /// session needs: each client's data crosses as a capability on ITS endpoint,
    /// and the handler can key per-session open-file state via `slot.state`.
    /// Returns Some((index, op, arg)) served, or None.
    pub fn poll_buf<F>(&mut self, mut handler: F) -> Option<(usize, u32, u32)>
    where
        F: FnMut(usize, &mut SessionSlot, u32, u32, Option<SharedBuffer>) -> Option<u64>,
    {
        for i in 0..MAX_SESSIONS {
            if !self.sessions[i].live { continue; }
            // Receive up to MSG_WORDS: [op, word1, ..., buflen] (call_buffer appends
            // the buffer length as the LAST word; a plain rpc has [op, arg]).
            let mut w = [0u64; MSG_WORDS];
            let n = recvv_nb(self.sessions[i].ep, &mut w);
            if n == 0 { continue; }
            let op = w[0] as u32;
            if op == OP_CLOSE_SESSION {
                self.sessions[i].live = false;
                let _ = reply(0);
                return Some((i, op, 0));
            }
            // A buffer capability, if delivered, is the request's dataspace; its
            // usable length is the trailing word. Otherwise `arg` is word[1].
            let cap_slot = last_cap_slot();
            let (buf, arg) = if cap_slot >= 0 {
                let buflen = w[n - 1] as u32;
                (recv_buffer(buflen as usize), buflen)
            } else {
                let arg = if n >= 2 { w[1] as u32 } else { 0 };
                (None, arg)
            };
            match handler(i, &mut self.sessions[i], op, arg, buf) {
                Some(rep) => { let _ = reply(rep); }
                None => { self.sessions[i].live = false; let _ = reply(0); }
            }
            return Some((i, op, arg));
        }
        None
    }
}

// ---- vDSO-style clock page (READ-only, mapped at a fixed VA by the kernel) ----
/// Fixed user VA where the kernel maps the read-only clock page.
/// Arch-specific to match the kernel's clock.rs: riscv64 Sv39 user VA is < 0x40_0000_0000.
#[cfg(target_arch = "riscv64")]
pub(crate) const CLOCK_VA: u64 = 0x23_0000_0000;
#[cfg(not(target_arch = "riscv64"))]
pub(crate) const CLOCK_VA: u64 = 0x80_2000_0000;

#[repr(C)]
struct ClockPage {
    magic: u64,
    ticks: u64,
    hz: u64,
    seconds: u64,
    millis: u64,
    counter: u64,
    counter_hz: u64,
    ns: u64,
}

/// Read the raw timer tick count (no syscall — a plain memory load).
#[cfg(not(target_os = "linux"))]
#[inline]
pub fn clock_ticks() -> u64 {
    // SAFETY: the kernel maps this page READ-only into every task at CLOCK_VA.
    unsafe { core::ptr::read_volatile((CLOCK_VA + 8) as *const u64) }
}
/// base-linux: no clock page — ticks are milliseconds of monotonic time.
#[cfg(target_os = "linux")]
#[inline]
pub fn clock_ticks() -> u64 { crate::linux::mono_ns() / 1_000_000 }

/// Nanoseconds since boot. The clock page snapshots `ns` and the arch counter
/// on every timer tick; on x86_64/aarch64 we also read the live arch counter
/// (TSC / CNTVCT) so the value has sub-tick resolution.
#[inline]
#[cfg(not(target_os = "linux"))]
pub fn clock_ns() -> u64 {
    let base = unsafe { core::ptr::read_volatile((CLOCK_VA + 56) as *const u64) };
    let c_ts = unsafe { core::ptr::read_volatile((CLOCK_VA + 40) as *const u64) };
    let hz = unsafe { core::ptr::read_volatile((CLOCK_VA + 48) as *const u64) };
    #[cfg(target_arch = "x86_64")]
    let now = { let lo: u32; let hi: u32; unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); } ((hi as u64) << 32) | lo as u64 };
    #[cfg(target_arch = "aarch64")]
    let now = { let v: u64; unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack)); } v };
    #[cfg(target_arch = "riscv64")]
    let now = 0u64;
    if hz != 0 && c_ts != 0 && now >= c_ts {
        base.wrapping_add((now - c_ts).saturating_mul(1_000_000_000) / hz)
    } else {
        base
    }
}
#[cfg(target_os = "linux")]
#[inline]
pub fn clock_ns() -> u64 { crate::linux::mono_ns() }

/// High-resolution monotonic counter snapshot from the clock page (arch counter
/// value at the last tick) and its frequency (Hz); 0 if the arch has none.
#[inline]
#[cfg(not(target_os = "linux"))]
pub fn clock_counter() -> (u64, u64) {
    let v = unsafe { core::ptr::read_volatile((CLOCK_VA + 40) as *const u64) };
    let hz = unsafe { core::ptr::read_volatile((CLOCK_VA + 48) as *const u64) };
    (v, hz)
}
#[cfg(target_os = "linux")]
#[inline]
pub fn clock_counter() -> (u64, u64) { (crate::linux::mono_ns(), 1_000_000_000) }

/// Timer frequency in Hz (ticks per second).
#[inline]

/// Milliseconds since boot.
#[inline]
#[cfg(not(target_os = "linux"))]
pub fn clock_millis() -> u64 {
    unsafe { core::ptr::read_volatile((CLOCK_VA + 32) as *const u64) }
}
#[cfg(target_os = "linux")]
#[inline]
pub fn clock_millis() -> u64 { crate::linux::mono_ns() / 1_000_000 }
