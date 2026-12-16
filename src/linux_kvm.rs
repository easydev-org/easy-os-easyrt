//! linux_kvm.rs — base-linux **KVM backend for the easyos VCPU mechanisms**.
//!
//! An easyos "user-space VMM" (e.g. easy-hypervisor's `easyos-server`, built with
//! `--features easyos-real-sys`) is written against the microkernel's VCPU ABI:
//! it does `VCPU_CREATE`, programs guest state with `VCPU_VMWRITE` (VMCS fields),
//! runs `VCPU_RUN` and reads the VMX exit reason, and drives I/O / MSR / CPUID
//! exits. On the easyos microkernel those mechanisms are *VMX executed in ring 0*.
//!
//! base-linux has no VMCS, but it has KVM (the L0 hypervisor). So this module
//! **flattens** the easyos VCPU mechanism onto KVM: it keeps a shadow of the VMCS
//! fields the VMM programs, translates the guest architectural state onto
//! `KVM_SET_SREGS/REGS/MSRS` at `VCPU_RUN`, calls `KVM_RUN`, and translates the KVM
//! exit back into the exact VMX basic-exit-reason encoding the VMM expects.
//!
//! This mirrors, one-for-one, how `linux.rs` already emulates endpoints (AF_UNIX),
//! pages (memfd), spawn (fork+execveat): same ABI, a Linux-primitive body.

#![allow(dead_code)]

use core::arch::asm;

use crate::sys;

// ---- raw Linux syscalls we need beyond what linux.rs already wraps -----------
const SYS_OPENAT: u64 = 257;
const SYS_CLOSE: u64 = 3;
const SYS_IOCTL: u64 = 16;
const SYS_MMAP: u64 = 9;
const SYS_O_RDWR: u64 = 2;
const SYS_AT_FDCWD: u64 = (-100i64) as u64;

// mmap prot/flags for the kvm_run page
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 0x01;

unsafe fn sys6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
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
unsafe fn ioctl(fd: u64, req: u64, arg: u64) -> i64 { sys6(SYS_IOCTL, fd, req, arg, 0, 0, 0) }

// ---- KVM ioctl numbers (linux/kvm.h, KVMIO = 0xAE) --------------------------
// _IO/_IOW/_IOR/_IOWR computed for x86-64 (same formulas the kernel uses).
const fn ioc(dir: u64, nr: u64, size: u64) -> u64 {
    (dir << 30) | (size << 16) | (0xAE << 8) | nr
}
const KVM_GET_API_VERSION: u64      = ioc(0, 0x00, 0);
const KVM_CREATE_VM: u64            = ioc(0, 0x01, 0);
const KVM_GET_VCPU_MMAP_SIZE: u64   = ioc(0, 0x04, 0);
const KVM_SET_USER_MEMORY_REGION: u64 = ioc(1, 0x46, 32); // _IOW
const KVM_CREATE_VCPU: u64          = ioc(0, 0x41, 0);
const KVM_CREATE_IRQCHIP: u64       = ioc(0, 0x60, 0);
const KVM_ENABLE_CAP: u64           = ioc(1, 0xa3, 104);
const KVM_GET_IRQCHIP: u64           = ioc(3, 0x62, 520); // _IOWR struct kvm_irqchip (dummy[512]+8)
const KVM_SET_IRQCHIP: u64           = ioc(2, 0x63, 520); // _IOR(0xAE,0x63,520) -- SET_IRQCHIP is _IOR dir=2, size 520
const KVM_CREATE_PIT2: u64          = ioc(1, 0x77, 64);   // struct kvm_pit_config { __u32 flags; __u32 pad[15]; } = 64 bytes
const KVM_GET_REGS: u64             = ioc(2, 0x81, 144);  // _IOR (18 u64)
const KVM_SET_REGS: u64             = ioc(1, 0x82, 144);  // _IOW
const KVM_GET_SREGS: u64            = ioc(2, 0x83, 312);  // _IOR (13*? -> see struct)
const KVM_SET_SREGS: u64            = ioc(1, 0x84, 312);  // _IOW
const KVM_RUN: u64                  = ioc(0, 0x80, 0);
const KVM_IRQ_LINE: u64             = ioc(1, 0x61, 8);    // _IOW (u32 irq + u32 level)
const KVM_SET_MSRS: u64             = ioc(1, 0x89, 8);    // _IOW (header size 8)
const KVM_GET_MSRS: u64             = ioc(3, 0x88, 8);    // _IOWR (header size 8)
const KVM_IRQFD: u64                = ioc(1, 0x76, 32);   // _IOW struct kvm_irqfd{fd,gsi,flags,resamplefd,pad[16]}
const SYS_EVENTFD2: u64             = 290;
const SYS_CLONE: u64                = 56;
const SYS_NANOSLEEP: u64            = 35;
const SYS_FORK: u64                 = 57;
const SYS_RT_SIGACTION: u64         = 13;
const SYS_SETITIMER: u64            = 38;
const KVM_GET_LAPIC: u64            = ioc(2, 0x8e, 1024); // _IOR(0xAE,0x8e,1024) kvm_lapic_state (verified vs ehyp: 0x8400ae8e)
const KVM_SET_LAPIC: u64            = ioc(1, 0x8f, 1024); // _IOW(0xAE,0x8f,1024) (verified vs ehyp: 0x4400ae8f)
const KVM_SIGNAL_MSI: u64           = ioc(1, 0xa5, 32);
const KVM_INTERRUPT: u64            = 0xAE61;
const KVM_SET_TSC_KHZ: u64          = 0xAEA2; // _IO(KVMIO,0xA2): pin vCPU TSC rate // _IO(KVMIO,0x61): inject a vector directly into the vCPU   // _IOW struct kvm_msi (32 bytes)
const SIGALRM: u64                  = 14;
const ITIMER_REAL: u64              = 0;
const KVM_GET_XCRS: u64             = ioc(2, 0xa6, 0);    // _IOR (variable)
const KVM_SET_XCRS: u64             = ioc(1, 0xa7, 0);    // _IOW (variable)

// KVM_EXIT_* reason codes
const KVM_EXIT_IO: u32 = 2;
const KVM_EXIT_HLT: u32 = 5;
const KVM_EXIT_SHUTDOWN: u32 = 8;
const KVM_EXIT_MMIO: u32 = 6;
const KVM_EXIT_IRQ_WINDOW_OPEN: u32 = 7;
const KVM_EXIT_X86_RDMSR: u32 = 29;
const KVM_EXIT_X86_WRMSR: u32 = 30;
const KVM_EXIT_INTR: u32 = 10;
const KVM_EXIT_FAIL_ENTRY_R: u32 = 9;

// ---- x86 KVM structs (asm/kvm.h) --------------------------------------------
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmSegment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub type_: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}
impl KvmSegment {
    const fn zero() -> Self {
        KvmSegment { base: 0, limit: 0, selector: 0, type_: 0, present: 0, dpl: 0, db: 0, s: 0, l: 0, g: 0, avl: 0, unusable: 0, padding: 0 }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmDtable { pub base: u64, pub limit: u16, pub padding: [u16; 3] }

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmSregs {
    pub cs: KvmSegment,
    pub ds: KvmSegment,
    pub es: KvmSegment,
    pub fs: KvmSegment,
    pub gs: KvmSegment,
    pub ss: KvmSegment,
    pub tr: KvmSegment,
    pub ldt: KvmSegment,
    pub gdt: KvmDtable,
    pub idt: KvmDtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmRegs {
    pub rax: u64, pub rbx: u64, pub rcx: u64, pub rdx: u64,
    pub rsi: u64, pub rdi: u64, pub rsp: u64, pub rbp: u64,
    pub r8: u64, pub r9: u64, pub r10: u64, pub r11: u64,
    pub r12: u64, pub r13: u64, pub r14: u64, pub r15: u64,
    pub rip: u64, pub rflags: u64,
}

#[repr(C)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

/// The relevant prefix of `struct kvm_run` up to and including the exit union
/// members we read. `kvm_run` is mmap'd; we only touch fields at fixed offsets.
/// Layout (linux/kvm.h): request_interrupt_window(0), immediate_exit(1),
/// padding1(2..8), exit_reason(u32 @8), ready_for_interrupt_injection(12),
/// if_flag(13), flags(u16 @14), cr8(16), apic_base(24), union @32.
const RUN_EXIT_REASON: usize = 8;
const RUN_READY_FOR_IRQ: usize = 12;
const RUN_UNION: usize = 32;
// union members we read (offsets within the union):
//   io: direction(0), size(1), port(u16@2), count(u32@4), data_offset(u64@8)
//   mmio: phys_addr(u64@0), data[8](@8), len(u32@16), is_write(u8@20)
//   x86_rdmsr: status(u32@0), data(u64@4), index(u32@12)
//   x86_wrmsr: status(u32@0), data(u64@4), index(u32@12)

const KVM_GET_SUPPORTED_CPUID: u64 = ioc(3, 0x05, 8); // _IOWR, sizeof(struct kvm_cpuid2) = 8 (nent+pad)
const KVM_SET_CPUID2: u64 = ioc(1, 0x90, 8);          // _IOW, sizeof(struct kvm_cpuid2) = 8

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmCpuidEntry2 {
    function: u32, index: u32, flags: u32,
    eax: u32, ebx: u32, ecx: u32, edx: u32,
    padding: [u32; 3],
}

pub const MAX_CPUID_ENTRIES: usize = 256;

#[repr(C)]
struct KvmCpuid2 {
    nent: u32,
    padding: u32,
    entries: [KvmCpuidEntry2; MAX_CPUID_ENTRIES],
}

pub const MAX_VCPU: usize = 8;

#[derive(Clone, Copy)]
pub struct KvmVcpu {
    pub used: bool,
    pub vm_fd: i32,
    pub vcpu_fd: i32,
    pub run: *mut u8,     // mmap'd kvm_run
    pub run_size: usize,
    pub memslot_done: bool,
    pub started: bool,
    // Shadow VMCS: the small fixed set of fields the VMM programs. We keep a
    // dense lookup because the VMCS field encodings are sparse.
    pub vmcs: [(u32, u64); 192],
    pub nvmcs: usize,
    // Last exit info the VMM can read back via VCPU_EXITINFO.
    pub exit_reason: u64,
    pub exit_qual: u64,
}

impl KvmVcpu {
    pub const fn empty() -> Self {
        KvmVcpu {
            used: false, vm_fd: -1, vcpu_fd: -1, run: core::ptr::null_mut(), run_size: 0,
            memslot_done: false, started: false, vmcs: [(0, 0); 192], nvmcs: 0,
            exit_reason: 0, exit_qual: 0,
        }
    }
    fn vmcs_get(&self, field: u32) -> Option<u64> {
        let mut i = 0;
        while i < self.nvmcs {
            if self.vmcs[i].0 == field { return Some(self.vmcs[i].1); }
            i += 1;
        }
        None
    }
    fn vmcs_set(&mut self, field: u32, val: u64) {
        let mut i = 0;
        while i < self.nvmcs {
            if self.vmcs[i].0 == field { self.vmcs[i].1 = val; return; }
            i += 1;
        }
        if self.nvmcs < self.vmcs.len() {
            self.vmcs[self.nvmcs] = (field, val);
            self.nvmcs += 1;
        }
    }
}

pub static mut VCPUS: [KvmVcpu; MAX_VCPU] = [KvmVcpu::empty(); MAX_VCPU];

/// Open /dev/kvm once; returns its fd or -1.
pub fn open_kvm() -> i32 {
    let path = b"/dev/kvm\0";
    let fd = unsafe { sys6(SYS_OPENAT, SYS_AT_FDCWD, path.as_ptr() as u64, SYS_O_RDWR, 0, 0, 0) };
    fd as i32
}

/// Optional CPUID-policy hook: the embedder (an easyos VMM) registers a function that maps a
/// host CPUID result to what the guest must see (masking LA57/SMAP/SMEP/... — exactly the VMM's
/// policy). linux_kvm cannot depend on the VMM crate, so the VMM installs this at startup. If
/// unset, KVM's default (host) CPUID is used.
pub type CpuidPolicyFn = fn(function: u32, index: u32, host: [u32; 4]) -> [u32; 4];
pub static mut CPUID_POLICY: Option<CpuidPolicyFn> = None;

/// Optional port-IN hook: given (port, size) return the value the guest should read. Used for
/// KVM_EXIT_IO in-direction, where the result must be written to kvm_run.io.data (KVM does NOT take
/// it from RAX). The embedder (an easyos VMM) registers its device pio read here.
pub type PioInFn = fn(port: u16, size: u8) -> u64;
pub static mut PIO_IN: Option<PioInFn> = None;
pub fn set_pio_in(f: PioInFn) { unsafe { PIO_IN = Some(f); } }

/// Optional MMIO hook: the embedder registers a device model for guest-physical MMIO the KVM
/// backend must service itself (virtio-mmio). KVM fully parses the faulting instruction and has
/// already advanced RIP, so unlike the microkernel path we do NOT decode the MOV here: we get the
/// resolved GPA, width, direction and data straight from `kvm_run.mmio`. For a read the hook's
/// return value is written back into `kvm_run.mmio.data` before re-entering the guest.
///   fn(gpa, len, is_write, write_val) -> read_val
pub type MmioFn = fn(gpa: u64, len: u8, is_write: bool, val: u64) -> u64;
pub static mut MMIO_HOOK: Option<MmioFn> = None;
pub fn set_mmio_hook(f: MmioFn) { unsafe { MMIO_HOOK = Some(f); } }

pub fn set_cpuid_policy(f: CpuidPolicyFn) { unsafe { CPUID_POLICY = Some(f); } }

/// Install the VMM's CPUID policy onto a freshly-created vCPU: fetch KVM's supported CPUID,
/// run every entry through the policy, and KVM_SET_CPUID2 the result.
fn install_cpuid_policy(kvm_fd: i32, vcpu_fd: i32) {
    let policy = unsafe { CPUID_POLICY };
    let mut buf = unsafe { core::mem::zeroed::<KvmCpuid2>() };
    buf.nent = MAX_CPUID_ENTRIES as u32;
    // KVM_GET_SUPPORTED_CPUID is a *system* ioctl: it must be issued on the /dev/kvm fd.
    // (Issuing it on fd 0 made it fail, so KVM_SET_CPUID2 never ran and the vCPU kept the
    // kernel's default CPUID -- which does not advertise the long-mode feature set the guest's
    // `wrmsr EFER(LME)` requires, so that write #GPs -> triple fault.)
    if unsafe { ioctl(kvm_fd as u64, KVM_GET_SUPPORTED_CPUID, &mut buf as *mut _ as u64) } < 0 { return; }
    let n = buf.nent as usize;
    if let Some(p) = policy {
        let mut i = 0usize;
        while i < n && i < MAX_CPUID_ENTRIES {
            let e = &mut buf.entries[i];
            let r = p(e.function, e.index, [e.eax, e.ebx, e.ecx, e.edx]);
            e.eax = r[0]; e.ebx = r[1]; e.ecx = r[2]; e.edx = r[3];
            i += 1;
        }
    }
    let _ = unsafe { ioctl(vcpu_fd as u64, KVM_SET_CPUID2, &buf as *const _ as u64) };
    // Pin the vCPU TSC rate to the CPUID-reported 2.279 GHz (qemu/ehyp order: AFTER SET_CPUID2). KVM
    // reads this when priming the TSC-deadline / LAPIC timer; a mismatch makes the guest's calibrated
    // timer period wrong so the in-kernel LAPIC timer never fires on time (BSD idles in HLT forever).
    let _ = unsafe { ioctl(vcpu_fd as u64, KVM_SET_TSC_KHZ, 2_279_000) };
}

/// `VCPU_CREATE`: make a KVM VM + one vCPU. Returns the slot index, or u64::MAX.
pub fn create() -> u64 {
    unsafe {
        // find a free slot
        let mut slot = 0usize;
        while slot < MAX_VCPU && VCPUS[slot].used { slot += 1; }
        if slot >= MAX_VCPU { return u64::MAX; }
        let kvm = open_kvm();
        if kvm < 0 { return u64::MAX; }
        let vm = ioctl(kvm as u64, KVM_CREATE_VM, 0);
        if vm < 0 { return u64::MAX; }
        let rc_irq = ioctl(vm as u64, KVM_CREATE_IRQCHIP, 0); // in-kernel PIC/IOAPIC
        // Enable KVM_CAP_X2APIC_API (129, USE_32BIT_IDS|DISABLE_BROADCAST_QUIRK), exactly like ehyp-kvm
        // does BEFORE SET_SREGS. ehyp then sets apic_base=0xfee00900 (xAPIC) and KVM honours it; we did
        // the same SET_SREGS but WITHOUT this cap and KVM forced 0xfee00C00 (x2APIC).
        { let mut cap = [0u32; 26]; cap[0] = 129; cap[1] = 0; cap[2] = 0b11;
          let _ = ioctl(vm as u64, KVM_ENABLE_CAP, cap.as_mut_ptr() as u64); }
        // Enable KVM_CAP_TSC_DEADLINE_TIMER (72): the standalone HLT-probe (/tmp/lapictmr) enabled this
        // and its in-kernel LAPIC timer self-fired + woke HLT. Its absence is a real difference between
        // our VM and the probe.
        { let mut cap = [0u32; 26]; cap[0] = 72; cap[1] = 0;
          let _ = ioctl(vm as u64, KVM_ENABLE_CAP, cap.as_mut_ptr() as u64); }
        kdbg(0xEF0, rc_irq as u64 & 0xffff, 0);
        // KVM_CREATE_PIT2: in-kernel 8254 PIT (KVM_PIT_SPEAKER_DUMMY=0 -> plain). The kernel needs
        // the PIT to calibrate before switching to the LAPIC timer; without a ticking timer IRQ it
        // panics "IO-APIC + timer doesn't work".
        let mut pitc = [0u32; 16]; // flags=0, pad
        let rc_pit = ioctl(vm as u64, KVM_CREATE_PIT2, pitc.as_mut_ptr() as u64);
        kdbg(0xEF, (rc_irq as u64) & 0xffff, (rc_pit as u64) & 0xffff);
        let vcpu = ioctl(vm as u64, KVM_CREATE_VCPU, 0);
        if vcpu < 0 { return u64::MAX; }
        let sz = ioctl(kvm as u64, KVM_GET_VCPU_MMAP_SIZE, 0);
        if sz <= 0 { return u64::MAX; }
        let run = sys6(SYS_MMAP, 0, sz as u64, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu as u64, 0);
        if run < 0 { return u64::MAX; }
        VCPUS[slot] = KvmVcpu::empty();
        VCPUS[slot].used = true;
        VCPUS[slot].vm_fd = vm as i32;
        VCPUS[slot].vcpu_fd = vcpu as i32;
        VCPUS[slot].run = run as *mut u8;
        VCPUS[slot].run_size = sz as usize;
        install_cpuid_policy(kvm as i32, vcpu as i32);
        slot as u64
    }
}

pub fn vmwrite(slot: u64, field: u32, val: u64) -> u64 {
    unsafe {
        let v = match VCPUS.get_mut(slot as usize) { Some(v) if v.used => v, _ => return u64::MAX };
        // Bridge the VMCS guest-state fields the VMM reads/writes for MMIO emulation to the REAL
        // KVM vCPU state. On the microkernel the VMM owns the real VMCS; under flattened KVM the
        // VMCS is only a shadow, so a naive shadow write would not move the guest's execution
        // (e.g. advance_rip for an MMIO instruction would silently do nothing -> the guest re-runs
        // the same MMIO MOV forever / the kernel's instruction stream stalls).
        match field {
            0x681E => { // GUEST_RIP
                let mut r = core::mem::zeroed::<KvmRegs>();
                if ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut r as *mut _ as u64) >= 0 {
                    r.rip = val;
                    let _ = ioctl(v.vcpu_fd as u64, KVM_SET_REGS, &r as *const _ as u64);
                }
            }
            0x6802 => { // GUEST_CR3
                let mut sg = core::mem::zeroed::<KvmSregs>();
                if ioctl(v.vcpu_fd as u64, KVM_GET_SREGS, &mut sg as *mut _ as u64) >= 0 {
                    sg.cr3 = val;
                    let _ = ioctl(v.vcpu_fd as u64, KVM_SET_SREGS, &sg as *const _ as u64);
                }
            }
            _ => {}
        }
        v.vmcs_set(field, val); // also keep the shadow coherent for subsequent vmread
        0
    }
}

pub fn vmread(slot: u64, field: u32) -> u64 {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return u64::MAX };
        // Bridge the live guest-state fields to REAL KVM state (see vmwrite). RIP/CR3 are the
        // faulting instruction pointer and page-table root the MMIO emulation needs; the shadow
        // never tracks them after the first VM entry.
        match field {
            0x681E => { // GUEST_RIP
                let mut r = core::mem::zeroed::<KvmRegs>();
                if ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut r as *mut _ as u64) >= 0 { return r.rip; }
            }
            0x6802 => { // GUEST_CR3
                let mut sg = core::mem::zeroed::<KvmSregs>();
                if ioctl(v.vcpu_fd as u64, KVM_GET_SREGS, &mut sg as *mut _ as u64) >= 0 { return sg.cr3; }
            }
            0x6800 => { // GUEST_CR0
                let mut sg = core::mem::zeroed::<KvmSregs>();
                if ioctl(v.vcpu_fd as u64, KVM_GET_SREGS, &mut sg as *mut _ as u64) >= 0 { return sg.cr0; }
            }
            0x6804 => { // GUEST_CR4
                let mut sg = core::mem::zeroed::<KvmSregs>();
                if ioctl(v.vcpu_fd as u64, KVM_GET_SREGS, &mut sg as *mut _ as u64) >= 0 { return sg.cr4; }
            }
            0x2806 => { // GUEST_EFER
                let mut sg = core::mem::zeroed::<KvmSregs>();
                if ioctl(v.vcpu_fd as u64, KVM_GET_SREGS, &mut sg as *mut _ as u64) >= 0 { return sg.efer; }
            }
            _ => {}
        }
        v.vmcs_get(field).unwrap_or(0)
    }
}

pub fn exitinfo(slot: u64, which: u64) -> u64 {
    unsafe {
        match VCPUS.get(slot as usize) {
            Some(v) if v.used => if which == 0 { v.exit_qual } else { v.exit_reason },
            _ => u64::MAX,
        }
    }
}

/// Deliver a virtio-blk completion interrupt on `gsi` for slot 0's VM. ehyp-kvm MEASURED that
/// KVM_IRQ_LINE (and KVM_SIGNAL_MSI) does NOT reliably wake a vCPU parked in KVM_RUN; the working
/// mechanism is an irqfd (an eventfd bound to the GSI at VM setup that KVM itself delivers, waking
/// the halted vCPU). We lazily register one irqfd per (slot,gsi) on first use, then signal it.
/// `level` is ignored (irqfd is edge per signal) -- kept for API symmetry.
static mut IRQFD_KEY: [u64; 4] = [0; 4];
static mut IRQFD_FD: [i32; 4] = [-1; 4];

/// Ensure an irqfd exists for (slot,gsi); return its eventfd (>=0) or -1. Used by irq_line and the
/// forked ticker (which writes this eventfd from a child process to wake the parent's vCPU).
pub fn ensure_irqfd(slot: u64, gsi: u32) -> i32 {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return -1 };
        let key = (slot << 32) | gsi as u64;
        let mut i = 0usize;
        while i < 4 { if IRQFD_KEY[i] == key && IRQFD_FD[i] >= 0 { return IRQFD_FD[i]; } i += 1; }
        let fd = sys6(SYS_EVENTFD2, 0, 0, 0, 0, 0, 0);
        if fd < 0 { return -1; }
        let mut kf = [0u32; 8];
        kf[0] = fd as u32; kf[1] = gsi; kf[2] = 0; kf[3] = 0;
        if ioctl(v.vm_fd as u64, KVM_IRQFD, kf.as_mut_ptr() as u64) < 0 { return -1; }
        let mut j = 0usize;
        while j < 4 { if IRQFD_FD[j] < 0 { IRQFD_KEY[j] = key; IRQFD_FD[j] = fd as i32; return fd as i32; } j += 1; }
        -1
    }
}

/// Post `vector` to the BSP LAPIC via KVM_SIGNAL_MSI (0xFEE00000). Used to deliver a userspace
/// i8254/PIC timer tick directly to the guest's LAPIC (bypasses IOAPIC routing), matching uVMM.

// Verbatim KVM_SET_GSI_ROUTING payload captured from the WORKING ehyp on the same pod (LD_PRELOAD
// dump of the kvm_irq_routing struct it passes: nr=56, stride 48, GSI 0..23 irqchip + 24..55 MSI to
// 0xFEE00000). Without a valid routing table KVM_SIGNAL_MSI to a bare LAPIC address is dropped (MSI
// landed in neither IRR nor ISR). Embedding ehyp's exact bytes guarantees the table KVM accepts.
pub static ROUTING_BLOB: [u8; 2696] = [0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0xd1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0xdd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1b, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0xd3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1d, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x26, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x27, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x29, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2d, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2e, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x31, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x34, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x35, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x37, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

pub fn setup_msi_routing(slot: u64) {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return };
        let mut buf = ROUTING_BLOB; // copy so we can patch a data=0xC0 route
        // Patch GSI 28's MSI data to 0xC0 so KVM_SIGNAL_MSI(0xFEE00000,0xC0) matches a route (KVM
        // matches (address,data) exactly; ehyp's netbsd tick used data 0x60 but our NetBSD's LAPIC
        // timer vector is 0xC0). entry@8+28*48, data@+24.
        { let o = 8 + 28*48 + 24; buf[o]=0xC0; buf[o+1]=0; buf[o+2]=0; buf[o+3]=0; }
        let req = ioc(1, 0x6a, 8); // KVM_SET_GSI_ROUTING fixed size (verified ehyp 0x4008ae6a)
        let r = ioctl(v.vm_fd as u64, req, buf.as_mut_ptr() as u64);
        kdbg(0xDD, r as u64 & 0xffff, 0);
    }
}

pub fn signal_msi(slot: u64, vector: u8) -> u64 {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return u64::MAX };
        let mut msi = [0u32; 8];
        let addr: u64 = 0xFEE0_0000;
        msi[0] = (addr & 0xffff_ffff) as u32;
        msi[1] = (addr >> 32) as u32;
        msi[2] = vector as u32;
        let _ = ioctl(v.vm_fd as u64, KVM_SIGNAL_MSI, msi.as_mut_ptr() as u64);
        0
    }
}

/// Diagnostic: return (IOAPIC RTE2 low32, PIC master IMR) for slot 0.
/// Diagnostic: (rflags, [SVR, TPR, LVT_TMR]) for slot 0. IF = rflags bit 9; LAPIC SVR bit8=enabled.
/// Inject `vector` directly into the vCPU's pending interrupt (KVM_INTERRUPT), bypassing the LAPIC.
/// Works for an IF=1 HLTed vCPU even when GET_LAPIC is unavailable: KVM posts it to the VM-entry
/// interruption-info and wakes the vCPU. This is the timer-tick delivery for the flat backend.
pub fn inject_interrupt(slot: u64, vector: u8) -> u64 {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return u64::MAX };
        let arg: u32 = vector as u32;
        let r = ioctl(v.vcpu_fd as u64, KVM_INTERRUPT, &arg as *const u32 as u64);
        if r < 0 { u64::MAX } else { 0 }
    }
}

pub fn dump_state(slot: u64) -> (u64, [u32;3]) {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return (u64::MAX,[0;3]) };
        let mut r = core::mem::zeroed::<KvmRegs>();
        let _ = ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut r as *mut _ as u64);
        let mut l = [0u8; 1024];
        let rc = ioctl(v.vcpu_fd as u64, ioc(2,0x60,1024), l.as_mut_ptr() as u64);
        let g = |o: usize| u32::from_le_bytes([l[o],l[o+1],l[o+2],l[o+3]]);
        let arr = if rc >= 0 { [g(0xF0), g(0x80), g(0x320)] } else { [0xDEAD,0xDEAD,0xDEAD] };
        (r.rflags, arr)
    }
}

pub fn dump_lapic(slot: u64) -> (u64, u64) {
    unsafe { let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return (0,0) };
        let mut l=[0u8;1024];
        if ioctl(v.vcpu_fd as u64, KVM_GET_LAPIC, l.as_mut_ptr() as u64) < 0 { return (0xDEAD,0); }
        let g=|o:usize| u32::from_le_bytes([l[o],l[o+1],l[o+2],l[o+3]]) as u64;
        // return (SVR | LVT_TMR<<32, INIT | CUR<<32)
        (g(0xF0) | (g(0x320)<<32), g(0x380) | (g(0x390)<<32)) }
}

/// Full LAPIC state for diagnosing whether an IRQ is masked: (SVR, TPR, PPR, ISR@0xEC, IRR@0xEC).
pub fn dump_lapic_full(slot: u64) -> [u64;5] {
    unsafe { let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return [0xDEAD;5] };
        let mut l=[0u8;1024];
        if ioctl(v.vcpu_fd as u64, KVM_GET_LAPIC, l.as_mut_ptr() as u64) < 0 { return [0xDEAD;5]; }
        let g=|o:usize| u32::from_le_bytes([l[o],l[o+1],l[o+2],l[o+3]]) as u64;
        // 0xEC: ISR word at 0x100+7*16=0x170, IRR word at 0x200+7*16=0x270
        [g(0xF0), g(0x80), g(0xA0), g(0x170), g(0x270)] }
}

pub fn dump_irr(slot: u64) -> (u64, u64) {
    unsafe { let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return (0xDEAD,0) };
        let mut l=[0u8;1024];
        if ioctl(v.vcpu_fd as u64, KVM_GET_LAPIC, l.as_mut_ptr() as u64) < 0 { return (0xDEAD,0); }
        let g=|o:usize| u32::from_le_bytes([l[o],l[o+1],l[o+2],l[o+3]]) as u64;
        // ISR word for vector 0xC0: ISR at 0x100 + (0xC0/32)*16 = 0x100+0x60=0x160, bit 0xC0%32=0
        (g(0x160) /*ISR vec C0*/, g(0x260) /*IRR vec C0*/) }
}

/// Read IOAPIC redirection entry `pin` (0..23) from the in-kernel IOAPIC.
pub fn dump_rte_pin(slot: u64, pin: usize) -> u64 {
    unsafe { let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return 0xDEAD };
        let mut chip=[0u8;520]; chip[0..4].copy_from_slice(&2u32.to_le_bytes());
        if ioctl(v.vm_fd as u64, KVM_GET_IRQCHIP, chip.as_mut_ptr() as u64) < 0 { return 0xDEAD; }
        let o = 24 + pin*8; u64::from_le_bytes(chip[o..o+8].try_into().unwrap()) }
}

pub fn dump_rte2(slot: u64) -> (u64, u64) {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return (0xFFFFFFFF,0xFFFFFFFF) };
        let mut io = [0u8; 520]; io[0] = 2;
        let _ = ioctl(v.vm_fd as u64, ioc(3, 0x62, 520), io.as_mut_ptr() as u64);
        let b = 24 + 2*2; let lo = u32::from_le_bytes([io[b],io[b+1],io[b+2],io[b+3]]) as u64;
        let mut pic = [0u8; 520]; pic[0] = 0;
        let _ = ioctl(v.vm_fd as u64, ioc(3, 0x62, 520), pic.as_mut_ptr() as u64);
        (lo, (pic[10] as u64) | ((pic[11] as u64) << 8))
    }
}

/// Force the in-kernel IOAPIC redirection table entry `pin` to deliver `vector` to the BSP LAPIC
/// (dest 0, fixed delivery, unmasked, level). This makes an ISA line (GSI2 = PIT IRQ0) route to the
/// guest's LAPIC timer vector regardless of APICBASE xAPIC/x2APIC mode, bypassing the LAPIC timer.
pub fn force_ioapic_rte(slot: u64, pin: usize, vector: u8) -> (u64, u64) {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return (0,0) };
        // struct kvm_irqchip { u32 chip_id; u32 pad; union { pic 16B; ioapic 216B } } = 224 bytes.
        // kvm_ioapic_state { u64 base; u32 ioregsel; u32 id; u32 irr; u32 pad; u64 redirtbl[24] }.
        let mut chip = [0u8; 520];
        chip[0..4].copy_from_slice(&2u32.to_le_bytes()); // KVM_IRQCHIP_IOAPIC = 2
        let grc = ioctl(v.vm_fd as u64, KVM_GET_IRQCHIP, chip.as_mut_ptr() as u64);
        if grc < 0 { kdbg(0xE6, (grc as u64) & 0xffff, KVM_GET_IRQCHIP); return (0xDEAD,0); }
        let rte_off = 24 + pin*8;
        let before = u64::from_le_bytes(chip[rte_off..rte_off+8].try_into().unwrap());
        // RTE: bits 0-7 vector, 8-10 delmode(0 fixed), 11 destmode(0 phys), 13 polarity(0 high),
        // 15 trigger(1 level=1<<15), 16 mask(0=unmasked), 56-63 dest(0).
        let rte: u64 = (vector as u64) | (1u64<<15);
        chip[rte_off..rte_off+8].copy_from_slice(&rte.to_le_bytes());
        let rc = ioctl(v.vm_fd as u64, KVM_SET_IRQCHIP, chip.as_ptr() as u64);
        (before, rc as u64 & 0xffff)
    }
}

pub fn irq_line(slot: u64, gsi: u32, _level: u32) -> u64 {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return u64::MAX };
        // Find or create the irqfd for this (slot,gsi).
        let key = (slot << 32) | gsi as u64;
        let mut efd: i32 = -1;
        let mut i = 0usize;
        while i < 4 {
            if IRQFD_KEY[i] == key && IRQFD_FD[i] >= 0 { efd = IRQFD_FD[i]; break; }
            i += 1;
        }
        if efd < 0 {
            let fd = sys6(SYS_EVENTFD2, 0, 0, 0, 0, 0, 0);
            if fd < 0 { return u64::MAX; }
            let mut kf = [0u32; 8];
            kf[0] = fd as u32; kf[1] = gsi; kf[2] = 0; kf[3] = 0;
            if ioctl(v.vm_fd as u64, KVM_IRQFD, kf.as_mut_ptr() as u64) < 0 {
                return u64::MAX;
            }
            let mut j = 0usize;
            while j < 4 {
                if IRQFD_FD[j] < 0 { IRQFD_KEY[j] = key; IRQFD_FD[j] = fd as i32; efd = fd as i32; break; }
                j += 1;
            }
        }
        // Signal the eventfd: write 1 (u64) -> KVM injects the GSI and wakes the vCPU. Only on ASSERT
        // (level != 0): an irqfd is edge-per-signal, so writing on a DEASSERT (level==0) would RE-PULSE
        // the line. A level-triggered virtio-mmio completion that the guest acks via InterruptACK (0x64)
        // would then storm -- FreeBSD's ithread spins reading ISR forever. Deassert is a no-op for an
        // irqfd (KVM re-arms on the guest's EOI), so simply don't write.
        if _level == 0 { return 0; }
        let one: u64 = 1;
        let _ = sys6(1, efd as u64, (&one as *const u64) as u64, 8, 0, 0, 0); // write(efd, &1, 8)
        0
    }
}

pub fn trapio(_slot: u64, _port: u16, _trap: bool) -> u64 { 0 }
pub fn msr_passthru(_slot: u64, _msr: u32) -> u64 { 0 }
pub fn setmsrshadow(_slot: u64, _which: u32, _val: u64) -> u64 { 0 }
pub fn setesi(slot: u64, val: u64) -> u64 {
    // RSI is GPR index 6 (Intel order) in the VMM's getgpr/setgpr.
    setgpr(slot, 6, val)
}

/// Read guest RSP (and RBP) via KVM_GET_REGS (the real value; VMCS 0x681c is shadow/stale on flat).
pub fn get_rsp_rbp(slot: u64) -> (u64, u64) {
    unsafe { let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return (u64::MAX,u64::MAX) };
        let mut r = core::mem::zeroed::<KvmRegs>();
        if ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut r as *mut _ as u64) < 0 { return (u64::MAX,u64::MAX); }
        (r.rsp, r.rbp) }
}

pub fn getgpr(slot: u64, idx: u64) -> u64 {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return u64::MAX };
        let mut r = KvmRegs { rax:0,rbx:0,rcx:0,rdx:0,rsi:0,rdi:0,rsp:0,rbp:0,r8:0,r9:0,r10:0,r11:0,r12:0,r13:0,r14:0,r15:0,rip:0,rflags:0 };
        if ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut r as *mut _ as u64) < 0 { return u64::MAX; }
        // Authoritative index order (kernel vmm::guest_gpr):
        // 0=RAX 1=RCX 2=RDX 3=RBX 4=(rsp,not a GPR) 5=RBP 6=RSI 7=RDI 8..15=R8..R15
        match idx {
            0=>r.rax,1=>r.rcx,2=>r.rdx,3=>r.rbx,5=>r.rbp,6=>r.rsi,7=>r.rdi,
            8=>r.r8,9=>r.r9,10=>r.r10,11=>r.r11,12=>r.r12,13=>r.r13,14=>r.r14,15=>r.r15,
            _=>u64::MAX,
        }
    }
}

// NOTE: easyos uses Intel GPR order RAX,RCX,RDX,RBX,RSP,RBP,RSI,RDI (0..7) in some
// paths; the VMM's `gpr` module (see hv_easyos) is the source of truth. We present
// the KVM hardware register that the VMM asked for by NAME via its own indices.
pub fn setgpr(slot: u64, idx: u64, val: u64) -> u64 {
    unsafe {
        let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return u64::MAX };
        let mut r = KvmRegs { rax:0,rbx:0,rcx:0,rdx:0,rsi:0,rdi:0,rsp:0,rbp:0,r8:0,r9:0,r10:0,r11:0,r12:0,r13:0,r14:0,r15:0,rip:0,rflags:0 };
        if ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut r as *mut _ as u64) < 0 { return u64::MAX; }
        match idx {
            0=>r.rax=val,1=>r.rcx=val,2=>r.rdx=val,3=>r.rbx=val,5=>r.rbp=val,6=>r.rsi=val,7=>r.rdi=val,
            8=>r.r8=val,9=>r.r9=val,10=>r.r10=val,11=>r.r11=val,12=>r.r12=val,13=>r.r13=val,14=>r.r14=val,15=>r.r15=val,
            _=>return u64::MAX,
        }
        if ioctl(v.vcpu_fd as u64, KVM_SET_REGS, &r as *const _ as u64) < 0 { return u64::MAX; }
        0
    }
}

// VMX capability MSRs: the VMM queries these to pick valid controls. On KVM these
// are not meaningful (KVM already enforces its own controls), so we return the
// permissive "all allowed" pattern the VMM masks against: low32 = allowed-0 (all 1s
// = anything allowed), high32 = must-1 (all 1s = nothing forced) would over-permit;
// instead return 0 so ctl() yields 0 (KVM ignores these fields anyway under our
// flattening). We refine per-MSR only if a guest needs it.
pub fn capmsr(_slot: u64, msr: u32) -> u64 {
    // The VMM reads VMX capability MSRs to pick valid control/CR fields. KVM does not enforce VMX
    // controls, so we present "everything the VMM wants is allowed":
    //  * CR0/CR4 FIXED0 (0x486/0x488): 0    -> nothing forced on.
    //  * CR0/CR4 FIXED1 (0x487/0x489): all ones -> nothing forced off; `(desired|fixed0)&fixed1`
    //    then returns `desired` unchanged. (The VMM uses the full u64 here, not a 32/32 split.)
    //  * Control MSRs (0x48D/0x48E/0x48B/0x48F/0x490 ...): the VMM's `ctl()` is
    //    `(desired | low32) & high32`; returning high32=all-ones preserves `desired`.
    match msr {
        0x486 | 0x488 => 0,                        // FIXED0: nothing forced
        _ => 0xFFFF_FFFF_FFFF_FFFFu64,             // FIXED1 = all ones; control high32 = all ones
    }
}

// Generic host MSR: read (write=0) via KVM vCPU where possible, else 0.
pub fn msr(_write: u64, _msr: u32, _val: u64) -> u64 { 0 }

// ---- guest-RAM region tracking (for the KVM memory slot) ----------------------
// A VMM maps its guest-RAM region with REGION_MAP; we remember the largest mapped
// region so the KVM backend can register it as memory slot 0 (guest-phys 0). This is
// the base-linux analogue of the microkernel's "the region IS the guest pspace".
pub const MAX_REGION: usize = 16;
pub static mut REGIONS: [(u64, u64); MAX_REGION] = [(0, 0); MAX_REGION]; // (va, len)

pub fn note_region(va: u64, len: u64) {
    unsafe {
        // Prefer the largest region (guest RAM is far bigger than a disk region).
        let mut smallest = 0usize;
        let mut i = 0usize;
        while i < MAX_REGION {
            if REGIONS[i].0 == 0 { REGIONS[i] = (va, len); return; }
            if REGIONS[i].1 < REGIONS[smallest].1 { smallest = i; }
            i += 1;
        }
        if len > REGIONS[smallest].1 { REGIONS[smallest] = (va, len); }
    }
}

fn largest_region() -> Option<(u64, u64)> {
    unsafe {
        let mut best: Option<(u64, u64)> = None;
        let mut i = 0;
        while i < MAX_REGION {
            let (va, len) = REGIONS[i];
            if va != 0 {
                if best.map_or(true, |(_, bl)| len > bl) { best = Some((va, len)); }
            }
            i += 1;
        }
        best
    }
}

fn register_memslot(v: &mut KvmVcpu) {
    if v.memslot_done { return; }
    if let Some((va, len)) = largest_region() {
        let mut m = KvmUserspaceMemoryRegion {
            slot: 0, flags: 0, guest_phys_addr: 0, memory_size: len, userspace_addr: va,
        };
        let r = unsafe { ioctl(v.vm_fd as u64, KVM_SET_USER_MEMORY_REGION, &mut m as *mut _ as u64) };
        if r >= 0 { v.memslot_done = true; }
    }
}

// ---- VMCS segment attribute (0x4816 etc) -> KVM kvm_segment --------------------
// The VMM programs the raw "access rights" word (type/present/dpl/db/s/l/g/avl in
// the Intel layout) and a selector/limit/base. We unpack that into a kvm_segment.
fn seg_from_ar(sel: u16, base: u64, limit: u32, ar: u64, unusable: u8) -> KvmSegment {
    KvmSegment {
        base,
        limit,
        selector: sel,
        type_: (ar & 0x0f) as u8,
        s: ((ar >> 4) & 1) as u8,
        dpl: ((ar >> 5) & 3) as u8,
        present: ((ar >> 7) & 1) as u8,
        avl: ((ar >> 12) & 1) as u8,
        l: ((ar >> 13) & 1) as u8,
        db: ((ar >> 14) & 1) as u8,
        g: ((ar >> 15) & 1) as u8,
        unusable,
        padding: 0,
    }
}

const VMCS_GUEST_ES_SEL: u32 = 0x0800;
const VMCS_GUEST_CS_SEL: u32 = 0x0802;
const VMCS_GUEST_SS_SEL: u32 = 0x0804;
const VMCS_GUEST_DS_SEL: u32 = 0x0806;
const VMCS_GUEST_FS_SEL: u32 = 0x0808;
const VMCS_GUEST_GS_SEL: u32 = 0x080A;
const VMCS_GUEST_TR_SEL: u32 = 0x080E;
const VMCS_GUEST_ES_LIMIT: u32 = 0x4800;
const VMCS_GUEST_CS_LIMIT: u32 = 0x4802;
const VMCS_GUEST_SS_LIMIT: u32 = 0x4804;
const VMCS_GUEST_DS_LIMIT: u32 = 0x4806;
const VMCS_GUEST_FS_LIMIT: u32 = 0x4808;
const VMCS_GUEST_GS_LIMIT: u32 = 0x480A;
const VMCS_GUEST_TR_LIMIT: u32 = 0x480E;
const VMCS_GUEST_ES_AR: u32 = 0x4814;
const VMCS_GUEST_CS_AR: u32 = 0x4816;
const VMCS_GUEST_SS_AR: u32 = 0x4818;
const VMCS_GUEST_DS_AR: u32 = 0x481A;
const VMCS_GUEST_FS_AR: u32 = 0x481C;
const VMCS_GUEST_GS_AR: u32 = 0x481E;
const VMCS_GUEST_TR_AR: u32 = 0x4822;
const VMCS_GUEST_CR0: u32 = 0x6800;
const VMCS_GUEST_CR3: u32 = 0x6802;
const VMCS_GUEST_CR4: u32 = 0x6804;
const VMCS_GUEST_RSP: u32 = 0x681C;
const VMCS_GUEST_RIP: u32 = 0x681E;
const VMCS_GUEST_RFLAGS: u32 = 0x6820;
const VMCS_GUEST_EFER: u32 = 0x2806;
const VMCS_GUEST_GDTR_BASE: u32 = 0x6816;
const VMCS_GUEST_GDTR_LIMIT: u32 = 0x4810;
const VMCS_GUEST_IDTR_BASE: u32 = 0x6818;
const VMCS_GUEST_IDTR_LIMIT: u32 = 0x4812;

// Override only the sregs fields the VMM programmed into the shadow VMCS. Fields the
// VMM did not set keep KVM's valid defaults (TR/LDT/APIC base, etc.). A segment is
// applied only if its selector/AR was written, so an unset one keeps KVM's default.
// Enable XCR0 = x87|SSE|AVX (0x7): a vCPU whose XSAVE/XCR0 is unset can fault the guest's early
// FPU/AVX init. Mirrors the working ehyp-kvm path (KVM_SET_XCRS with XCR0=0x7).
fn set_xcr0(vcpu_fd: u64) {
    // struct kvm_xcrs { __u32 nr_xcrs; __u32 flags; struct kvm_xcr { __u32 xcr; __u32 reserved; __u64 value; } xcrs[16]; }
    #[repr(C)] struct KvmXcr { xcr: u32, reserved: u32, value: u64 }
    #[repr(C)] struct KvmXcrs { nr_xcrs: u32, flags: u32, xcrs: [KvmXcr; 16] }
    let mut x = unsafe { core::mem::zeroed::<KvmXcrs>() };
    x.nr_xcrs = 1;
    if unsafe { ioctl(vcpu_fd, KVM_GET_XCRS, &mut x as *mut _ as u64) } < 0 { return; }
    // set XCR0 (xcr==0) to 0x7
    let mut i = 0; while i < (x.nr_xcrs as usize).min(16) {
        if x.xcrs[i].xcr == 0 { x.xcrs[i].value = 0x7; }
        i += 1;
    }
    let _ = unsafe { ioctl(vcpu_fd, KVM_SET_XCRS, &x as *const _ as u64) };
}

// Write one MSR into KVM for real (not the VMM's shadow). Used for guest architectural MSRs
// (EFER, FS/GS base, syscall MSRs) that MUST take effect in KVM, not just the VMCS shadow.
fn kvm_get_msrs(vcpu_fd: u64, idxs: &[u32], out: &mut [u64]) -> bool {
    // struct kvm_msrs { u32 nmsrs; u32 pad; struct kvm_msr_entry { u32 index; u32 reserved; u64 data; } entries[]; }
    #[repr(C)] struct E { index: u32, reserved: u32, data: u64 }
    // up to 8 entries on stack
    let mut n = idxs.len().min(8);
    // struct kvm_msrs { u32 nmsrs; u32 pad; struct kvm_msr_entry entries[]; } -> entries at byte 8.
    let mut buf = [0u64; 1 + 2*8]; // nmsrs+pad (8 bytes) + entries[8] (16 bytes each)
    buf[0] = n as u64; // nmsrs in low 32, pad in high 32 (0)
    let ep = unsafe { core::ptr::addr_of_mut!(buf[1]) as *mut E };
    for i in 0..n { unsafe { (*ep.add(i)).index = idxs[i]; (*ep.add(i)).reserved = 0; (*ep.add(i)).data = 0; } }
    let r = unsafe { ioctl(vcpu_fd, KVM_GET_MSRS, buf.as_mut_ptr() as u64) };
    if r < 0 { return false; }
    n = (buf[0] as usize).min(n);
    for i in 0..n { out[i] = unsafe { (*ep.add(i)).data }; }
    true
}

fn kvm_set_msr(vcpu_fd: u64, idx: u32, data: u64) -> bool {
    // struct kvm_msrs { __u32 nmsrs; __u32 pad; struct kvm_msr_entry { __u32 index; __u32 reserved; __u64 data; } entries[]; }
    #[repr(C)] struct MsrEntry { index: u32, reserved: u32, data: u64 }
    #[repr(C)] struct KvmMsrs { nmsrs: u32, pad: u32, entries: [MsrEntry; 1] }
    let mut m = KvmMsrs { nmsrs: 1, pad: 0, entries: [MsrEntry { index: idx, reserved: 0, data }] };
    unsafe { ioctl(vcpu_fd, KVM_SET_MSRS, &mut m as *mut _ as u64) >= 0 }
}

fn has_lme(v: &KvmVcpu) -> bool {
    v.vmcs_get(0x2806).map_or(false, |e| (e & (1u64 << 8)) != 0)
}

fn apply_shadow_sregs(v: &KvmVcpu, s: &mut KvmSregs) {
    let has = |f: u32| v.vmcs_get(f).is_some();
    let g = |f: u32| v.vmcs_get(f).unwrap_or(0);
    if has(VMCS_GUEST_CS_AR) {
        s.cs = seg_from_ar(g(VMCS_GUEST_CS_SEL) as u16, g(0x6808), g(VMCS_GUEST_CS_LIMIT) as u32, g(VMCS_GUEST_CS_AR), 0);
    }
    if has(VMCS_GUEST_DS_AR) {
        s.ds = seg_from_ar(g(VMCS_GUEST_DS_SEL) as u16, g(0x680C), g(VMCS_GUEST_DS_LIMIT) as u32, g(VMCS_GUEST_DS_AR), if g(VMCS_GUEST_DS_SEL)==0 {1} else {0});
    }
    if has(VMCS_GUEST_ES_AR) { s.es = seg_from_ar(g(VMCS_GUEST_ES_SEL) as u16, 0, g(VMCS_GUEST_ES_LIMIT) as u32, g(VMCS_GUEST_ES_AR), if g(VMCS_GUEST_ES_SEL)==0 {1} else {0}); }
    if has(VMCS_GUEST_SS_AR) { s.ss = seg_from_ar(g(VMCS_GUEST_SS_SEL) as u16, 0, g(VMCS_GUEST_SS_LIMIT) as u32, g(VMCS_GUEST_SS_AR), if g(VMCS_GUEST_SS_SEL)==0 {1} else {0}); }
    if has(VMCS_GUEST_FS_AR) { s.fs = seg_from_ar(g(VMCS_GUEST_FS_SEL) as u16, 0, g(VMCS_GUEST_FS_LIMIT) as u32, g(VMCS_GUEST_FS_AR), if g(VMCS_GUEST_FS_SEL)==0 {1} else {0}); }
    if has(VMCS_GUEST_GS_AR) { s.gs = seg_from_ar(g(VMCS_GUEST_GS_SEL) as u16, 0, g(VMCS_GUEST_GS_LIMIT) as u32, g(VMCS_GUEST_GS_AR), if g(VMCS_GUEST_GS_SEL)==0 {1} else {0}); }
    if has(VMCS_GUEST_TR_AR) { s.tr = seg_from_ar(g(VMCS_GUEST_TR_SEL) as u16, 0, g(VMCS_GUEST_TR_LIMIT) as u32, g(VMCS_GUEST_TR_AR), 0); }
    if has(VMCS_GUEST_GDTR_BASE) { s.gdt.base = g(VMCS_GUEST_GDTR_BASE); s.gdt.limit = g(VMCS_GUEST_GDTR_LIMIT) as u16; }
    if has(VMCS_GUEST_IDTR_BASE) { s.idt.base = g(VMCS_GUEST_IDTR_BASE); s.idt.limit = g(VMCS_GUEST_IDTR_LIMIT) as u16; }
    if has(VMCS_GUEST_CR0) { s.cr0 = g(VMCS_GUEST_CR0); }
    if has(VMCS_GUEST_CR3) { s.cr3 = g(VMCS_GUEST_CR3); }
    // Strip CR4.VMXE (bit 13): the VMM sets it because on the microkernel it IS the hypervisor,
    // but a flattened (non-nested) KVM guest must not have VMXE set — KVM rejects it. Also clear
    // any VMX-only leftover. Everything else the VMM programmed is honoured.
    // CR4: the VMM sets VMXE (bit13) only, because on the microkernel it IS the hypervisor. A
    // flattened KVM guest must have VMXE=0 but, for 64-bit long mode, PAE=1 (like Firecracker's
    // setup_long_mode: `sregs.cr4 |= X86_CR4_PAE`). So strip VMXE and force PAE when LME is set.
    if has(VMCS_GUEST_CR4) {
        let mut cr4 = g(VMCS_GUEST_CR4) & !(1u64 << 13);
        // PAE only with long mode (LME). CR4.PAE without CR0.PG is an illegal combination -> #GP.
        let lme = has(VMCS_GUEST_EFER) && (g(VMCS_GUEST_EFER) & (1u64 << 8)) != 0;
        if lme { cr4 |= 1u64 << 5; } else { cr4 &= !(1u64 << 5); }
        s.cr4 = cr4;
    }
    if has(VMCS_GUEST_EFER) { s.efer = g(VMCS_GUEST_EFER); }
    // Force APICBASE to xAPIC (0xfee00900): base 0xFEE00000, bit11 BSP-enable, bit10 (x2APIC) CLEAR.
    // MEASURED (controlled probe): with CPUID leaf1 ECX[21] clear (our policy) a guest WRMSR that
    // enables x2APIC is REJECTED by KVM and APICBASE stays 0xfee00900 -- but only if we actually SET
    // it to xAPIC here. This line was lost in earlier edits so SET_SREGS passed KVM's x2APIC default
    // (0xfee00C00), which is why every guest ended up x2APIC and IOAPIC/MSI vec-0xC0 never delivered.
    s.apic_base = 0xFEE0_0900;
}

fn load_guest_regs(v: &KvmVcpu, cur: KvmRegs) -> KvmRegs {
    // Keep the vCPU's current GPRs (so RSI=boot_params set via setgpr survives), and take the
    // entry rip/rsp/rbp/rflags from the VMCS the VMM programmed.
    let mut r = cur;
    r.rip = v.vmcs_get(VMCS_GUEST_RIP).unwrap_or(0);
    r.rsp = v.vmcs_get(VMCS_GUEST_RSP).unwrap_or(0);
    r.rbp = r.rsp;
    r.rflags = v.vmcs_get(VMCS_GUEST_RFLAGS).unwrap_or(2);
    r
}

fn save_gprs_back(v: &mut KvmVcpu, r: &KvmRegs) {
    // Mirror the hardware GPRs into the shadow VMCS GPRs is not how the VMM reads them
    // (it uses GETGPR = KVM_GET_REGS), so nothing to do here.
    let _ = (v, r);
}

/// `VCPU_RUN`: register guest RAM, push the shadow VMCS guest state into KVM, run one
/// entry, translate the KVM exit into the VMX basic-exit-reason the VMM expects.
pub fn kdbg_pub(tag: u32, a: u64, b: u64) { kdbg(tag,a,b) }
fn kdbg(tag: u32, a: u64, b: u64) {
    // tiny "K<tag> a b\n" to stderr(fd 2) so it never mixes with guest serial.
    let mut buf = [0u8; 48];
    let mut n = 0usize;
    let put = |buf: &mut [u8;48], n: &mut usize, c: u8| { if *n < 47 { buf[*n]=c; *n+=1; } };
    put(&mut buf,&mut n,b'K'); 
    for sh in [28u32,24,20,16,12,8,4,0] { let d=((tag>>sh)&0xf) as u8; put(&mut buf,&mut n, if d<10 {b'0'+d} else {b'a'+d-10}); }
    put(&mut buf,&mut n,b' ');
    let mut digits=[0u8;20]; let mut k=0; let mut v=a; if v==0 {digits[0]=b'0';k=1;} else { while v>0 {digits[k]=b'0'+(v%10) as u8; v/=10; k+=1;} }
    while k>0 {k-=1; put(&mut buf,&mut n,digits[k]);}
    put(&mut buf,&mut n,b' ');
    let mut k=0; let mut v=b; if v==0 {digits[0]=b'0';k=1;} else { while v>0 {digits[k]=b'0'+(v%10) as u8; v/=10; k+=1;} }
    while k>0 {k-=1; put(&mut buf,&mut n,digits[k]);}
    put(&mut buf,&mut n,b'\n');
    unsafe { sys6(1, 2, buf.as_ptr() as u64, n as u64, 0,0,0); }
}

// Minimal 16550 UART, self-contained for the flattened path: KVM hands us every IN/OUT, so we
// model the register file here and emit THR bytes straight to stdout (fd 1). This guarantees the
// guest kernel's polled serial output (earlyprintk/console) is visible regardless of the VMM's own
// pio state. LCR/DLL/DLM tracked so the kernel's baud/DLAB setup is honored.
static mut UART_LCR: u8 = 0x03;
static mut UART_DLL: u8 = 0x01;
static mut UART_DLM: u8 = 0x00;
static mut UART_IER: u8 = 0x00;
static mut UART_MCR: u8 = 0x03;
// THR-empty interrupt state for the 16550 model. We emit every THR write to stdout immediately, so
// the transmit holding register is ALWAYS empty right after a write -> a THRE (IER bit1) condition is
// pending and must be reported in IIR and raised on GSI4 (COM1). Without this an interrupt-driven
// console driver (NetBSD com0, "16-byte FIFO") fills one FIFO (16 bytes) and then sleeps forever
// waiting for the THRE interrupt that never comes -- exactly the "Created tmpfs /d" / "=== NETBSD-UP =="
// 16-byte stalls.
static mut UART_THRE: bool = false;
fn uart_out(port: u16, val: u8) {
    unsafe {
        match port & 7 {
            0 => { if UART_LCR & 0x80 != 0 { UART_DLL = val; } else {
                sys6(1, 1, (&val as *const u8) as u64, 1, 0, 0, 0);
                UART_THRE = true; // THR drained instantly -> THRE pending
            } }
            1 => { if UART_LCR & 0x80 != 0 { UART_DLM = val; } else { UART_IER = val; } }
            3 => { UART_LCR = val; }
            4 => { UART_MCR = val; }
            _ => {}
        }
    }
}
/// True while a THR-empty interrupt is pending AND the guest has enabled it (IER bit1). The run loop
/// calls this from its idle path and raises GSI4 (COM1) when it returns true, so an interrupt-driven
/// 16550 driver's next FIFO batch drains. Reading IIR (0x3fa) clears the pending bit.
pub fn uart_thre_pending() -> bool { unsafe { (UART_IER & 0x02) != 0 && UART_THRE } }
/// Force a THRE request (called after a marshal write so the idle loop notices even if the byte stream
/// was already emitted inline). Idempotent.
pub fn uart_kick_thre() { unsafe { if (UART_IER & 0x02) != 0 { UART_THRE = true; } } }

// Console RX: bytes the embedder feeds to the guest's COM1 RBR (0x3f8). LSR reports DATA-READY while
// bytes remain so the guest tty reads them. (Mirrors main.rs's RX_BUF but on the flat KVM path.)
static mut UART_RX_BUF: [u8; 1024] = [0u8; 1024];
static mut UART_RX_LEN: usize = 0;
static mut UART_RX_IDX: usize = 0;
pub fn uart_rx_load(bytes: &[u8]) { unsafe { let n=bytes.len().min(UART_RX_BUF.len()); UART_RX_BUF[..n].copy_from_slice(&bytes[..n]); UART_RX_LEN=n; UART_RX_IDX=0; } }
fn uart_in(port: u16) -> u8 {
    unsafe {
        match port & 7 {
            0 => { if UART_LCR & 0x80 != 0 { UART_DLL } else { if UART_RX_IDX < UART_RX_LEN { let b=UART_RX_BUF[UART_RX_IDX]; UART_RX_IDX+=1; b } else { 0 } } } // RBR / DLL
            1 => if UART_LCR & 0x80 != 0 { UART_DLM } else { UART_IER }, // DLM / IER
            2 => { if (UART_IER & 0x02) != 0 && UART_THRE { UART_THRE = false; 0x02 } else { 0xC1 } }, // IIR: THR-empty when TX int enabled & pending
            3 => UART_LCR,
            4 => UART_MCR,
            5 => unsafe { 0x60 | if UART_RX_IDX < UART_RX_LEN { 0x01 } else { 0 } }, // LSR: THRE|TEMT (+DATA_READY)
            6 => 0xB0,        // MSR
            _ => 0,           // SCR
        }
    }
}

// Build the Linux-boot-protocol identity page tables at 0x9000/0xA000/0xB000 (Firecracker's
// layout), writing into guest RAM via the memslot's host VA (guest phys == host VA + 0 here). Returns
// the CR3 value (0x9000) to program, or None if the region isn't known yet.
fn build_boot_pagetables() -> Option<u64> {
    let (va, len) = largest_region()?;
    if len < 0xC000 { return None; }
    const PML4: u64 = 0x9000; const PDPTE: u64 = 0xA000; const PDE: u64 = 0xB000;
    let wr = |off: u64, v: u64| unsafe { core::ptr::write_volatile((va + off) as *mut u64, v) };
    wr(PML4, PDPTE | 0x03);
    wr(PDPTE, PDE | 0x03);
    let mut i = 0u64; while i < 512 { wr(PDE + i*8, (i<<21) | 0x83); i+=1; } // [0,1GiB) 2MiB pages
    Some(PML4)
}

// ---- forked periodic-timer ticker (robust alternative to a clone thread) ------
// fork() gives the child its own stack/TLS-free context (no freestanding-clone crash). The child
// inherits the irqfd eventfds; writing them makes KVM inject the GSI into the parent's vCPU and
// wake it from kvm_vcpu_block. This is the host timer that gives a tickless BSD guest its ticks.
static mut TICKER_STARTED: bool = false;
pub static mut LAPIC_INIT_ENABLE: bool = false; // set by VMM only for NetBSD (its LAPIC needs SVR enabled)
pub fn set_lapic_init(on: bool) { unsafe { LAPIC_INIT_ENABLE = on; } }
// When true, an EINTR from a *blocked* KVM_RUN (vCPU parked in HLT for > ~0.3ms) is taken as an idle
// tick and the timer vector is injected via KVM_INTERRUPT so a tickless BSD scheduler advances.
static mut TIMER_INJECT_ON: bool = false;
pub static mut TIMER_TICK_VEC: u8 = 0x40; // (legacy) directly-injected vector; unused now
pub static mut TIMER_TICK_GSI: u32 = 0;  // ISA timer line GSI to pulse via irqfd (IRQ0 -> GSI0)
pub fn enable_timer_inject(vec: u8) { unsafe { TIMER_INJECT_ON = true; TIMER_TICK_VEC = vec; } }
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global easyrt_sigalrm_tick", "easyrt_sigalrm_tick:", "ret",
    ".global easyrt_sig_restorer", "easyrt_sig_restorer:",
    "mov rax, 15", "syscall",
);
extern "C" { fn easyrt_sigalrm_tick(); fn easyrt_sig_restorer(); }
static mut TK_STACK: [u8; 128*1024] = [0; 128*1024];
static mut TK_VMFD: i32 = -1;
static mut TK_VEC: u8 = 0xEC; // guest LVT timer vector (read live via GET_LAPIC)
extern "C" fn tk_msi_entry(_arg: u64) -> ! {
    // ISA IRQ0 (PIT) is wired to IOAPIC GSI2 (MP table IRQ0->GSI2). Each tick writes the GSI2 irqfd
    // eventfd; KVM's in-kernel IOAPIC routes it to the BSP LAPIC as the guest's timer vector --
    // independent of APICBASE xAPIC/x2APIC mode (which is what blocked SIGNAL_MSI).
    loop {
        let ts: [i64; 2] = [0, 1_000_000];
        unsafe { sys6(SYS_NANOSLEEP, ts.as_ptr() as u64, 0, 0, 0, 0, 0); }
        let fd = unsafe { TK_VMFD };
        // KVM_IRQ_LINE(vm_fd, {irq=GSI0, level=1}) then level=0: raises the in-kernel IOAPIC RTE0 pin,
        // which we forced to vector 0xC0 -> delivered to the LAPIC regardless of APICBASE mode.
        // Level-triggered: assert GSI0 high and LEAVE it high (guest EOIs by acking); a 1->0 pulse
        // right after can be dropped before the IOAPIC relays it. Toggle off then on each ms so a
        // pending edge isn't lost either: assert high, and let it stay asserted (idempotent).
        let mut msi = [0u32; 8];
        // TRACE-PROVEN (ftrace kvm_msi_set_irq/kvm_apicv_accept_irq/kvm_vcpu_wakeup on the pod):
        // this SIGNAL_MSI(0xFEE00000,0xC0) IS delivered -- kvm_apicv_accept_irq accepts vec 0xC0 and
        // kvm_vcpu_wakeup fires every tick (wait time ~10ms). So MSI delivery is NOT the blocker.
        // The real gap: the working ehyp guest gets a HARDWARE LAPIC-timer expiry (trace shows
        // kvm_apic_accept_irq vec 0xF0 from CPU0/KVM = its own LVT), whereas our NetBSD's in-kernel
        // LAPIC timer does not self-fire (no timer vec in trace); our software-injected 0xC0 is
        // accepted but the guest does not treat it as its clockintr (wrong vector vs its IDT/timer
        // setup), so no scheduling progress.
        // FURTHER ftrace (standalone probe /tmp/lapictmr: HLT loop + periodic LVTT=0x200C0, SPIV=0x1EF,
        // TDCR=0xB) PROVED KVM's in-kernel LAPIC timer DOES self-fire and wake a HLT vCPU (accept
        // vec 0xC0 ~5700x in 1.5s). ehyp's guest LAPIC programming is byte-identical to ours and its
        // timer fires at ~99Hz. So the KVM timer mechanism AND our guest's LAPIC setup are correct;
        // the blocker is a run()-loop STATE issue (per-exit VMCS/SREGS rewrites likely resetting the
        // LAPIC timer base or preventing a clean HLT). Next: audit per-exit writes in run().
        msi[0] = 0xFEE0_0000; msi[1] = 0; msi[2] = unsafe { TK_VEC } as u32; // guest LVT timer vector (read live)
        let fd = unsafe { TK_VMFD };
        unsafe { let _ = ioctl(fd as u64, KVM_SIGNAL_MSI, msi.as_mut_ptr() as u64); }
    }
}
/// Read the guest's live LVT timer vector (0x320) and update the ticker's target vector. Called from
/// the vCPU-owning thread (run loop) because GET_LAPIC is a vcpu ioctl; the ticker clone-thread cannot.
pub fn refresh_tick_vec(slot: u64) {
    unsafe { let v = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return };
        let mut l=[0u8;1024];
        if ioctl(v.vcpu_fd as u64, KVM_GET_LAPIC, l.as_mut_ptr() as u64) >= 0 {
            let lvt = u32::from_le_bytes([l[0x320],l[0x321],l[0x322],l[0x323]]);
            let vec=(lvt & 0xff) as u8; if vec>=0x20 && vec!=0xFF { TK_VEC=vec; }
        }
    }
}
pub fn start_ticker(slot: u64) {
    unsafe {
        if TICKER_STARTED { return; }
        TICKER_STARTED = true;
        let vv = match VCPUS.get(slot as usize) { Some(v) if v.used => v, _ => return };
        let vm_fd = vv.vm_fd;
        TK_VMFD = vm_fd;
        // Read the guest's REAL LAPIC timer vector from its LVT (0x320) via GET_LAPIC and deliver THAT
        // (ftrace showed NetBSD's timer vector is 0xEC = Xintr_lapic_ltimer, not 0xC0). Fallback 0xEC.
        { let mut l = [0u8;1024];
          if ioctl(vv.vcpu_fd as u64, KVM_GET_LAPIC, l.as_mut_ptr() as u64) >= 0 {
              let lvt = u32::from_le_bytes([l[0x320],l[0x321],l[0x322],l[0x323]]);
              let vec = (lvt & 0xff) as u8;
              if vec >= 0x20 && vec != 0xFF { TK_VEC = vec; }
          }
          }
        // Route the in-kernel IOAPIC RTE2 (GSI2 = ISA IRQ0/PIT) to vector 0xC0 (guest's timer vector),
        // unmasked, level -- so an IRQ_LINE/irqfd on GSI2 is delivered to the LAPIC as a timer tick
        // regardless of APICBASE mode. Then pre-register the GSI2 irqfd.
        let _ = force_ioapic_rte(slot, 0, 0xC0);
        let _ = ensure_irqfd(slot, 0);
        // Also arm a 1ms SIGALRM: while the guest is parked in HLT inside KVM_RUN, the run loop never
        // runs, so it can't service virtio/uart/timer -- the flat equivalent of ehyp's preemption-timer
        // exits. The signal makes KVM_RUN return EINTR (0xFFFE) so the run loop services devices, then
        // re-enters. Established after boot (this is called at n>4500) so it won't disturb boot.
        #[repr(C)] struct KSigaction { handler: u64, flags: u64, restorer: u64, mask: u64 }
        let act = KSigaction { handler: easyrt_sigalrm_tick as usize as u64, flags: 0x0400_0000,
            restorer: easyrt_sig_restorer as usize as u64, mask: 0 };
        let _ = sys6(SYS_RT_SIGACTION, SIGALRM, &act as *const _ as u64, 0, 8, 0, 0);
        #[repr(C)] struct Timeval { sec: i64, usec: i64 }
        #[repr(C)] struct Itimerval { interval: Timeval, value: Timeval }
        let it = Itimerval { interval: Timeval{sec:0,usec:1000}, value: Timeval{sec:0,usec:1000} };
        let _ = sys6(SYS_SETITIMER, ITIMER_REAL, &it as *const _ as u64, 0, 0, 0, 0);
        // Same-process thread (raw clone) pulsing GSI2 via its irqfd every ~1ms while the main thread
        // stays in KVM_RUN. Same-process so the VM ioctl/irqfd is valid; a separate thread avoids
        // corrupting KVM_RUN state (SIGALRM does).
        let stack_top = TK_STACK.as_mut_ptr().add(TK_STACK.len()) as u64 & !0xf;
        let flags: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000;
        let r = sys6(SYS_CLONE, flags, stack_top, 0, 0, 0, 0);
        let _ = r;
        if r == 0 { tk_msi_entry(0); }
    }
}

pub fn run(slot: u64) -> u64 {
    unsafe {
        let v = match VCPUS.get_mut(slot as usize) { Some(v) if v.used => v, _ => return u64::MAX };
        register_memslot(v);
        // Push guest architectural state onto KVM. Start from KVM's OWN valid default
        // sregs (so TR/LDT/APIC base and other must-be-valid fields are sane) and
        // override only what the VMM programmed into the shadow VMCS. This avoids
        // KVM_EXIT_FAIL_ENTRY from an incomplete hand-built segment/TR state.
        // Apply the VMM-programmed initial guest state ONLY on the first entry. After that KVM keeps
        // the guest's live architectural state across exits; re-applying the shadow VMCS every entry
        // would reset RIP/CR0 to their initial values and the guest would restart (re-run mov cr0 ->
        // triple fault). The VMM's per-exit GPR writes still go through KVM_GET/SET_REGS separately.
        if !v.started {
            let mut s = unsafe { core::mem::zeroed::<KvmSregs>() };
            if ioctl(v.vcpu_fd as u64, KVM_GET_SREGS, &mut s as *mut _ as u64) < 0 { return u64::MAX; }
            apply_shadow_sregs(v, &mut s);
            set_xcr0(v.vcpu_fd as u64);
            // Enter exactly like the proven ehyp-kvm setup_long_mode: identity page tables at
            // 0x9000 (Firecracker layout) and CR3=0x9000, so the bzImage decompressor/startup_64
            // sees the same initial paging the working kvm path provides.
            // Only the 64-bit bzImage path wants the Firecracker identity tables. 32-bit PVH enters
            // with paging OFF (EFER.LME=0); forcing CR3/PAE there is wrong.
            if has_lme(v) { if let Some(cr3) = build_boot_pagetables() { s.cr3 = cr3; } }
            // Replicate ehyp-kvm's pre-run SET_MSRS sequence exactly (captured via LD_PRELOAD). These
            // prime MTRRdefType/MISC_ENABLE/TSC/TSC_DEADLINE etc. as qemu/ehyp do before SET_SREGS.
            for (mi, md) in [(0x2ffu32, 0x806u64), (0x1a0, 1), (0x10, 0), (0x6e0, 0),
                             (0xfe, 0x508), (0x8b, 0xd00042100000000), (0x10a, 0xc02a0eb), (0x345, 0x2000)] {
                let _ = kvm_set_msr(v.vcpu_fd as u64, mi, md);
            }
            let ssr = ioctl(v.vcpu_fd as u64, KVM_SET_SREGS, &mut s as *mut _ as u64);
            if ssr < 0 { return u64::MAX; }
            {
                let mut cur = unsafe { core::mem::zeroed::<KvmRegs>() };
                let _ = ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut cur as *mut _ as u64);
                let mut r = load_guest_regs(v, cur);
                if ioctl(v.vcpu_fd as u64, KVM_SET_REGS, &mut r as *mut _ as u64) < 0 { return u64::MAX; }
            }
            if unsafe { LAPIC_INIT_ENABLE } {
            // LAPIC init AFTER SET_SREGS/SET_REGS (Cloud Hypervisor / ehyp ordering). MEASURED from a
            // KVM_SET_LAPIC trace of the working ehyp: SVR=0xFF (LAPIC software-enabled, spurious vec
            // 0xFF), LINT0=0x700 (ExtINT), LINT1=0x10400 (NMI+mask). WITHOUT SVR bit8 the LAPIC ignores
            // every interrupt (incl. our KVM_SIGNAL_MSI tick and the in-kernel timer), so a HLTed vCPU
            // never wakes. Set exactly these so the guest's LAPIC is enabled and deliverable.
            { let mut l = [0u8; 1024];
              if ioctl(v.vcpu_fd as u64, KVM_GET_LAPIC, l.as_mut_ptr() as u64) >= 0 {
                  let put = |l: &mut [u8;1024], o: usize, val: u32| l[o..o+4].copy_from_slice(&val.to_le_bytes());
                  put(&mut l, 0xF0, 0x1FF);   // SVR: enabled (bit8) | spurious vector 0xFF
                  put(&mut l, 0x350, 0x700);  // LVT LINT0: ExtINT
                  put(&mut l, 0x360, 0x10400);// LVT LINT1: NMI (bit16 mask)
                  let sr = ioctl(v.vcpu_fd as u64, KVM_SET_LAPIC, l.as_ptr() as u64);
                  let _ = sr;
              }
            }
            }
            v.started = true;
        }
        // Interrupt-injection: if the VMM left an injection in VMCS 0x4016, ask KVM to
        // open an interrupt window; we deliver via KVM_IRQ_LINE below when it opens.
        let krun = v.run;
        if krun.is_null() { return u64::MAX; }
        let tsc0 = { let lo:u32; let hi:u32; core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); ((hi as u64)<<32)|lo as u64 };
        if ioctl(v.vcpu_fd as u64, KVM_RUN, 0) < 0 {
            // EINTR: if the run was blocked a while (vCPU parked in HLT, no VM-exit), it's idle -> the
            // scheduler has no tick. Inject the timer vector via KVM_INTERRUPT (only valid from this,
            // the vCPU-owning, thread). A short run is a normal exit and needs no injection.
            let tsc1 = { let lo:u32; let hi:u32; core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); ((hi as u64)<<32)|lo as u64 };
            let elapsed = tsc1.wrapping_sub(tsc0);
            // HOST_TSC_HZ ~ 2.3e9; 0.3ms ~ 690000 cycles. Use a conservative 200000 (~90us).
            if unsafe { TIMER_INJECT_ON } && elapsed > 200_000 {
                // The vCPU was parked in HLT (idle, no VM-exit for >~90us). Inject the guest's REAL LAPIC
                // timer vector (read live from its LVT 0x320) via KVM_SIGNAL_MSI(0xFEE00000, vec) so the
                // idle scheduler gets a genuine clockintr and can preempt/run a forked child (NetBSD's rc
                // `$(ls)` after NETBSD-UP needs this). SIGNAL_MSI is a VM ioctl valid on this thread.
                let mut l = [0u8; 1024];
                let vec = if ioctl(v.vcpu_fd as u64, KVM_GET_LAPIC, l.as_mut_ptr() as u64) >= 0 {
                    let lvt = u32::from_le_bytes([l[0x320],l[0x321],l[0x322],l[0x323]]);
                    let mut vv = (lvt & 0xff) as u8;
                    if vv < 0x20 || vv == 0xFF { vv = unsafe { TK_VEC }; }
                    vv
                } else { unsafe { TK_VEC } };
                let _ = signal_msi(slot, vec);
                let _ = elapsed;
            }
            return 0xFFFEu64; // distinct EINTR/idle-wake code (main.rs handles it, NOT as CPUID)
        }
        let reason = core::ptr::read_volatile(krun.add(RUN_EXIT_REASON) as *const u32);
        match reason {
            KVM_EXIT_IO => {
                let u = krun.add(RUN_UNION);
                let dir = *u; let size = *u.add(1) as u8;
                let port = core::ptr::read_unaligned(u.add(2) as *const u16);
                let data_off = core::ptr::read_unaligned(u.add(8) as *const u64) as usize;
                let qual = ((port as u64) << 16) | ((size as u64 - 1) & 7) | ((dir as u64 & 1));
                v.exit_qual = qual;
                if dir == 1 {
                    let mut val: u64 = 0; let mut i = 0usize;
                    while i < size as usize { val |= (*krun.add(data_off + i) as u64) << (i * 8); i += 1; }
                    if (0x3f8..=0x3ff).contains(&port) { uart_out(port, val as u8); }
                    let mut r = core::mem::zeroed::<KvmRegs>();
                    let _ = ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut r as *mut _ as u64);
                    r.rax = val;
                    let _ = ioctl(v.vcpu_fd as u64, KVM_SET_REGS, &r as *const _ as u64);
                } else {
                    let val = if (0x3f8..=0x3ff).contains(&port) { uart_in(port) as u64 }
                              else { match unsafe { PIO_IN } { Some(f) => f(port, size), None => 0 } };
                    let mut i = 0usize;
                    while i < size as usize { *krun.add(data_off + i) = ((val >> (i * 8)) & 0xff) as u8; i += 1; }
                }
                30
            }
            KVM_EXIT_HLT => 12,
            KVM_EXIT_SHUTDOWN => 2,
            KVM_EXIT_MMIO => {
                let u = krun.add(RUN_UNION);
                let gpa = core::ptr::read_unaligned(u as *const u64);
                let len = core::ptr::read_unaligned(u.add(16) as *const u32) as u8;
                let is_write = *u.add(20) != 0;
                let mut val: u64 = 0; let mut i = 0usize;
                while i < len as usize && i < 8 { let b = *u.add(8 + i) as u64; if is_write { val |= b << (i * 8); } i += 1; }
                if let Some(f) = unsafe { MMIO_HOOK } {
                    let r = f(gpa, len, is_write, val);
                    if !is_write { let mut i = 0usize; while i < len as usize && i < 8 { *u.add(8 + i) = ((r >> (i * 8)) & 0xff) as u8; i += 1; } }
                }
                v.exit_qual = gpa;
                1
            }
            KVM_EXIT_IRQ_WINDOW_OPEN => 1,
            KVM_EXIT_X86_WRMSR => {
                let u = krun.add(RUN_UNION);
                let idx = core::ptr::read_unaligned(u.add(12) as *const u32);
                let data = core::ptr::read_unaligned(u.add(4) as *const u64);
                // Force xAPIC: the guest kernel writes MSR_IA32_APICBASE (0x1b) with the x2APIC-enable
                // bit (bit10) set during early boot, which switches its in-kernel LAPIC to x2APIC mode;
                // in that mode KVM_SIGNAL_MSI/IOAPIC delivery does not land in the guest LAPIC on this
                // host (IRR/ISR stay 0) and the HLTed scheduler never wakes. Strip bit10 so the guest's
                // LAPIC stays xAPIC (0xfee00900), matching the working ehyp guest.
                let data = if idx == 0x1b { data & !(1u64 << 10) } else { data };
                if kvm_set_msr(v.vcpu_fd as u64, idx, data) {
                    return 1;
                }
                { static mut LOGGED: u64 = 0; unsafe { if LOGGED < 40 { LOGGED += 1; kdbg(0xE0, idx as u64, data); } } }
                let mut r = core::mem::zeroed::<KvmRegs>();
                let _ = ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut r as *mut _ as u64);
                r.rcx = idx as u64; r.rax = data & 0xffff_ffff; r.rdx = data >> 32;
                let _ = ioctl(v.vcpu_fd as u64, KVM_SET_REGS, &r as *const _ as u64);
                32
            }
            KVM_EXIT_X86_RDMSR => {
                let u = krun.add(RUN_UNION);
                let idx = core::ptr::read_unaligned(u.add(12) as *const u32);
                let mut r = core::mem::zeroed::<KvmRegs>();
                let _ = ioctl(v.vcpu_fd as u64, KVM_GET_REGS, &mut r as *mut _ as u64);
                r.rcx = idx as u64;
                let _ = ioctl(v.vcpu_fd as u64, KVM_SET_REGS, &r as *const _ as u64);
                31 // EXIT_RDMSR
            }
            KVM_EXIT_FAIL_ENTRY_R => {
                // KVM rejected the guest state (invalid VMCS/sregs). Keep KVM's reason in
                // exit_qual for EXITINFO and report VM-entry-failed (0xFFFF) so the VMM
                // treats it as a hard backend error, exactly like the microkernel path.
                let u = krun.add(RUN_UNION);
                v.exit_qual = core::ptr::read_unaligned(u as *const u64);
                0xFFFF
            }
            _ => 1, // everything else -> Yield (let the run loop re-enter)
        }
    }
}

pub fn save_gprs_noop() {}
fn _unused_save(v: &mut KvmVcpu, r: &KvmRegs) { save_gprs_back(v, r); }
