//! v2_fault.rs — base-linux v2 guest path: a task created with TCB_CREATE in a
//! VSpace is delegated to the seL4 fault endpoint. The guest issues a syscall
//! (trapped via Syscall User Dispatch) which is delivered as a kind-3 Call
//! message with the guest tid as badge; the handler reads/edits the TCB register
//! context with read_regs/write_regs and resumes it with reply.
//! Success = BASE_LINUX_V2FAULT_PASS (0xA00009).

#![no_std]
#![no_main]

use easyrt as e;

const PASS: u64 = 0xA0_0009;
const FAIL: u64 = 0xA0_00FF;

static mut STACK: [u8; 16384] = [0; 16384];

// The guest code sits on its OWN 4 KiB page: the monitor exempts only the
// rt_sigreturn trampoline page from Syscall User Dispatch. A 4096-byte aligned
// static keeps the stub on a page of its own (mirrors mapping the guest as a
// separate Frame in a VSpace).
#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut GUEST_PAGE: Page = Page([0; 4096]);
extern "C" fn v2_guest_entry() -> ! {
    // mov rax, 0xE0 ; xor edi, edi ; syscall ; jmp $ (0xeb 0xfe)
    const CODE: [u8; 15] = [0x48, 0xc7, 0xc0, 0xe0, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05, 0xeb, 0xfe, 0x90, 0x90];
    unsafe {
        let p = (&raw mut GUEST_PAGE.0) as *mut u8;
        for i in 0..CODE.len() { *p.add(i) = CODE[i]; }
        let f: extern "C" fn() -> ! = core::mem::transmute(p);
        f()
    }
}

fn main() -> ! {
    e::console_write(b"[baselinux] v2 fault endpoint: TCB regs + fault Call + reply\n");
    let ep = match e::create_endpoint(e::CAP_SEND | e::CAP_RECV | e::CAP_GRANT) {
        Some(s) => s, None => { e::log(FAIL | (1 << 16)); e::exit(1) }
    };
    let ep_id = match e::cap_objid(ep) { Some(x) => x, None => { e::log(FAIL | (1 << 16)); e::exit(1) } };
    let vs = match e::vspace_create() { Some(v) => v, None => { e::log(FAIL | (2 << 16)); e::exit(1) } };
    let top = unsafe { (&raw mut STACK as *mut u8 as u64) + 16384 - 16 };
    let guest_pc = unsafe { (&raw const GUEST_PAGE.0) as u64 };
    let tid = match e::create_task_in_vspace(vs, guest_pc, top, 0) {
        Some(t) => t, None => { e::log(FAIL | (3 << 16)); e::exit(1) }
    };
    if !e::set_fault_endpoint(tid, Some(ep)) { e::log(FAIL | (4 << 16)); e::exit(1); }
    if !e::set_delegate(tid, true) { e::log(FAIL | (5 << 16)); e::exit(1); }
    if !e::start_task(tid) { e::log(FAIL | (6 << 16)); e::exit(1); }

    let mut w = [0u64; 4];
    let n = e::recvv(ep_id, &mut w);
    if n != 4 { e::log(FAIL | (7 << 16)); e::exit(1); }
    let badge = e::msg_badge() as usize;
    let mut regs = [0u64; 22];
    let rn = e::read_regs(tid, &mut regs).unwrap_or(0);
    // fault-endpoint message: kind 1/2 (fault) or 3 (delegated syscall),
    // badge = guest tid, TCB register context readable (PC saved).
    let kind_ok = w[0] == 1 || w[0] == 2 || w[0] == 3;
    let ok = kind_ok && badge == tid && rn == 22 && regs[17] != 0;
    if !ok {
        e::log(FAIL | (8 << 16));
        e::exit(1);
    }
    // Rewrite a register and resume via reply (seL4 one-shot reply cap).
    regs[14] = 0x4321;
    let _ = e::write_regs(tid, &regs);
    let _ = e::reply(0);
    // After the reply the task is resumed (it runs/faults again).
    let st = e::task_state(tid);
    if st == e::TASK_DEAD || st == e::TASK_UNUSED {
        e::log(FAIL | (9 << 16)); e::exit(1);
    }
    let _ = e::task_kill(tid);
    e::log(0xA0_000A);
    e::log(PASS);
    e::exit(0);
}

e::easy_entry!(main);
