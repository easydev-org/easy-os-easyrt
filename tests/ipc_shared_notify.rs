//! ipc_shared_notify.rs — prove the easyos IPC + shared-memory + notification
//! datapath runs NATIVELY on Linux through the SAME easyrt typed API the
//! microkernel build uses. Success = BASE_LINUX_IPC_PASS (0xA00003).
//!
//!   * write+read through a SharedPage (zero-copy shared memory) -> memfd+mmap
//!   * signal+wait a Notification                              -> eventfd
//!   * round-trip a word over an Endpoint                      -> SOCK_SEQPACKET

#![no_std]
#![no_main]

use easyrt as e;

const PASS: u64 = 0xA0_0003;
const FAIL: u64 = 0xA0_00FF;

fn main() -> ! {
    e::console_write(b"[baselinux] ipc/shared/notify datapath test\n");

    // (1) SharedPage: zero-copy shared memory.
    let pg = match e::create_shared_page(e::CAP_READ | e::CAP_WRITE) {
        Some(s) => s, None => { e::log(FAIL | (1 << 16)); e::exit(1) }
    };
    let mut page = match e::SharedPage::map(pg, 4096) {
        Some(p) => p, None => { e::log(FAIL | (2 << 16)); e::exit(1) }
    };
    let b = page.as_mut_slice();
    e::wr_u64(b, 0, 0xDEAD_BEEF_1234_5678);
    e::wr_u64(b, 8, 0x1122_3344_5566_7788);
    if e::rd_u64(page.as_slice(), 0) != 0xDEAD_BEEF_1234_5678
        || e::rd_u64(page.as_slice(), 8) != 0x1122_3344_5566_7788 {
        e::log(FAIL | (3 << 16)); e::exit(1);
    }
    e::log(0xA0_0010); // shared-page OK

    // (2) Notification: signal + wait (eventfd).
    let nf = match e::create_notification(0x0f) {
        Some(s) => s, None => { e::log(FAIL | (4 << 16)); e::exit(1) }
    };
    if !e::notify_bits(nf, 1) { e::log(FAIL | (5 << 16)); e::exit(1); }
    if e::wait_notify(nf) & 1 == 0 { e::log(FAIL | (6 << 16)); e::exit(1); }
    e::log(0xA0_0011); // notification OK

    // (3) Endpoint IPC round-trip (Linux: SOCK_SEQPACKET pair).
    match e::linux::ipc_loopback(0xCAFE_F00D_0000_0001) {
        Some(v) if v == 0xCAFE_F00D_0000_0001 => e::log(0xA0_0012),
        _ => { e::log(FAIL | (7 << 16)); e::exit(1) }
    }

    e::log(PASS);
    e::exit(0);
}

e::easy_entry!(main);
