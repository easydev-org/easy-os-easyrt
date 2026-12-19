//! a3_server.rs — a REAL easyos service, built as its own ELF image and run as a
//! SEPARATE Linux process (spawned via memfd + execveat). It is loaded by a3_launch.
//!
//! After exec, `easy_entry!`->`adopt()` rebuilds the capability table from fds the
//! parent pinned at fixed numbers. This service finds its session endpoint by the
//! SAME name-based mechanism real services use — here via a slot-range endpoint —
//! then serves ADD requests with `recvv`/`reply`.

#![no_std]
#![no_main]

use easyrt as e;

const UP: u64 = 0xA0_0040;
const SERVED: u64 = 0xA0_0041;

fn main() -> ! {
    e::log(UP);
    // The launcher granted us one Endpoint capability. adopt() rebuilt the table;
    // resolve the endpoint object id through the cap table (CAP_FIND).
    let fd = match e::find_endpoint() { Some(f) => f, None => { e::log(0xA0_00FE); e::exit(1) } };
    // Serve TWO requests then exit (so the test terminates deterministically).
    let mut served = 0u64;
    while served < 2 {
        let mut w = [0u64; e::MSG_WORDS];
        let n = e::linux::recvv_fd(fd, &mut w);
        if n == 0 { break; }
        // request word = pack(op=ADD, arg=(a<<16|b)); reply a+b.
        let arg = (w[0] & 0xffff_ffff) as u32;
        let a = (arg >> 16) as u64;
        let b = (arg & 0xffff) as u64;
        let _ = e::linux::reply_fd(fd, e::reply_ok(a + b));
        served += 1;
    }
    e::log(SERVED | (served << 16));
    e::exit(0);
}

e::easy_entry!(main);
