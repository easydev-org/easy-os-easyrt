//! a3named_server.rs — a REAL easyos service that resolves its endpoint **BY NAME**
//! (exactly like calcserver/fs use `endpoint_named(manifest::endpoint::REQ)`),
//! running as a separate exec'd Linux process. The launcher granted the endpoint
//! with `cap_copy_named(slot, self, ..., b"calc-req")`; after exec, adopt() rebuilds
//! the name table from the serialized NAMES_FD, so `endpoint_named` works unchanged.

#![no_std]
#![no_main]

use easyrt as e;

const UP: u64 = 0xA0_0042;
const SERVED: u64 = 0xA0_0043;

fn main() -> ! {
    e::log(UP);
    // BY NAME — the same call a real service makes. No slot numbers.
    let ep = match e::endpoint_named(b"calc-req") { Some(x) => x, None => { e::log(0xA0_00FE); e::exit(1) } };
    let mut served = 0u64;
    while served < 2 {
        let mut w = [0u64; e::MSG_WORDS];
        let n = e::linux::recvv_fd(ep, &mut w);
        if n == 0 { break; }
        let arg = (w[0] & 0xffff_ffff) as u32;
        let a = (arg >> 16) as u64;
        let b = (arg & 0xffff) as u64;
        let _ = e::linux::reply_fd(ep, e::reply_ok(a + b));
        served += 1;
    }
    e::log(SERVED | (served << 16));
    e::exit(0);
}

e::easy_entry!(main);
