//! session_rpc.rs — A2+: the real easyos **Session** client<->server RPC runs
//! natively on Linux across two processes.
//!
//! The parent creates one bidirectional endpoint (SOCK_SEQPACKET pair), forks a
//! child, and they play server/client using easyrt's TYPED API:
//!   - child  : `Session::new(fd, fd)` -> `rpc(ADD, a<<16|b)`, expects a+b back
//!   - parent : `recvv(fd)` the request, `reply(fd-side)` the answer
//!
//! Success = BASE_LINUX_SESSION_PASS (0xA00005). This is the same `Session`/`call`/
//! `reply`/`recvv` path every real easyos service uses; only the transport behind
//! raw3 differs (int 0x80 vs Linux syscalls).

#![no_std]
#![no_main]

use easyrt as e;
use easyrt::linux;

const PASS: u64 = 0xA0_0005;
const FAIL: u64 = 0xA0_00FF;
const OP_ADD: u32 = 7;

fn main() -> ! {
    // One endpoint = one session channel. srv end + cli end of the pair.
    let ep = match e::create_endpoint(0x0f) { Some(s) => s, None => { e::log(FAIL | (1 << 16)); e::exit(1) } };
    let srv_fd = match linux::endpoint_fd(ep) { Some(f) => f, None => { e::log(FAIL | (2 << 16)); e::exit(1) } };
    let cli_fd = match linux::endpoint_peer_fd(ep) { Some(f) => f, None => { e::log(FAIL | (2 << 16)); e::exit(1) } };

    match linux::fork() {
        None => { e::log(FAIL | (3 << 16)); e::exit(1) }
        Some(0) => {
            // ---- CLIENT (child): typed Session RPC ----
            let sess = e::Session::new(cli_fd, cli_fd);
            let a = 1234u64; let b = 5678u64;
            let rep = sess.rpc(OP_ADD, ((a << 16) | b) as u32);
            // Server encodes ADD result with reply_ok(); decode with reply_value().
            let sum = e::reply_value(rep);
            // 1234 + 5678 = 6912
            e::exit(if sum == 6912 { 0 } else { 42 });
        }
        Some(pid) => {
            // ---- SERVER (parent): recv request, reply result ----
            let mut w = [0u64; e::MSG_WORDS];
            let n = e::linux::recvv_fd(srv_fd, &mut w);
            if n == 0 { e::log(FAIL | (4 << 16)); let _ = linux::wait_child(pid); e::exit(1); }
            let op = ((w[0] >> 32) & 0xffff_ffff) as u32; // pack(op,arg): op in high 32
            let arg = (w[0] & 0xffff_ffff) as u32;
            let a = (arg >> 16) as u64;
            let b = (arg & 0xffff) as u64;
            let ok = op == OP_ADD;
            // Reply: the server writes back on the fd it received from (LAST_RECV),
            // exactly like `reply()` after `recv`. Use the helper for the fd path.
            let sum = e::reply_ok(if ok { a + b } else { 0 });
            let sent = e::linux::reply_fd(srv_fd, sum);
            let code = linux::wait_child(pid);
            if ok && sent && code == 0 {
                e::log(0xA0_0030); // session rpc OK
                e::log(PASS);
                e::exit(0);
            } else {
                e::log(FAIL); e::exit(1);
            }
        }
    }
}

e::easy_entry!(main);
