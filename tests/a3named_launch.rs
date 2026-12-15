//! a3named_launch.rs — spawn a real service ELF that resolves its endpoint BY NAME
//! (the actual easyos mechanism), then drive it with Session RPC. Proves that
//! `endpoint_named`/`cap_copy_named` work faithfully across an exec boundary.
//! Success = BASE_LINUX_NAMED_PASS (0xA00007).

#![no_std]
#![no_main]

use easyrt as e;
use easyrt::linux;

include!("a3named_server_img.rs"); // const A3_NAMED_SERVER: &[u8]

const PASS: u64 = 0xA0_0007;
const FAIL: u64 = 0xA0_00FF;
const OP_ADD: u32 = 7;

fn main() -> ! {
    e::console_write(b"[baselinux] A3 named: service resolves endpoint BY NAME across exec\n");

    let ep = match e::create_endpoint(0x0f) { Some(s) => s, None => { e::log(FAIL | (1 << 16)); e::exit(1) } };
    // Tag the server end with the name the child will look up. In base-linux the
    // grant is same-process-tree, so cap_copy_named(ep, self, …, name) records it.
    let _ = e::cap_copy_named(ep, e::self_tid() as usize, e::CAP_RECV | e::CAP_SEND, b"calc-req");
    let client_fd = match linux::endpoint_peer_fd(ep) { Some(f) => f, None => { e::log(FAIL | (2 << 16)); e::exit(1) } };

    let pid = match linux::spawn_image(A3_NAMED_SERVER) { Some(p) => p, None => { e::log(FAIL | (3 << 16)); e::exit(1) } };

    let sess = e::Session::new(client_fd, client_fd);
    let s1 = e::reply_value(sess.rpc(OP_ADD, ((200u32 << 16) | 11u32))); // 211
    let s2 = e::reply_value(sess.rpc(OP_ADD, ((500u32 << 16) | 44u32))); // 544
    let code = linux::wait_child(pid);

    if s1 == 211 && s2 == 544 && code == 0 {
        e::log(0xA0_0051); // named-resolution spawn OK
        e::log(PASS);
        e::exit(0);
    } else {
        e::log(FAIL | ((s1 == 211) as u64) << 16 | ((code as u64 & 0xf) << 20));
        e::exit(1);
    }
}

e::easy_entry!(main);
