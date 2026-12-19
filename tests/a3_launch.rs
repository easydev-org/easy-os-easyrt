//! a3_launch.rs — spawn a REAL separate easyos service image as a Linux process
//! (memfd + execveat) and drive it with Session RPC. This is the ultimate
//! "easyos runs on Linux without a VM" proof: two independent ELF images, two
//! processes, talking over easyrt's capability/endpoint model.
//!
//! Success = BASE_LINUX_SPAWN_PASS (0xA00006).

#![no_std]
#![no_main]

use easyrt as e;
use easyrt::linux;

// The server image is embedded at build time (a separate ELF, included as bytes).
include!("a3_server_img.rs"); // defines `A3_SERVER: &[u8]`

const PASS: u64 = 0xA0_0006;
const FAIL: u64 = 0xA0_00FF;
const OP_ADD: u32 = 7;

fn main() -> ! {
    e::console_write(b"[baselinux] A3: spawn a separate easyos ELF as a Linux process\n");

    // Parent creates an endpoint pair; spawn_image() hands the child the same
    // slots (adopt() rebuilds its table). The child resolves its endpoint via
    // find_endpoint() (CAP_FIND), not a hard-coded slot.
    let ep = match e::create_endpoint(0x0f) { Some(s) => s, None => { e::log(FAIL | (1 << 16)); e::exit(1) } };
    // The child should serve on ONE end; we keep the other as client.
    // endpoint_fd = kept end (child server), endpoint_peer_fd = other (our client).
    let client_fd = match linux::endpoint_peer_fd(ep) { Some(f) => f, None => { e::log(FAIL | (2 << 16)); e::exit(1) } };

    // Spawn the server image. It inherits the pin'd fds (slot 0 = server end).
    let pid = match linux::spawn_image(A3_SERVER) {
        Some(p) => p,
        None => { e::log(FAIL | (3 << 16)); e::exit(1) }
    };

    // Drive it with two Session RPCs (the child serves exactly two).
    let sess = e::Session::new(client_fd, client_fd);
    let r1 = sess.rpc(OP_ADD, ((100u32 << 16) | 23u32)); // 123
    let r2 = sess.rpc(OP_ADD, ((1000u32 << 16) | 234u32)); // 1234
    let s1 = e::reply_value(r1);
    let s2 = e::reply_value(r2);
    let code = linux::wait_child(pid);

    if s1 == 123 && s2 == 1234 && code == 0 {
        e::log(0xA0_0050); // spawned service served RPC over a real process boundary
        e::log(PASS);
        e::exit(0);
    } else {
        e::log(FAIL | ((s1 == 123) as u64) << 16 | ((s2 == 1234) as u64) << 18 | ((code as u64 & 0xf) << 20));
        e::exit(1);
    }
}

e::easy_entry!(main);
