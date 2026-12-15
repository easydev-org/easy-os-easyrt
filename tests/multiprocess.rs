//! multiprocess.rs — A2: REAL cross-process easyos IPC on Linux.
//!
//! Two *separate OS processes* (fork) speak the easyrt typed API:
//!   parent = "server" role, child = "client" role (or vice versa).
//! They share (a) a MAP_SHARED page (zero-copy data) and (b) an endpoint
//! (SOCK_SEQPACKET) whose two ends were created before fork (so both processes
//! inherit the fds — the Linux analogue of capability transfer).
//!
//! Success = BASE_LINUX_MP_PASS (0xA00004). Proves easyos's client<->server
//! model runs natively, no VM, across a genuine process boundary.

#![no_std]
#![no_main]

use easyrt as e;
use easyrt::linux;

const PASS: u64 = 0xA0_0004;
const FAIL: u64 = 0xA0_00FF;

// The shared page is created by the parent and inherited via fork (MAP_SHARED).
// We pass its mapped VA + the two endpoint fds to the child through globals set
// before fork (fork copies them).
static mut SHM_VA: usize = 0;

fn hash(buf: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0usize;
    while i < buf.len() {
        h ^= buf[i] as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
        i += 1;
    }
    h
}

fn main() -> ! {
    e::console_write(b"[baselinux] A2: cross-process IPC test\n");

    // Parent mints a shared page + an endpoint pair, before forking.
    let pg = match e::create_shared_page(e::CAP_READ | e::CAP_WRITE) {
        Some(s) => s, None => { e::log(FAIL | (1 << 16)); e::exit(1) }
    };
    let base = match e::map_shared(pg) {
        Some(v) => v, None => { e::log(FAIL | (2 << 16)); e::exit(1) }
    };
    let ep = match e::create_endpoint(0x0f) {
        Some(s) => s, None => { e::log(FAIL | (3 << 16)); e::exit(1) }
    };
    // Endpoint object: `endpoint_fd` = one end, `endpoint_peer_fd` = the other.
    let srv_fd = match linux::endpoint_fd(ep) { Some(f) => f, None => { e::log(FAIL | (4 << 16)); e::exit(1) } };
    let cli_fd = match linux::endpoint_peer_fd(ep) { Some(f) => f, None => { e::log(FAIL | (4 << 16)); e::exit(1) } };
    unsafe { SHM_VA = base; }

    // Fork. Child = client: write a payload into shared memory, then send a word
    // on the client end. Parent = server: receive, verify the shared payload.
    match linux::fork() {
        None => { e::log(FAIL | (5 << 16)); e::exit(1) }
        Some(0) => {
            // ---- CHILD (client) ----
            // Write into shared memory.
            let shm = e::slice_at_mut(unsafe { SHM_VA }, 64);
            for i in 0..64 { shm[i] = (i as u8).wrapping_mul(3).wrapping_add(7); }
            let h = hash(&shm[..64]);
            // Send the hash over the client end of the endpoint.
            // (SEND/RECV dispatch take the fd = "cap_objid"; pass cli_fd directly.)
            let ok = linux::send_fd_word(cli_fd, h);
            e::exit(if ok { 0 } else { 1 });
        }
        Some(pid) => {
            // ---- PARENT (server) ----
            // Receive the client's hash, recompute from shared memory, compare.
            let got = linux::recv_fd_word(srv_fd);
            // Give the child a moment to finish writing (it wrote before sending,
            // so by the time we receive the word the page is fully populated).
            let shm = e::slice_at(unsafe { SHM_VA }, 64);
            let want = hash(&shm[..64]);
            let code = linux::wait_child(pid);
            if got == Some(want) && code == 0 {
                e::log(0xA0_0020); // mp IPC + shared memory OK
                e::log(PASS);
                e::exit(0);
            } else {
                e::log(FAIL | ((got.unwrap_or(u64::MAX) == want) as u64) << 16 | ((code as u64 & 0xf) << 20));
                e::exit(1);
            }
        }
    }
}

e::easy_entry!(main);
