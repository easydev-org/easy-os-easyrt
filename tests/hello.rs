//! hello.rs — the smallest easyos user program, built for BOTH worlds from one
//! source. On the microkernel the kernel jumps to `_start`; on Linux the
//! `easy_entry!` shim realigns the stack and calls `main`. Same typed API.

#![no_std]
#![no_main]

use easyrt as e;

fn main() -> ! {
    e::console_write(b"[baselinux] hello from an easyos program running natively on Linux\n");
    e::log(0xA0_0002); // BASE_LINUX_OK
    e::exit(0);
}

e::easy_entry!(main);
