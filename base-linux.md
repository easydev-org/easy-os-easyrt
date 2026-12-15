# base-linux: running easyos natively on Linux (direction 2)

## What this is

The same easyos user programs — same source, same `easyrt` typed API — build and
run **as ordinary Linux processes**, with no hypervisor, no VM, no QEMU. This is
the Genode `base-linux` / Solo5 `spt` model: the microkernel's mechanisms are
emulated with Linux primitives, so you get a fast **development / CI / debug**
target. It is *not* a security platform: Linux has no kernel-enforced
capabilities and cannot map memory into another process's address space, so this
mode deliberately trades isolation guarantees for observability.

## The seam: one ABI, two backends

`easyrt`'s entire user-space ABI funnels through two functions, `sys::raw3` and
`sys::raw4`. That is the only `unsafe` primitive in user space. We switch the
**body** by target, leaving every typed wrapper (`send`, `recv`, `create_shared_page`,
`create_notification`, `SharedPage::map`, …) byte-identical across both worlds:

| | microkernel (`x86_64-unknown-none`) | base-linux (`x86_64-unknown-linux-gnu`) |
|---|---|---|
| `raw3`/`raw4` body | `int $0x80` | raw `syscall` to a dispatcher |
| dispatch | kernel `idt.rs` match | `easyrt::linux::dispatch` match |

The dispatcher decodes the **same easyos syscall numbers** and drives Linux:

| easyos mechanism | Linux primitive |
|---|---|
| endpoint / session | `AF_UNIX` `SOCK_SEQPACKET` pair (one message = one IPC) |
| shared page | `memfd_create` + `mmap` (zero-copy, fd-passable) |
| shared region | anonymous `mmap` |
| notification | `eventfd` (notify = write, wait = read) |
| capability | a file descriptor (the only capability Linux has) |
| task (A2) | a Linux process (`fork` + `execve`, fd passing via `SCM_RIGHTS`) |
| log | `write(2)` in the kernel's exact `[mk] … (rdi=N)` format |

So existing QEMU test parsers (`rdi=(\d+)`) work unchanged against native runs.

## Entry / stack alignment

Linux starts a process at the ELF entry with `RSP % 16 == 8` and **no** return
address pushed. A Rust function prologue assumes a `call` happened, so an aligned
SSE spill (`movaps`) faults. The microkernel sets up a normal post-`call` stack.
`easyrt::easy_entry!(main)` bridges this:

* base-linux: emits an asm `_start` shim (`and rsp,-16; call …`) that calls
  `main`, giving it the normal stack layout.
* microkernel: emits `_start` forwarding to `main` (the kernel jumps straight in).

## Freestanding symbols

A `-nostdlib` Linux binary still references `memcpy`/`memset`/`memcmp` (slices)
and `rust_eh_personality` (the linux-gnu `core` is built with unwinding).
`easyrt::linux` provides them — byte-correct, the only crate allowed `unsafe`.

## Build & run

```sh
# builds easyrt for linux-gnu, then each test program, then runs it natively
bash <easyrt>/tests/base_linux_regress.sh
# -> hello PASS, ipcsm PASS, BASELINUX_ALL_PASS
```

Requirements: `rustc` + the `x86_64-unknown-linux-gnu` target. **No KVM, no
QEMU, no root.** Contrast with the microkernel regressions, which need `/dev/kvm`.

## Verified today (milestone A1)

`tests/base_linux_regress.sh` proves, natively:
* `hello` — a program runs and logs `BASE_LINUX_OK` (0xA00002), exit 0.
* `ipc_shared_notify` — a **SharedPage** round-trips data (memfd+mmap), a
  **Notification** signals+waits (eventfd), and an **Endpoint** round-trips a word
  (SOCK_SEQPACKET) → `BASE_LINUX_IPC_PASS` (0xA00003), exit 0.

## Roadmap

* **A1 (done)** in-process datapath: log/exit/yield/clock, shared page, notification,
  endpoint loopback.
* **A2** cross-process: `spawn` = `fork`+`execve`, pass endpoint/page fds with
  `SCM_RIGHTS`; run an easyos *server* + *client* as two Linux processes.
* **A3** host services: fs → host filesystem, net → host sockets, desktop →
  DRM/evdev (replacing virtio MMIO, which has no place in a Linux process).
* **Honest ceiling**: never a capability-security boundary; always a dev/CI/debug
  platform. Documented, not hidden.
