# Sealing the kernel against rootkits

[← hyperlens](../README.md)

`--seal` write-protects the running kernel's code, its read-only data (which holds the system
call table and everything marked `__ro_after_init`) and its interrupt descriptor table, and
reports every write to them as the guest runs, without stopping it:

```sh
hyperlens linux bzImage --initrd initramfs.cpio --seal
# hyperlens: sealed kernel text (23217 KiB), read-only data (17720 KiB), the IDT (4 KiB)
# [bash 412] changed read-only data at sys_call_table+0x400, from module rootkit:
#   0xffffffff81234560 (__x64_sys_getdents64) -> 0xffffffffc0a01000 (module rootkit)
```

<p align="center">
  <img src="seal.svg" width="100%" alt="A write to a sealed or watched page: the guest's page tables allow it, the read-only KVM memory slot exits to hyperlens, which does the write itself, reports where, what and who, and resumes the guest">
</p>

Linux already maps these read-only to itself, but code running in the kernel can clear the
write-protect bit (`CR0.WP`), or make a fresh writable mapping of the pages, and write them
anyway: that is how most rootkits hook a system call or the IDT. hyperlens protects the pages
in the KVM memory slots **under** the guest's own page tables, where nothing in the guest
reaches, so the guest can't lift the seal even from its own kernel. A write still goes through
(the guest never faults), but hyperlens does it, logs it, and names:

- **where** it landed, as a symbol and offset (`sys_call_table+0x400`), in which sealed area;
- **the bytes** before and after, as `old -> new`; an aligned pointer is shown with what it
  points to, so a system call hooked to a module reads plainly;
- **the task** that made it (`[bash 412]`), from the kernel's own `current`;
- **the code** behind it: a kernel function, a module by name, or, for a module that has
  unlinked itself from the module list to hide, *code outside the kernel and its listed
  modules* — itself a tell.

The seal goes on once the kernel finishes booting (`system_state == SYSTEM_RUNNING`), after it
has made its own text and rodata read-only; hyperlens waits for that the way `--trace` waits for
the first program. KASLR and KPTI don't matter: the addresses and struct layouts come from the
guest kernel's own kallsyms and BTF, as everywhere else.

Linux does patch its own code at runtime, through `text_poke`: static keys and jump labels,
ftrace, kprobes, static calls, BPF trampolines. Those writes show too, attributed to the
`text_poke` functions and the task that asked for them, so a real change stands out from the
legitimate ones by where it comes from, not by the mere fact of a write. Writes a task makes
from the same place in a burst are gathered and reported together once they settle, so patching
one instruction in several steps reads as one line, byte for byte as it ended up.

- `--seal-out FILE` sends the reports to `FILE` instead of the terminal, like `--trace-out`.
- `--seal-enforce` refuses the writes as well as reporting them; see below.
- Every write to a sealed page costs a VM exit, as a write watch does, but the kernel almost
  never writes these pages, so an ordinary workload runs at close to full speed; the cost is
  the one-time boot patching and whatever `text_poke` the guest triggers afterward.
- Sealing takes a handful of KVM memory slots (the areas are contiguous in RAM), independent of
  gdb's watches, which keep working alongside it.
- Without `--seal-enforce`, the seal only watches; it doesn't roll a write back. A write that
  matters has already happened by the time its line prints, as with a gdb watchpoint.

## Refusing writes

`--seal-enforce` refuses the writes instead of doing them. The guest runs on as if the write
had been done (the instruction completes, and nothing faults), but the memory keeps what it
held, so a rootkit's hook never takes:

```sh
hyperlens linux bzImage --initrd initramfs.cpio --seal-enforce
# hyperlens: sealed kernel text (23217 KiB), read-only data (17720 KiB), the IDT (4 KiB), refusing writes
# [insmod 73] tried to change read-only data at sys_call_table+0x6c8, from module rootkit:
#   0xffffffff845f8fb0 (__x64_sys_getdents64) -> 0xffffffffc0600010 (module rootkit) (refused)
```

Linux leaves its read-only data and IDT alone once it runs, so every write to them is refused.
It does patch its code, but only through `text_poke`, which maps the page it patches in an
address space of its own, `text_poke_mm`, and writes it there. A write to the kernel's code
goes through when the vCPU making it is in that address space (its CR3 holds
`text_poke_mm->pgd`), and is refused otherwise. A rootkit writing through the kernel's own
mapping with CR0.WP cleared, or through a fresh writable mapping of its own (`vmap`), writes
from the address space of whatever task it runs in, and is refused; static keys, ftrace,
kprobes and BPF trampolines keep working. What's refused is reported as above, with
`tried to` and `(refused)`.

- Code in the kernel that calls `text_poke` itself, as a rootkit that found its address could,
  still gets through; its write is reported, from the `text_poke` functions and the task that
  asked.
- If hyperlens can't find `text_poke_mm` (`poking_mm` before Linux 6.15), it says so and only
  watches the kernel's code, still refusing writes to its read-only data and IDT.
- A refused write never changes memory, so a gdb watch or a lens tap on those bytes doesn't
  see it.
