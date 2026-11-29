#!/usr/bin/env python3
"""Build a small test initramfs from the host's own bash and coreutils.

The archive is written in the kernel's "newc" cpio format directly, so it can contain the
/dev/console device node without root. The kernel opens that node for init's stdin and stdout
before devtmpfs is mounted. Shared libraries are found with ldd.

The init script mounts proc, sys and dev, then runs an interactive bash on the kernel's console:
the last `console=` on the command line (hvc0 or ttyS0), not /dev/console itself, which can't be
a controlling terminal. With `console=tty0` too (a screen) it runs a second one on tty1, the
screen and its keyboard, after loading the console keymap `hyperlens.keymap=NAME` names (`de`,
say). The host's loadkeys and PC keymaps are copied in for that, if it has them.
With `hyperlens.run=HEX` on the kernel command line (`hyperlens --run CMD` puts it there) it
runs that command, hex-encoded so any characters survive, and reboots when it ends. With
`hyperlens.test` it prints a marker and reboots, for the integration test.

`--net BZIMAGE` adds what `hyperlens --net` needs: `ip`, and, if that kernel builds virtio_net
as a module, the module and the ones it depends on, from the host's /lib/modules for that
kernel's version, with `insmod`. Init loads the modules listed in /etc/modules, in order, and
sets eth0 up as `hyperlens.net=ADDR/PREFIX,GATEWAY,DNS` says.

`--dedicated-cpus BZIMAGE` does the same for cpuidle-haltpoll, the idle driver `hyperlens
--dedicated-cpus` lets the guest use. It refuses to load without that flag, which init reports.
`--mouse BZIMAGE` does it for psmouse, the driver of the PS/2 mouse that comes with
`hyperlens --display`, and `--gpu BZIMAGE` for virtio-gpu, the driver of `hyperlens --gpu`.

The same init also boots from a disk image: scripts/mkdisk.py builds one with these files,
importing `write_tree` from here. Init leaves devtmpfs alone if the kernel mounted it, and syncs
and remounts the root read-only before it resets the guest.

`--add` copies more programs or files in, with the shared libraries they need: a path, or the
name of a program on the host's PATH. Programs land in /usr/bin, other files in /root, unless
GUEST_PATH says where.

    scripts/mkinitramfs.py OUT.cpio [--net BZIMAGE] [--dedicated-cpus BZIMAGE] [--mouse BZIMAGE]
                           [--gpu BZIMAGE] [--add FILE[:GUEST_PATH]]...
"""

import argparse
import os
import shutil
import stat
import struct
import subprocess
import sys

TOOLS = [
    "bash", "cat", "cp", "date", "dd", "dmesg", "echo", "env", "grep", "head", "ln", "ls", "mkdir", "mount",
    "mv", "nproc", "od", "rm", "setsid", "sleep", "stty", "sync", "tail", "taskset", "timeout",
    "umount", "uname", "wc",
]

INIT = """#!/bin/bash
mount -t proc proc /proc
mount -t sysfs sysfs /sys
# The kernel mounts devtmpfs itself when the root is a disk (CONFIG_DEVTMPFS_MOUNT).
grep -q " /dev " /proc/mounts || mount -t devtmpfs devtmpfs /dev
export PATH=/usr/bin HOME=/root TERM=linux

# Waits until the console has sent all that was written to it: stty setting the terminal
# to what it is asks with TCSADRAIN. Linux throws away what a serial port hasn't sent yet when
# the session on it ends (a hangup), or when the guest resets.
drain() {
    stty "$(stty -g)" 2>/dev/null
}

# Resets the guest, after writing what's cached to the root disk if there is one.
restart() {
    sync
    mount -o remount,ro / 2>/dev/null
    drain
    echo b > /proc/sysrq-trigger
}

if grep -qw hyperlens.test /proc/cmdline; then
    echo "hyperlens-test: init ran on $(uname -r), console $(cat /sys/class/tty/console/active)"
    restart
fi

if [ -f /etc/modules ]; then
    while read -r module; do
        insmod "/usr/lib/modules/$module" || echo "hyperlens: couldn't load $module"
    done </etc/modules
fi

hex=
tty=/dev/ttyS0
screen=
keymap=
net=
read -r -a cmdline </proc/cmdline
for arg in "${cmdline[@]}"; do
    case $arg in
        hyperlens.run=*) hex=${arg#hyperlens.run=} ;;
        hyperlens.net=*) net=${arg#hyperlens.net=} ;;
        hyperlens.keymap=*) keymap=${arg#hyperlens.keymap=} ;;
        console=*) tty=/dev/${arg#console=}; tty=${tty%%,*} ;;
    esac
    [ "$arg" = console=tty0 ] && screen=1
done
if command -v ip >/dev/null; then
    ip link set lo up
fi
if [ -n "$net" ]; then
    IFS=, read -r addr gateway dns <<<"$net"
    if ip link set eth0 up && ip addr add "$addr" dev eth0 && ip route add default via "$gateway"
    then
        echo "nameserver $dns" >/etc/resolv.conf
    else
        echo "hyperlens: couldn't set up eth0 as $net"
    fi
fi
if [ -n "$hex" ]; then
    esc=
    for ((i = 0; i < ${#hex}; i += 2)); do esc+="\\x${hex:i:2}"; done
    printf -v cmd '%b' "$esc"
    # The command's bash leads a session; when it ends, the hangup would throw away the end
    # of its output if the port is still sending it, so it waits for that first.
    setsid -c bash -lc "trap 'stty \\"\\$(stty -g)\\" 2>/dev/null' EXIT; $cmd" <"$tty" >"$tty" 2>&1
    echo "hyperlens: the command exited with status $?"
    restart
fi

echo "hyperlens: guest shell. Exit it to reboot the guest."
# With a screen (and its keyboard), a second shell there, started again when it exits.
if [ -n "$screen" ] && [ -e /dev/tty1 ]; then
    if [ -n "$keymap" ] && ! loadkeys -q -C /dev/tty1 "$keymap"; then
        echo "hyperlens: couldn't load the keymap $keymap; the screen's keyboard is US"
    fi
    (while :; do setsid -c bash -l </dev/tty1 >/dev/tty1 2>&1; done) &
fi
# setsid -c makes the console bash's controlling terminal, so job control and Ctrl-C work.
setsid -c bash -l <"$tty" >"$tty" 2>&1
restart
"""

PROFILE = 'PS1="[guest \\w]# "\n'


def int3_program():
    """A static x86-64 ELF that executes int3, then exits 0 if it survives. Under Linux it dies
    of SIGTRAP (status 133), which tests that a debugger passes the guest's own #BP back in."""
    base = 0x400000
    code = bytes([
        0xcc,                          # int3
        0xb8, 0x3c, 0x00, 0x00, 0x00,  # mov eax, 60 (exit)
        0x31, 0xff,                    # xor edi, edi
        0x0f, 0x05,                    # syscall
    ])
    ehdr_size, phdr_size = 64, 56
    entry = base + ehdr_size + phdr_size
    size = ehdr_size + phdr_size + len(code)
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)  # 64-bit, little-endian, version 1
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 0x3E, 1, entry, ehdr_size, 0, 0,
                       ehdr_size, phdr_size, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000)  # PT_LOAD, R+X
    return ehdr + phdr + code


AVX_BUFFER = 0x401000


def avx_store_program():
    """A static x86-64 ELF that faults in a buffer at AVX_BUFFER, calls getpid, then stores
    all-ones with an AVX `vmovdqu` (32 bytes) and an SSE `movdqu` (16 bytes) into the buffer,
    and exits with status 255 if both stores landed. A debugger watching the buffer from the
    getpid call on has to handle vector stores."""
    base = 0x400000
    code = bytes([
        0xbf, 0x00, 0x10, 0x40, 0x00,        # mov edi, AVX_BUFFER
        0xc6, 0x07, 0x00,                    # mov byte [rdi], 0 (gives the buffer a page)
        0xb8, 0x27, 0x00, 0x00, 0x00,        # mov eax, 39 (getpid)
        0x0f, 0x05,                          # syscall
        0xc5, 0xfd, 0x74, 0xc0,              # vpcmpeqb ymm0, ymm0, ymm0
        0xc5, 0xfe, 0x7f, 0x07,              # vmovdqu [rdi], ymm0
        0xf3, 0x0f, 0x7f, 0x47, 0x20,        # movdqu [rdi + 32], xmm0
        0x8a, 0x07,                          # mov al, [rdi]
        0x22, 0x47, 0x2f,                    # and al, [rdi + 47]
        0x0f, 0xb6, 0xf8,                    # movzx edi, al
        0xb8, 0x3c, 0x00, 0x00, 0x00,        # mov eax, 60 (exit)
        0x0f, 0x05,                          # syscall
    ])
    ehdr_size, phdr_size = 64, 56
    entry = base + ehdr_size + phdr_size
    size = ehdr_size + phdr_size + len(code)
    assert base + size <= AVX_BUFFER
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 0x3E, 1, entry, ehdr_size, 0, 0,
                       ehdr_size, phdr_size, 1, 0, 0, 0)
    # PT_LOAD, R+W+X; the buffer is the zero-filled page after the code.
    memsz = AVX_BUFFER + 0x1000 - base
    phdr = struct.pack("<IIQQQQQQ", 1, 7, 0, base, base, size, memsz, 0x1000)
    return ehdr + phdr + code

MOVE_BUFFER = 0x401000


def move_store_program():
    """A static x86-64 ELF whose buffer at MOVE_BUFFER moves to other pages while it writes it.
    It faults the buffer in and calls getpid, then forks; the child sleeps for 0.2 s, so the
    parent's write to byte 1 copies the page it still shares with the child. The parent then
    drops the page with madvise(MADV_DONTNEED) and writes byte 2 on a fresh one. The child
    wakes and writes byte 3 on the page the parent had, and exits; the parent waits for it and
    exits with status byte 2 | byte 1 << 4, which is 2 if both writes landed where they should.
    A debugger watching the buffer from the getpid call on has to follow it to stop for the
    parent's writes, and not for the child's."""
    base = 0x400000
    code = bytes([
        0xbf, 0x00, 0x10, 0x40, 0x00,        # mov edi, MOVE_BUFFER
        0xc6, 0x07, 0x00,                    # mov byte [rdi], 0 (gives the buffer a page)
        0xb8, 0x27, 0x00, 0x00, 0x00,        # mov eax, 39 (getpid)
        0x0f, 0x05,                          # syscall
        0xb8, 0x39, 0x00, 0x00, 0x00,        # mov eax, 57 (fork)
        0x0f, 0x05,                          # syscall
        0x85, 0xc0,                          # test eax, eax
        0x74, 0x4f,                          # jz child
        0xbf, 0x00, 0x10, 0x40, 0x00,        # mov edi, MOVE_BUFFER
        0xc6, 0x47, 0x01, 0x01,              # mov byte [rdi + 1], 1 (copy-on-write)
        0xb8, 0x1c, 0x00, 0x00, 0x00,        # mov eax, 28 (madvise)
        0xbe, 0x00, 0x10, 0x00, 0x00,        # mov esi, 0x1000
        0xba, 0x04, 0x00, 0x00, 0x00,        # mov edx, 4 (MADV_DONTNEED)
        0x0f, 0x05,                          # syscall
        0xbf, 0x00, 0x10, 0x40, 0x00,        # mov edi, MOVE_BUFFER
        0xc6, 0x47, 0x02, 0x02,              # mov byte [rdi + 2], 2 (a fresh page)
        0xb8, 0x3d, 0x00, 0x00, 0x00,        # mov eax, 61 (wait4)
        0xbf, 0xff, 0xff, 0xff, 0xff,        # mov edi, -1
        0x31, 0xf6,                          # xor esi, esi
        0x31, 0xd2,                          # xor edx, edx
        0x45, 0x31, 0xd2,                    # xor r10d, r10d
        0x0f, 0x05,                          # syscall
        0xbe, 0x00, 0x10, 0x40, 0x00,        # mov esi, MOVE_BUFFER
        0x0f, 0xb6, 0x7e, 0x02,              # movzx edi, byte [rsi + 2]
        0x0f, 0xb6, 0x46, 0x01,              # movzx eax, byte [rsi + 1]
        0xc1, 0xe0, 0x04,                    # shl eax, 4
        0x09, 0xc7,                          # or edi, eax
        0xb8, 0x3c, 0x00, 0x00, 0x00,        # mov eax, 60 (exit)
        0x0f, 0x05,                          # syscall
        # child:
        0x48, 0x8d, 0x3d, 0x1b, 0x00, 0x00, 0x00,  # lea rdi, [rip + delay]
        0x31, 0xf6,                          # xor esi, esi
        0xb8, 0x23, 0x00, 0x00, 0x00,        # mov eax, 35 (nanosleep)
        0x0f, 0x05,                          # syscall
        0xbf, 0x00, 0x10, 0x40, 0x00,        # mov edi, MOVE_BUFFER
        0xc6, 0x47, 0x03, 0x03,              # mov byte [rdi + 3], 3 (the child's write)
        0x31, 0xff,                          # xor edi, edi
        0xb8, 0x3c, 0x00, 0x00, 0x00,        # mov eax, 60 (exit)
        0x0f, 0x05,                          # syscall
    ]) + struct.pack("<qq", 0, 200_000_000)  # delay: 0.2 s
    ehdr_size, phdr_size = 64, 56
    entry = base + ehdr_size + phdr_size
    size = ehdr_size + phdr_size + len(code)
    assert base + size <= MOVE_BUFFER
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 0x3E, 1, entry, ehdr_size, 0, 0,
                       ehdr_size, phdr_size, 1, 0, 0, 0)
    # PT_LOAD, R+W+X; the buffer is the zero-filled page after the code.
    memsz = MOVE_BUFFER + 0x1000 - base
    phdr = struct.pack("<IIQQQQQQ", 1, 7, 0, base, base, size, memsz, 0x1000)
    return ehdr + phdr + code


LOCK_BUFFER = 0x401000
LOCK_ROUNDS = 50000


def lock_elf(code, pages=1):
    """A static x86-64 ELF running `code`, with `pages` zero-filled pages at LOCK_BUFFER after
    it."""
    base = 0x400000
    ehdr_size, phdr_size = 64, 56
    entry = base + ehdr_size + phdr_size
    size = ehdr_size + phdr_size + len(code)
    assert base + size <= LOCK_BUFFER
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 0x3E, 1, entry, ehdr_size, 0, 0,
                       ehdr_size, phdr_size, 1, 0, 0, 0)
    # PT_LOAD, R+W+X; the buffer is the zero-filled pages after the code.
    memsz = LOCK_BUFFER + pages * 0x1000 - base
    phdr = struct.pack("<IIQQQQQQ", 1, 7, 0, base, base, size, memsz, 0x1000)
    return ehdr + phdr + code


def lock_count_program():
    """A static x86-64 ELF that counts with locked instructions in two processes at once. It
    faults in a buffer at LOCK_BUFFER and calls getpid, then clone(CLONE_VM | SIGCHLD) makes a
    second process sharing its memory. Each one adds 1 LOCK_ROUNDS times to the dword at the
    buffer's start with a `lock cmpxchg` loop, and to the next dword with `lock inc`. The child
    exits 0; the parent waits for it and exits with bit 0 set if the first count isn't twice
    LOCK_ROUNDS, bit 1 if the second isn't. A debugger watching other bytes of the page from
    the getpid call on gets every write to it, and has to keep the locked ones atomic."""
    total = struct.pack("<I", 2 * LOCK_ROUNDS)
    code = b"".join([
        b"\xbf" + struct.pack("<I", LOCK_BUFFER),      # mov edi, LOCK_BUFFER
        b"\xc6\x07\x00",                               # mov byte [rdi], 0 (gives it a page)
        b"\xb8\x27\x00\x00\x00",                       # mov eax, 39 (getpid)
        b"\x0f\x05",                                   # syscall
        b"\xb8\x38\x00\x00\x00",                       # mov eax, 56 (clone)
        b"\xbf\x11\x01\x00\x00",                       # mov edi, CLONE_VM | SIGCHLD
        b"\xbe" + struct.pack("<I", LOCK_BUFFER + 0x1000),  # mov esi, the page's end (stack)
        b"\x31\xd2",                                   # xor edx, edx
        b"\x45\x31\xd2",                               # xor r10d, r10d
        b"\x45\x31\xc0",                               # xor r8d, r8d
        b"\x0f\x05",                                   # syscall
        b"\x89\xc3",                                   # mov ebx, eax (0 in the child)
        b"\xbf" + struct.pack("<I", LOCK_BUFFER),      # mov edi, LOCK_BUFFER
        b"\xb9" + struct.pack("<I", LOCK_ROUNDS),      # mov ecx, LOCK_ROUNDS
        # round:
        b"\x8b\x07",                                   # mov eax, [rdi]
        # retry:
        b"\x8d\x50\x01",                               # lea edx, [rax + 1]
        b"\xf0\x0f\xb1\x17",                           # lock cmpxchg [rdi], edx
        b"\x75\xf7",                                   # jnz retry
        b"\xf0\xff\x47\x04",                           # lock inc dword [rdi + 4]
        b"\xff\xc9",                                   # dec ecx
        b"\x75\xed",                                   # jnz round
        b"\x85\xdb",                                   # test ebx, ebx
        b"\x74\x3b",                                   # jz child
        b"\xb8\x3d\x00\x00\x00",                       # mov eax, 61 (wait4)
        b"\xbf\xff\xff\xff\xff",                       # mov edi, -1
        b"\x31\xf6",                                   # xor esi, esi
        b"\x31\xd2",                                   # xor edx, edx
        b"\x45\x31\xd2",                               # xor r10d, r10d
        b"\x0f\x05",                                   # syscall
        b"\xbe" + struct.pack("<I", LOCK_BUFFER),      # mov esi, LOCK_BUFFER
        b"\x31\xff",                                   # xor edi, edi
        b"\x31\xc0",                                   # xor eax, eax
        b"\x81\x3e" + total,                           # cmp dword [rsi], 2 * LOCK_ROUNDS
        b"\x40\x0f\x95\xc7",                           # setne dil
        b"\x81\x7e\x04" + total,                       # cmp dword [rsi + 4], 2 * LOCK_ROUNDS
        b"\x0f\x95\xc0",                               # setne al
        b"\x01\xc0",                                   # add eax, eax
        b"\x09\xc7",                                   # or edi, eax
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
        # child:
        b"\x31\xff",                                   # xor edi, edi
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
    ])
    return lock_elf(code)


def lock_wide_program():
    """lock_count_program's counting with `lock cmpxchg16b`, which KVM can't emulate: two
    processes sharing the buffer at LOCK_BUFFER each add 1 to its first qword and 2 to its second
    LOCK_ROUNDS times, both halves in one locked write. The parent exits with bit 0 set if the
    first qword isn't twice LOCK_ROUNDS, bit 1 if the second isn't four times that. A debugger
    watching other bytes of the page from the getpid call on has to do those writes itself."""
    code = b"".join([
        b"\xbf" + struct.pack("<I", LOCK_BUFFER),      # mov edi, LOCK_BUFFER
        b"\xc6\x07\x00",                               # mov byte [rdi], 0 (gives it a page)
        b"\xb8\x27\x00\x00\x00",                       # mov eax, 39 (getpid)
        b"\x0f\x05",                                   # syscall
        b"\xb8\x38\x00\x00\x00",                       # mov eax, 56 (clone)
        b"\xbf\x11\x01\x00\x00",                       # mov edi, CLONE_VM | SIGCHLD
        b"\xbe" + struct.pack("<I", LOCK_BUFFER + 0x1000),  # mov esi, the page's end (stack)
        b"\x31\xd2",                                   # xor edx, edx
        b"\x45\x31\xd2",                               # xor r10d, r10d
        b"\x45\x31\xc0",                               # xor r8d, r8d
        b"\x0f\x05",                                   # syscall
        b"\x41\x89\xc4",                               # mov r12d, eax (0 in the child)
        b"\xbf" + struct.pack("<I", LOCK_BUFFER),      # mov edi, LOCK_BUFFER
        b"\x41\xb9" + struct.pack("<I", LOCK_ROUNDS),  # mov r9d, LOCK_ROUNDS
        # round:
        b"\x48\x8b\x07",                               # mov rax, [rdi]
        b"\x48\x8b\x57\x08",                           # mov rdx, [rdi + 8]
        # retry:
        b"\x48\x8d\x58\x01",                           # lea rbx, [rax + 1]
        b"\x48\x8d\x4a\x02",                           # lea rcx, [rdx + 2]
        b"\xf0\x48\x0f\xc7\x0f",                       # lock cmpxchg16b [rdi]
        b"\x75\xf1",                                   # jnz retry
        b"\x41\xff\xc9",                               # dec r9d
        b"\x75\xe5",                                   # jnz round
        b"\x45\x85\xe4",                               # test r12d, r12d
        b"\x74\x3d",                                   # jz child
        b"\xb8\x3d\x00\x00\x00",                       # mov eax, 61 (wait4)
        b"\xbf\xff\xff\xff\xff",                       # mov edi, -1
        b"\x31\xf6",                                   # xor esi, esi
        b"\x31\xd2",                                   # xor edx, edx
        b"\x45\x31\xd2",                               # xor r10d, r10d
        b"\x0f\x05",                                   # syscall
        b"\xbe" + struct.pack("<I", LOCK_BUFFER),      # mov esi, LOCK_BUFFER
        b"\x31\xff",                                   # xor edi, edi
        b"\x31\xc0",                                   # xor eax, eax
        b"\x48\x81\x3e" + struct.pack("<I", 2 * LOCK_ROUNDS),  # cmp qword [rsi], 2 * ROUNDS
        b"\x40\x0f\x95\xc7",                           # setne dil
        b"\x48\x81\x7e\x08" + struct.pack("<I", 4 * LOCK_ROUNDS),  # cmp qword [rsi + 8], ..
        b"\x0f\x95\xc0",                               # setne al
        b"\x01\xc0",                                   # add eax, eax
        b"\x09\xc7",                                   # or edi, eax
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
        # child:
        b"\x31\xff",                                   # xor edi, edi
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
    ])
    return lock_elf(code)


LOCK_SPLIT_FIRST = LOCK_BUFFER + 0xffe
LOCK_SPLIT_SECOND = LOCK_BUFFER + 0x1ffd


def lock_split_program():
    """lock_count_program's counting on operands that cross a page boundary, which KVM writes a
    page at a time: two processes sharing the three pages at LOCK_BUFFER each add 1 LOCK_ROUNDS
    times to the dword at LOCK_SPLIT_FIRST, 2 bytes on the first page and 2 on the second, with
    a `lock cmpxchg` loop, and to the qword at LOCK_SPLIT_SECOND, 3 bytes on the second page and
    5 on the third, with `lock inc`. The parent exits with bit 0 set if the dword isn't twice
    LOCK_ROUNDS, bit 1 if the qword isn't. A debugger watching other bytes of each page from the
    getpid call on has to keep both halves of each write one atomic write, from the first one
    on, even watching only the second page."""
    total = struct.pack("<I", 2 * LOCK_ROUNDS)
    first, second = struct.pack("<I", LOCK_SPLIT_FIRST), struct.pack("<I", LOCK_SPLIT_SECOND)
    code = b"".join([
        b"\xbf" + struct.pack("<I", LOCK_BUFFER),      # mov edi, LOCK_BUFFER
        b"\xc6\x07\x00",                               # mov byte [rdi], 0 (gives it pages)
        b"\xc6\x87\x00\x10\x00\x00\x00",               # mov byte [rdi + 0x1000], 0
        b"\xc6\x87\x00\x20\x00\x00\x00",               # mov byte [rdi + 0x2000], 0
        b"\xb8\x27\x00\x00\x00",                       # mov eax, 39 (getpid)
        b"\x0f\x05",                                   # syscall
        b"\xb8\x38\x00\x00\x00",                       # mov eax, 56 (clone)
        b"\xbf\x11\x01\x00\x00",                       # mov edi, CLONE_VM | SIGCHLD
        b"\xbe" + struct.pack("<I", LOCK_BUFFER + 0x3000),  # mov esi, the pages' end (stack)
        b"\x31\xd2",                                   # xor edx, edx
        b"\x45\x31\xd2",                               # xor r10d, r10d
        b"\x45\x31\xc0",                               # xor r8d, r8d
        b"\x0f\x05",                                   # syscall
        b"\x89\xc3",                                   # mov ebx, eax (0 in the child)
        b"\xbf" + first,                               # mov edi, LOCK_SPLIT_FIRST
        b"\xbe" + second,                              # mov esi, LOCK_SPLIT_SECOND
        b"\xb9" + struct.pack("<I", LOCK_ROUNDS),      # mov ecx, LOCK_ROUNDS
        # round:
        b"\x8b\x07",                                   # mov eax, [rdi]
        # retry:
        b"\x8d\x50\x01",                               # lea edx, [rax + 1]
        b"\xf0\x0f\xb1\x17",                           # lock cmpxchg [rdi], edx
        b"\x75\xf7",                                   # jnz retry
        b"\xf0\x48\xff\x06",                           # lock inc qword [rsi]
        b"\xff\xc9",                                   # dec ecx
        b"\x75\xed",                                   # jnz round
        b"\x85\xdb",                                   # test ebx, ebx
        b"\x74\x40",                                   # jz child
        b"\xb8\x3d\x00\x00\x00",                       # mov eax, 61 (wait4)
        b"\xbf\xff\xff\xff\xff",                       # mov edi, -1
        b"\x31\xf6",                                   # xor esi, esi
        b"\x31\xd2",                                   # xor edx, edx
        b"\x45\x31\xd2",                               # xor r10d, r10d
        b"\x0f\x05",                                   # syscall
        b"\x31\xff",                                   # xor edi, edi
        b"\x31\xc0",                                   # xor eax, eax
        b"\xbe" + first,                               # mov esi, LOCK_SPLIT_FIRST
        b"\x81\x3e" + total,                           # cmp dword [rsi], 2 * LOCK_ROUNDS
        b"\x40\x0f\x95\xc7",                           # setne dil
        b"\xbe" + second,                              # mov esi, LOCK_SPLIT_SECOND
        b"\x48\x81\x3e" + total,                       # cmp qword [rsi], 2 * LOCK_ROUNDS
        b"\x0f\x95\xc0",                               # setne al
        b"\x01\xc0",                                   # add eax, eax
        b"\x09\xc7",                                   # or edi, eax
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
        # child:
        b"\x31\xff",                                   # xor edi, edi
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
    ])
    return lock_elf(code, pages=3)


def lock_16_program():
    """lock_count_program's counting in 16-bit code: two processes sharing the buffer at
    LOCK_BUFFER put a 16-bit code segment over the ELF and a data segment over the buffer into
    their LDT with modify_ldt, and each far-returns into the code segment to count there,
    LOCK_ROUNDS times, with 16-bit and 32-bit operands and addresses: `lock cmpxchg` of the
    dword at the buffer's start through [si], `lock inc` of the word at 4 through [si + 4], of
    the dword at 8 through [edi + 8], and `lock xadd` of 1 to the word at 12 through
    ds:[bp + di + 12]. It far-jumps back to 64-bit code after. The parent exits with bit 0 set
    if the dword at 0 isn't twice LOCK_ROUNDS, bit 1 if the word at 4 isn't that modulo 64 Ki,
    bit 2 for the dword at 8, bit 3 for the word at 12, and 16 if modify_ldt failed. A debugger
    watching other bytes of the page from the getpid call on has to keep them atomic too."""
    base, entry = 0x400000, 0x400078  # lock_elf's: the code segment's base, the code's start
    rounds = struct.pack("<I", LOCK_ROUNDS)
    total, total16 = struct.pack("<I", 2 * LOCK_ROUNDS), struct.pack("<H", 2 * LOCK_ROUNDS & 0xffff)

    def setup(descs, code16):
        return b"".join([
            b"\xbf" + struct.pack("<I", LOCK_BUFFER),  # mov edi, LOCK_BUFFER
            b"\xc6\x07\x00",                           # mov byte [rdi], 0 (gives it a page)
            b"\xbe" + struct.pack("<I", descs),        # mov esi, the code segment's user_desc
            b"\xb8\x9a\x00\x00\x00",                   # mov eax, 154 (modify_ldt)
            b"\xbf\x11\x00\x00\x00",                   # mov edi, 0x11 (write an entry)
            b"\xba\x10\x00\x00\x00",                   # mov edx, 16 (sizeof user_desc)
            b"\x0f\x05",                               # syscall
            b"\x85\xc0",                               # test eax, eax
            b"\x75\x45",                               # jnz fail
            b"\xbe" + struct.pack("<I", descs + 16),   # mov esi, the data segment's user_desc
            b"\xb8\x9a\x00\x00\x00",                   # mov eax, 154 (modify_ldt)
            b"\xbf\x11\x00\x00\x00",                   # mov edi, 0x11
            b"\xba\x10\x00\x00\x00",                   # mov edx, 16
            b"\x0f\x05",                               # syscall
            b"\x85\xc0",                               # test eax, eax
            b"\x75\x2b",                               # jnz fail
            b"\xb8\x27\x00\x00\x00",                   # mov eax, 39 (getpid)
            b"\x0f\x05",                               # syscall
            b"\xb8\x38\x00\x00\x00",                   # mov eax, 56 (clone)
            b"\xbf\x11\x01\x00\x00",                   # mov edi, CLONE_VM | SIGCHLD
            b"\xbe" + struct.pack("<I", LOCK_BUFFER + 0x1000),  # mov esi, the page's end (stack)
            b"\x31\xd2",                               # xor edx, edx
            b"\x45\x31\xd2",                           # xor r10d, r10d
            b"\x45\x31\xc0",                           # xor r8d, r8d
            b"\x0f\x05",                               # syscall
            b"\x89\xc3",                               # mov ebx, eax (0 in the child)
            b"\x6a\x07",                               # push 7 (LDT entry 0, ring 3)
            b"\x68" + struct.pack("<I", code16 - base),  # push the 16-bit code's IP
            b"\x48\xcb",                               # retfq
            # fail:
            b"\xbf\x10\x00\x00\x00",                   # mov edi, 16
            b"\xb8\x3c\x00\x00\x00",                   # mov eax, 60 (exit)
            b"\x0f\x05",                               # syscall
        ])

    # struct user_desc: entry_number, base_addr, limit, flags (bit 0 seg_32bit, bits 1-2
    # contents, 2 for code, bit 6 useable). 16-bit, byte-granular, readable code and writable data.
    descs = (struct.pack("<IIII", 0, base, 0xffff, 0x44)
             + struct.pack("<IIII", 1, LOCK_BUFFER, 0xfff, 0x40))

    def code16(back):
        return b"".join([
            b"\xb8\x0f\x00",                           # mov ax, 0xf (LDT entry 1, ring 3)
            b"\x8e\xd8",                               # mov ds, ax
            b"\x31\xf6",                               # xor si, si
            b"\x31\xed",                               # xor bp, bp
            b"\x66\x31\xff",                           # xor edi, edi
            b"\x66\xb9" + rounds,                      # mov ecx, LOCK_ROUNDS
            # round:
            b"\x66\x8b\x04",                           # mov eax, [si]
            # retry:
            b"\x66\x89\xc2",                           # mov edx, eax
            b"\x66\x42",                               # inc edx
            b"\x66\xf0\x0f\xb1\x14",                   # lock cmpxchg [si], edx
            b"\x75\xf4",                               # jnz retry
            b"\xf0\xff\x44\x04",                       # lock inc word [si + 4]
            b"\x67\x66\xf0\xff\x47\x08",               # lock inc dword [edi + 8]
            b"\xba\x01\x00",                           # mov dx, 1
            b"\x3e\xf0\x0f\xc1\x53\x0c",               # lock xadd ds:[bp + di + 12], dx
            b"\x66\x49",                               # dec ecx
            b"\x75\xda",                               # jnz round
            b"\x66\xea" + struct.pack("<IH", back, 0x33),  # jmp 0x33:back (__USER_CS)
        ])

    back = b"".join([
        b"\x85\xdb",                                   # test ebx, ebx
        b"\x74\x59",                                   # jz child
        b"\xb8\x3d\x00\x00\x00",                       # mov eax, 61 (wait4)
        b"\xbf\xff\xff\xff\xff",                       # mov edi, -1
        b"\x31\xf6",                                   # xor esi, esi
        b"\x31\xd2",                                   # xor edx, edx
        b"\x45\x31\xd2",                               # xor r10d, r10d
        b"\x0f\x05",                                   # syscall
        b"\xbe" + struct.pack("<I", LOCK_BUFFER),      # mov esi, LOCK_BUFFER
        b"\x31\xff",                                   # xor edi, edi
        b"\x81\x3e" + total,                           # cmp dword [rsi], 2 * LOCK_ROUNDS
        b"\x40\x0f\x95\xc7",                           # setne dil
        b"\x66\x81\x7e\x04" + total16,                 # cmp word [rsi + 4], that modulo 64 Ki
        b"\x0f\x95\xc0",                               # setne al
        b"\xd1\xe0",                                   # shl eax, 1
        b"\x09\xc7",                                   # or edi, eax
        b"\x31\xc0",                                   # xor eax, eax
        b"\x81\x7e\x08" + total,                       # cmp dword [rsi + 8], 2 * LOCK_ROUNDS
        b"\x0f\x95\xc0",                               # setne al
        b"\xc1\xe0\x02",                               # shl eax, 2
        b"\x09\xc7",                                   # or edi, eax
        b"\x31\xc0",                                   # xor eax, eax
        b"\x66\x81\x7e\x0c" + total16,                 # cmp word [rsi + 12], that modulo 64 Ki
        b"\x0f\x95\xc0",                               # setne al
        b"\xc1\xe0\x03",                               # shl eax, 3
        b"\x09\xc7",                                   # or edi, eax
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
        # child:
        b"\x31\xff",                                   # xor edi, edi
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
    ])
    at_descs = entry + len(setup(base, base))
    at_code16 = at_descs + len(descs)
    at_back = at_code16 + len(code16(base))
    return lock_elf(setup(at_descs, at_code16) + descs + code16(at_back) + back)


LOCK_STEP = 0x9E3779B9


def lock_carry_program():
    """lock_count_program's counting with carries: two processes sharing the buffer at
    LOCK_BUFFER each add LOCK_STEP LOCK_ROUNDS times to its first qword, as `lock add` to the low
    dword and `lock adc` of 0 to the high one, and subtract it from the second qword the same way
    with `lock sub` and `lock sbb`. Each locked instruction being atomic is enough for the sums
    to come out right, the carry going in with the next one. The parent exits with bit 0 set if
    the first qword isn't twice LOCK_ROUNDS times LOCK_STEP, bit 1 if the second isn't minus
    that. A debugger watching other bytes of the page from the getpid call on has to keep the
    adc and sbb atomic too, with the carries they read."""
    step = struct.pack("<I", LOCK_STEP)
    total = 2 * LOCK_ROUNDS * LOCK_STEP
    code = b"".join([
        b"\xbf" + struct.pack("<I", LOCK_BUFFER),      # mov edi, LOCK_BUFFER
        b"\xc6\x07\x00",                               # mov byte [rdi], 0 (gives it a page)
        b"\xb8\x27\x00\x00\x00",                       # mov eax, 39 (getpid)
        b"\x0f\x05",                                   # syscall
        b"\xb8\x38\x00\x00\x00",                       # mov eax, 56 (clone)
        b"\xbf\x11\x01\x00\x00",                       # mov edi, CLONE_VM | SIGCHLD
        b"\xbe" + struct.pack("<I", LOCK_BUFFER + 0x1000),  # mov esi, the page's end (stack)
        b"\x31\xd2",                                   # xor edx, edx
        b"\x45\x31\xd2",                               # xor r10d, r10d
        b"\x45\x31\xc0",                               # xor r8d, r8d
        b"\x0f\x05",                                   # syscall
        b"\x89\xc3",                                   # mov ebx, eax (0 in the child)
        b"\xbf" + struct.pack("<I", LOCK_BUFFER),      # mov edi, LOCK_BUFFER
        b"\xb9" + struct.pack("<I", LOCK_ROUNDS),      # mov ecx, LOCK_ROUNDS
        # round:
        b"\xf0\x81\x07" + step,                       # lock add dword [rdi], LOCK_STEP
        b"\xf0\x83\x57\x04\x00",                       # lock adc dword [rdi + 4], 0
        b"\xf0\x81\x6f\x08" + step,                   # lock sub dword [rdi + 8], LOCK_STEP
        b"\xf0\x83\x5f\x0c\x00",                       # lock sbb dword [rdi + 12], 0
        b"\xff\xc9",                                   # dec ecx
        b"\x75\xe3",                                   # jnz round
        b"\x85\xdb",                                   # test ebx, ebx
        b"\x74\x45",                                   # jz child
        b"\xb8\x3d\x00\x00\x00",                       # mov eax, 61 (wait4)
        b"\xbf\xff\xff\xff\xff",                       # mov edi, -1
        b"\x31\xf6",                                   # xor esi, esi
        b"\x31\xd2",                                   # xor edx, edx
        b"\x45\x31\xd2",                               # xor r10d, r10d
        b"\x0f\x05",                                   # syscall
        b"\xbe" + struct.pack("<I", LOCK_BUFFER),      # mov esi, LOCK_BUFFER
        b"\x31\xff",                                   # xor edi, edi
        b"\x48\xb8" + struct.pack("<Q", total),        # mov rax, the first qword's total
        b"\x48\x39\x06",                               # cmp [rsi], rax
        b"\x40\x0f\x95\xc7",                           # setne dil
        b"\x48\xf7\xd8",                               # neg rax
        b"\x48\x39\x46\x08",                           # cmp [rsi + 8], rax
        b"\xb8\x00\x00\x00\x00",                       # mov eax, 0 (keeps the flags)
        b"\x0f\x95\xc0",                               # setne al
        b"\x01\xc0",                                   # add eax, eax
        b"\x09\xc7",                                   # or edi, eax
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
        # child:
        b"\x31\xff",                                   # xor edi, edi
        b"\xb8\x3c\x00\x00\x00",                       # mov eax, 60 (exit)
        b"\x0f\x05",                                   # syscall
    ])
    return lock_elf(code)


def unix_msg_program():
    """A static x86-64 ELF that passes a message and a file descriptor over a socket pair:
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) gives it fds 3 and 4, then sendmsg(3, ...) sends
    "hello" with an SCM_RIGHTS message carrying fd 1, MSG_NOSIGNAL, and recvmsg(4, ...)
    receives both into a 16-byte buffer, which gives it fd 5. It exits 0."""
    base = 0x400000
    ehdr_size, phdr_size = 64, 56

    def mov(opcode, value):  # mov r32, imm32
        return opcode + struct.pack("<I", value)

    eax, edi, esi, edx, r10d = b"\xb8", b"\xbf", b"\xbe", b"\xba", b"\x41\xba"
    syscall = b"\x0f\x05"
    code_size = 0x54
    data = base + ehdr_size + phdr_size + code_size
    data += -data % 8
    sv, payload, iov, cmsg, msg = data, data + 8, data + 16, data + 32, data + 56
    rbuf, riov, rctl, rmsg = data + 112, data + 128, data + 144, data + 208
    end = data + 264
    code = b"".join([
        mov(eax, 53), mov(edi, 1), mov(esi, 2), mov(edx, 0), mov(r10d, sv), syscall,
        mov(eax, 46), mov(edi, 3), mov(esi, msg), mov(edx, 0x4000), syscall,  # sendmsg
        mov(eax, 47), mov(edi, 4), mov(esi, rmsg), mov(edx, 0), syscall,      # recvmsg
        mov(eax, 60), mov(edi, 0), syscall,                                   # exit(0)
    ])
    assert len(code) == code_size, hex(len(code))
    # struct msghdr: name, namelen, iov, iovlen, control, controllen, flags.
    msghdr = lambda iov, control, controllen: struct.pack("<QQQQQQQ", 0, 0, iov, 1, control,
                                                          controllen, 0)
    blob = b"".join([
        bytes(8),                                  # sv
        b"hello".ljust(8, b"\0"),                  # payload
        struct.pack("<QQ", payload, 5),            # iov
        struct.pack("<QiiiI", 20, 1, 1, 1, 0),     # cmsghdr: SOL_SOCKET, SCM_RIGHTS, fd 1
        msghdr(iov, cmsg, 24),                     # msg
        bytes(16),                                 # rbuf
        struct.pack("<QQ", rbuf, 16),              # riov
        bytes(64),                                 # rctl
        msghdr(riov, rctl, 64),                    # rmsg
    ])
    image = code.ljust(data - base - ehdr_size - phdr_size, b"\0") + blob
    size = ehdr_size + phdr_size + len(image)
    assert base + size == end, hex(base + size)
    entry = base + ehdr_size + phdr_size
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 0x3E, 1, entry, ehdr_size, 0, 0,
                       ehdr_size, phdr_size, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 7, 0, base, base, size, size, 0x1000)  # PT_LOAD, RWX
    return ehdr + phdr + image


def sys32_program():
    """A static i386 ELF that makes 32-bit system calls: openat(AT_FDCWD, "/proc/version", 0)
    and getpid with the arguments 0x11 to 0x66 through `int $0x80`, then getpid with 0x111 to
    0x666 and mmap2(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0x666)
    through the vDSO's `__kernel_vsyscall` (sysenter or 32-bit syscall), which passes the sixth
    argument on the stack. It exits 0, or 1 if the kernel gave it no vDSO."""
    base = 0x8048000
    ehdr_size, phdr_size = 52, 32
    entry = base + ehdr_size + phdr_size
    code_size = 0xac
    path = entry + code_size

    def mov(opcode, value):  # mov r32, imm32
        return bytes([opcode]) + struct.pack("<I", value & 0xffffffff)

    eax, ebx, ecx, edx, esi, edi, ebp = 0xb8, 0xbb, 0xb9, 0xba, 0xbe, 0xbf, 0xbd
    int80 = bytes([0xcd, 0x80])
    code = b"".join([
        mov(eax, 295), mov(ebx, -100), mov(ecx, path),  # openat(AT_FDCWD, path,
        bytes([0x31, 0xd2]), int80,                     #   xor edx, edx: O_RDONLY)
        mov(eax, 20), mov(ebx, 0x11), mov(ecx, 0x22), mov(edx, 0x33),  # getpid
        mov(esi, 0x44), mov(edi, 0x55), mov(ebp, 0x66), int80,
        bytes([0x8b, 0x04, 0x24]),        # mov eax, [esp]: argc
        bytes([0x8d, 0x74, 0x84, 0x08]),  # lea esi, [esp + eax*4 + 8]: envp
        bytes([0xad, 0x85, 0xc0, 0x75, 0xfb]),  # 1: lodsd; test eax, eax; jnz 1b (skip envp)
        bytes([0xad, 0x85, 0xc0, 0x74, 0x57]),  # 2: lodsd; test eax, eax; jz 4f (auxv type)
        bytes([0x83, 0xf8, 0x20]),        # cmp eax, 32 (AT_SYSINFO)
        bytes([0xad, 0x75, 0xf5]),        # lodsd (its value); jne 2b
        bytes([0x50]),                    # push eax: __kernel_vsyscall
        mov(eax, 20), mov(ebx, 0x111), mov(ecx, 0x222), mov(edx, 0x333),  # getpid
        mov(esi, 0x444), mov(edi, 0x555), mov(ebp, 0x666),
        bytes([0xff, 0x14, 0x24]),        # call [esp]
        mov(eax, 192), mov(ebx, 0), mov(ecx, 0x2000), mov(edx, 3),  # mmap2
        mov(esi, 0x22), mov(edi, -1), mov(ebp, 0x666),
        bytes([0xff, 0x14, 0x24]),        # call [esp]
        bytes([0x31, 0xdb, 0xeb, 0x05]),  # xor ebx, ebx; jmp 5f
        mov(ebx, 1),                      # 4: mov ebx, 1
        mov(eax, 1), int80,               # 5: exit(ebx)
    ])
    assert len(code) == code_size, hex(len(code))
    code += b"/proc/version\0"
    size = ehdr_size + phdr_size + len(code)
    ident = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)  # 32-bit, little-endian, version 1
    ehdr = struct.pack("<16sHHIIIIIHHHHHH", ident, 2, 3, 1, entry, ehdr_size, 0, 0,
                       ehdr_size, phdr_size, 1, 0, 0, 0)
    phdr = struct.pack("<IIIIIIII", 1, 0, base, base, size, size, 5, 0x1000)  # PT_LOAD, R+X
    return ehdr + phdr + code


# Arch keeps everything in /usr; the other paths are symlinks to it, both on the host and here.
SYMLINKS = {"bin": "usr/bin", "sbin": "usr/bin", "lib": "usr/lib", "lib64": "usr/lib",
            "usr/lib64": "lib", "usr/sbin": "bin"}
DIRS = ["dev", "proc", "sys", "root", "tmp", "etc", "usr", "usr/bin", "usr/lib"]

# Console keymaps, for loadkeys: the PC ones and the files they include. They're gzipped, and
# loadkeys loads zlib with dlopen, which ldd doesn't see.
KEYMAPS = "/usr/share/kbd/keymaps"
KEYMAP_DIRS = ["i386", "include"]
ZLIB = "libz.so.1"


class Cpio:
    def __init__(self, out):
        self.out = out
        self.ino = 1

    def _entry(self, name, mode, data=b"", rdev=(0, 0)):
        name_bytes = name.encode() + b"\0"
        fields = [self.ino, mode, 0, 0, 1, 0, len(data), 0, 0, rdev[0], rdev[1],
                  len(name_bytes), 0]
        self.ino += 1
        header = b"070701" + b"".join(b"%08x" % f for f in fields)
        self.out.write(header + name_bytes)
        self._pad(len(header) + len(name_bytes))
        self.out.write(data)
        self._pad(len(data))

    def _pad(self, n):
        self.out.write(b"\0" * (-n % 4))

    def dir(self, name):
        self._entry(name, stat.S_IFDIR | 0o755)

    def file(self, name, data, mode=0o755):
        self._entry(name, stat.S_IFREG | mode, data)

    def symlink(self, name, target):
        self._entry(name, stat.S_IFLNK | 0o777, target.encode())

    def chardev(self, name, major, minor):
        self._entry(name, stat.S_IFCHR | 0o600, rdev=(major, minor))

    def finish(self):
        self._entry("TRAILER!!!", 0)


def find_tool(name):
    for d in os.environ.get("PATH", "/usr/bin").split(":"):
        path = os.path.join(d, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    sys.exit(f"mkinitramfs: {name} not found on the host")


def shared_libraries(path):
    """Absolute paths of the libraries `path` loads, including the dynamic loader."""
    out = subprocess.run(["ldd", path], capture_output=True, text=True).stdout
    libs = []
    for line in out.splitlines():
        parts = line.split()
        if "=>" in parts and len(parts) >= 3 and parts[2].startswith("/"):
            libs.append(parts[2])
        elif parts and parts[0].startswith("/"):
            libs.append(parts[0])
    return libs


def guest_lib_path(host_path):
    """Where a library goes: the directory it really is in on the host, so 32-bit ones stay in
    usr/lib32. lib, lib64 and usr/lib64 link to usr/lib, here as on the host."""
    real_dir = os.path.realpath(os.path.dirname(host_path)).lstrip("/")
    return f"{real_dir}/{os.path.basename(host_path)}"


def parse_add(spec):
    """FILE[:GUEST_PATH] -> (host path, guest path without the leading slash)."""
    host, _, guest = spec.partition(":")
    if not os.path.exists(host) and "/" not in host:
        host = find_tool(host)
    if not os.path.isfile(host):
        sys.exit(f"mkinitramfs: --add {spec}: {host} is not a file")
    if not guest:
        where = "usr/bin" if os.access(host, os.X_OK) else "root"
        guest = f"{where}/{os.path.basename(host)}"
    return host, guest.lstrip("/")


def keymap_files():
    """(host path, guest path) of the PC keymaps, or nothing if the host has no loadkeys."""
    loadkeys = shutil.which("loadkeys")
    zlib = next((p for d in ("/usr/lib", "/usr/lib64", "/lib/x86_64-linux-gnu")
                 if os.path.exists(p := os.path.join(d, ZLIB))), None)
    if not loadkeys or not zlib or not os.path.isdir(KEYMAPS):
        return []
    files = [(loadkeys, "usr/bin/loadkeys"), (zlib, f"usr/lib/{ZLIB}")]
    for d in KEYMAP_DIRS:
        for root, _, names in os.walk(os.path.join(KEYMAPS, d)):
            for name in names:
                path = os.path.join(root, name)
                if os.path.isfile(path):
                    files.append((path, path.lstrip("/")))
    return files


def kernel_version(bzimage):
    """The version string in a bzImage's setup header (`kernel_version`, at 0x20e, points to it,
    0x200 bytes before where it is), up to the first space."""
    with open(bzimage, "rb") as f:
        data = f.read(0x10000)
    if data[0x202:0x206] != b"HdrS":
        sys.exit(f"mkinitramfs: {bzimage} is not a bzImage")
    at = struct.unpack_from("<H", data, 0x20e)[0] + 0x200
    return data[at:data.index(b"\0", at)].decode().split()[0]


def kernel_modules(bzimage, name, option):
    """(host path, module file name) of the module `name` and what it depends on, dependencies
    first; none if the kernel has it built in. `option` names the option asking, for errors."""
    version = kernel_version(bzimage)
    root = f"/lib/modules/{version}"
    if not os.path.isdir(root):
        sys.exit(f"mkinitramfs: {option}: no {root} for the kernel {bzimage}")
    with open(f"{root}/modules.builtin") as f:
        if any(os.path.basename(line.strip()) == f"{name}.ko" for line in f):
            return []
    deps = {}
    with open(f"{root}/modules.dep") as f:
        for line in f:
            module, _, needs = line.partition(":")
            deps[module] = needs.split()
    wanted = next((m for m in deps if os.path.basename(m).startswith(f"{name}.ko")), None)
    if wanted is None:
        sys.exit(f"mkinitramfs: {option}: {root} has no {name} module")
    order = []

    def visit(module):
        # modules.dep lists all of a module's dependencies, each before the ones it needs.
        for dep in reversed(deps.get(module, [])):
            visit(dep)
        if module not in order:
            order.append(module)

    visit(wanted)
    return [(f"{root}/{m}", os.path.basename(m)) for m in order]


def parents(path):
    """The directories above `path`, outermost first."""
    parts = path.split("/")[:-1]
    return ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]


def add_arguments(parser):
    """The options that pick the guest's files, shared with mkdisk.py."""
    parser.add_argument("--add", action="append", default=[], metavar="FILE[:GUEST_PATH]",
                        help="also copy FILE (a path or a program on PATH) and its libraries")
    parser.add_argument("--net", metavar="BZIMAGE",
                        help="add networking for hyperlens --net, for the kernel BZIMAGE")
    parser.add_argument("--dedicated-cpus", metavar="BZIMAGE",
                        help="add cpuidle-haltpoll for hyperlens --dedicated-cpus, for BZIMAGE")
    parser.add_argument("--mouse", metavar="BZIMAGE",
                        help="add psmouse for the mouse of hyperlens --display, for BZIMAGE")
    parser.add_argument("--gpu", metavar="BZIMAGE",
                        help="add virtio-gpu for hyperlens --gpu, for BZIMAGE")


def write_tree(out, add=(), net=None, dedicated_cpus=None, mouse=None, gpu=None):
    """Writes the guest's files through `out`, which has Cpio's methods but `finish`, as
    `--add`, `--net`, `--dedicated-cpus`, `--mouse` and `--gpu` say. Returns how many files it copied
    from the host."""
    files = {}
    tools = TOOLS[:]
    modules = []
    if net:
        modules += kernel_modules(net, "virtio_net", "--net")
        tools.append("ip")
    if dedicated_cpus:
        modules += kernel_modules(dedicated_cpus, "cpuidle-haltpoll", "--dedicated-cpus")
    if mouse:
        modules += kernel_modules(mouse, "psmouse", "--mouse")
    if gpu:
        modules += kernel_modules(gpu, "virtio-gpu", "--gpu")
    modules = list(dict.fromkeys(modules))  # Each once, first place kept.
    if modules:
        tools.append("insmod")
    programs = [(find_tool(t), f"usr/bin/{t}") for t in tools] + [parse_add(a) for a in add]
    for host, name in modules:
        files[f"usr/lib/modules/{name}"] = host
    for host, guest in programs:
        files[guest] = host
        for lib in shared_libraries(host):
            files[guest_lib_path(lib)] = lib
    for host, guest in keymap_files():
        files[guest] = host
        if guest.startswith("usr/bin/"):
            for lib in shared_libraries(host):
                files[guest_lib_path(lib)] = lib

    # The kernel doesn't create missing directories while unpacking.
    known = set(DIRS) | set(SYMLINKS)
    extra_dirs = sorted({d for name in files for d in parents(name)} - known)
    for d in DIRS + extra_dirs:
        out.dir(d)
    for link, target in SYMLINKS.items():
        out.symlink(link, target)
    out.chardev("dev/console", 5, 1)
    out.file("init", INIT.encode())
    # Where the kernel looks for init on a root disk: /sbin is usr/bin.
    out.symlink("usr/bin/init", "/init")
    out.file("etc/profile", PROFILE.encode(), 0o644)
    if modules:
        listing = "".join(f"{name}\n" for _, name in modules)
        out.file("etc/modules", listing.encode(), 0o644)
    out.file("usr/bin/int3", int3_program())
    out.file("usr/bin/avxstore", avx_store_program())
    out.file("usr/bin/movestore", move_store_program())
    out.file("usr/bin/lockcount", lock_count_program())
    out.file("usr/bin/lockwide", lock_wide_program())
    out.file("usr/bin/lockcarry", lock_carry_program())
    out.file("usr/bin/locksplit", lock_split_program())
    out.file("usr/bin/lock16", lock_16_program())
    out.file("usr/bin/sys32", sys32_program())
    out.file("usr/bin/unixmsg", unix_msg_program())
    for name, host_path in sorted(files.items()):
        with open(host_path, "rb") as f:  # Follows symlinks to the real file.
            out.file(name, f.read())
    return len(files)


def main():
    parser = argparse.ArgumentParser(
        description="Build a test initramfs from the host's bash and coreutils.")
    parser.add_argument("out", metavar="OUT.cpio")
    add_arguments(parser)
    args = parser.parse_args()
    with open(args.out, "wb") as out:
        cpio = Cpio(out)
        count = write_tree(cpio, args.add, args.net, args.dedicated_cpus, args.mouse, args.gpu)
        cpio.finish()
    print(f"{args.out}: {count} files, {os.path.getsize(args.out) >> 10} KiB")


if __name__ == "__main__":
    main()
