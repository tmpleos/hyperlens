#!/usr/bin/env python3
"""Set the player's health in a running fbDOOM (scripts/doom.sh --gdb PORT) from the host.

It runs `hyperlens monitor`, which has the hyperlens running Doom read and write the fbdoom
process's memory through its page tables, whichever process the vCPU is in; nothing runs in the
guest, and no gdb attaches. fbDOOM is static and not PIE, so `players` has the same address in
every run; the addresses and field offsets come from its debug information, through gdb on the
binary alone. Both healths are set: the player's map object's (`players[0].mo->health`) is the
real one, players[0]'s the copy the status bar shows, in three digits.

    scripts/doom-health.py [VALUE] [--gdb PORT]      # VALUE defaults to 1337, PORT to 1234
"""

import argparse
import os
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FBDOOM = os.path.join(ROOT, "target/doom/fbdoom/fbdoom/fbdoom")
HYPERLENS = os.path.join(ROOT, "target/release/hyperlens")


def symbols():
    """The addresses of players[0].health and players[0].mo, and the offset of mobj_t.health,
    from fbDOOM's debug information."""
    exprs = [
        "(unsigned long)&players[0].health",
        "(unsigned long)&players[0].mo",
        "(unsigned long)&((mobj_t*)0)->health",
    ]
    args = ["gdb", "-q", "-batch", "-nx", FBDOOM] + [a for e in exprs for a in ("-ex", f"print {e}")]
    out = subprocess.run(args, capture_output=True, text=True, check=True).stdout
    values = [int(line.split("=")[1]) for line in out.splitlines() if line.startswith("$")]
    if len(values) != len(exprs):
        sys.exit(f"doom-health: couldn't read fbDOOM's symbols from {FBDOOM}:\n{out}")
    return values


def monitor(port, *command):
    """The output of one monitor command on the hyperlens with --gdb PORT."""
    result = subprocess.run([HYPERLENS, "monitor", str(port), *command],
                            capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"doom-health: {(result.stdout + result.stderr).strip()}")
    return result.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description="Set the player's health in a running fbDOOM.")
    parser.add_argument("value", nargs="?", type=int, default=1337)
    parser.add_argument("--gdb", type=int, default=1234, metavar="PORT",
                        help="the --gdb port of the hyperlens running Doom (default 1234)")
    opts = parser.parse_args()

    health, mo_field, mo_health = symbols()

    def read(addr, fmt):
        data = bytes.fromhex(monitor(opts.gdb, "read", "fbdoom", hex(addr),
                                     str(struct.calcsize(fmt))))
        return struct.unpack(fmt, data)[0]

    mo = read(mo_field, "<Q")
    if mo == 0:
        sys.exit("doom-health: the player has no map object; is a level running?")
    old = read(mo + mo_health, "<i")
    value = struct.pack("<i", opts.value).hex()
    for addr in (mo + mo_health, health):
        monitor(opts.gdb, "write", "fbdoom", hex(addr), value)
    print(f"health {old} -> {opts.value}")


if __name__ == "__main__":
    main()
