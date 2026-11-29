# Drawing over the screen from the host

[← hyperlens](../README.md)

`--lens PATH` opens a Unix socket (mode 0600) on which a program on the host reads and writes a
guest process's memory while the guest runs, draws over the guest's screen in the window, and
sees which mouse buttons are held there; `hyperlens browse` reads the kernel's data structures
and watches their fields through it too (see [Browsing the kernel](debugging.md#browsing-the-kernel)). `scripts/lens.py` is a Python client:

```python
from lens import Lens, box, line, text, BUTTON_FORWARD

with Lens("/tmp/lens") as lens:
    lens.process("linux_64_client")           # by name or PID, as for monitor read
    (value,) = lens.unpack("<i", addr)        # read as the guest runs
    lens.write(addr, b"\x64\x00\x00\x00")
    for m in lens.maps():                     # its mappings, as /proc/PID/maps lists them
        ...
    if lens.buttons() & BUTTON_FORWARD:       # "mouse 5", while the window has the mouse
        ...
    lens.draw([box(10, 10, 50, 80, 0xffff0000, 2), text(10, 0, 8, 0xffffffff, "hello")])
```

Memory goes through the process's own page tables, as for `monitor read` and `monitor write`
(see [Looking inside the guest kernel](debugging.md#looking-inside-the-guest-kernel)), but no gdb is needed
and nothing stops the guest: guest RAM is the host's memory, so a read takes no VM exit. A read
can see a value the guest is halfway through changing, as another thread of the process could,
and gdb's watchpoints don't see a lens's writes. gdb's breakpoints stay out of the way, as for
gdb's own reads and writes: a read shows the code they cover, and a write goes under them. A
write to a watched page still counts for the guest's locked instructions there, so one racing it
doesn't write back over it. Writes go only to pages the process can write itself. The first
process looked up has hyperlens find the guest's kernel, which takes the
vCPU's registers once; the vCPU loop hands them over between two runs of the guest.

Shapes are lines, box outlines, filled boxes and text, in any color and see-through
(`0xAARRGGBB`), in the guest's screen pixels: they scale with the picture as the window does,
and nothing of them goes outside it. Text is in hyperlens's own 5x7 font: capitals, digits and
some punctuation. Each connection's shapes replace its last ones, and go when it closes. They're
drawn on the window's pixels, never in the framebuffer, so the guest can't see them, and only in
hyperlens's own window: not in `hyperlens view`. The protocol is described in `src/lens.rs`.
