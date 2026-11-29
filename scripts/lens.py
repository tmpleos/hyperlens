"""A client for hyperlens's lens socket (`hyperlens linux ... --lens PATH`): read and write a
guest process's memory while the guest runs, browse the guest kernel's data structures, draw
lines, boxes and text over its screen in hyperlens's window, and see which mouse buttons are
held there. The protocol is described in src/lens.rs.

    from lens import Lens, box, line, fill, text, BUTTON_FORWARD

    with Lens("/tmp/lens") as lens:
        pid = lens.process("linux_64_client")       # by name or PID
        data = lens.read(addr, 16)
        for m in lens.maps():                       # as /proc/PID/maps lists them
            ...
        lens.write(addr, b"\x00" * 4)
        if lens.buttons() & BUTTON_FORWARD:         # "mouse 5"
            ...
        lens.draw([box(10, 10, 50, 80, 0xffff0000), text(10, 0, 8, 0xffffffff, "hello")])
        page = lens.page('task("bash")->mm')       # what `hyperlens browse` shows
        for name, type_, value, link, watch in page.lines:
            ...
        n, what = lens.watch("init_uts_ns.name")       # every write to it, from now on
        for w in lens.writes():                         # since the last call
            print(w.place, w.old, "->", w.new, w.who, w.code)

Shapes are in the guest's screen pixels (`lens.screen` is its size), and colors are
0xAARRGGBB, alpha 0xff opaque. Each draw replaces the shapes drawn before; they stay on the
screen until the next draw, or until the connection closes.
"""

import socket
import struct
from collections import namedtuple

MAGIC = b"HLLN"
VERSION = 5
# What `buttons` has held, while hyperlens's window has the mouse.
BUTTON_LEFT, BUTTON_RIGHT, BUTTON_MIDDLE = 1, 2, 4
BUTTON_BACK, BUTTON_FORWARD = 8, 16  # The side buttons, "mouse 4" and "mouse 5".
# A character's width, for each pixel of text's height.
TEXT_ADVANCE = 0.75


# A kernel browser page: `title` the expression, `what` what it shows, and `lines` of
# (name, type, value, link, watch), link None for a line that leads nowhere and watch the
# expression to watch it by, None for one not in memory.
Page = namedtuple("Page", "title what lines")
# A memory mapping of the process, as a line of /proc/PID/maps (see `Lens.maps`).
Mapping = namedtuple("Mapping", "start end offset perms name")
# A write to a watched value (see `Lens.writes`).
Write = namedtuple("Write", "watch place old new who code")


class LensError(Exception):
    """hyperlens refused a request: the process doesn't exist, the memory isn't mapped..."""


def _shape(kind, color, *numbers):
    return struct.pack(f"<cI{len(numbers)}f", kind, color & 0xFFFFFFFF, *numbers)


def line(x0, y0, x1, y1, color, width=1.0):
    """A line from (x0, y0) to (x1, y1), `width` pixels thick."""
    return _shape(b"L", color, x0, y0, x1, y1, width)


def box(x, y, w, h, color, width=1.0):
    """The outline of a box w by h with its top left corner at (x, y), `width` pixels thick,
    inside the box."""
    return _shape(b"B", color, x, y, w, h, width)


def fill(x, y, w, h, color):
    """A filled box w by h with its top left corner at (x, y)."""
    return _shape(b"F", color, x, y, w, h)


def text(x, y, size, color, string):
    """One line of text with its top left corner at (x, y), `size` pixels high, in hyperlens's
    small font: capitals (lowercase letters look like them), digits and some punctuation, each
    character `text_width("x", size)` across. At most 255 bytes of it."""
    data = string.encode()[:255]
    return _shape(b"T", color, x, y, size) + bytes([len(data)]) + data


def text_width(string, size):
    """How wide `text` draws `string`, `size` pixels high."""
    return len(string) * size * TEXT_ADVANCE


class Lens:
    def __init__(self, path):
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.connect(path)
        hello = self._exactly(10)
        magic, version, width, height = struct.unpack("<4sHHH", hello)
        if magic != MAGIC:
            raise LensError(f"{path} isn't a hyperlens lens socket")
        if version != VERSION:
            raise LensError(f"{path} speaks lens protocol {version}; this speaks {VERSION}")
        # (0, 0) without a screen.
        self.screen = (width, height)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._sock.close()

    def _exactly(self, n):
        data = bytearray()
        while len(data) < n:
            chunk = self._sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("hyperlens closed the lens connection")
            data += chunk
        return bytes(data)

    def _answer(self, kind):
        got = self._exactly(1)
        if got == b"E":
            (n,) = struct.unpack("<H", self._exactly(2))
            raise LensError(self._exactly(n).decode(errors="replace"))
        if got != kind:
            raise ConnectionError(f"hyperlens answered {got!r} to {kind!r}")

    def process(self, which):
        """Reads go to the process `which` from now on: its PID, or a name exactly one process
        has. Returns its PID."""
        name = str(which).encode()
        self._sock.sendall(b"P" + bytes([len(name)]) + name)
        self._answer(b"P")
        return struct.unpack("<i", self._exactly(4))[0]

    def read(self, addr, length):
        """`length` bytes at `addr` in the process's memory, read as the guest runs."""
        self._sock.sendall(struct.pack("<cQI", b"R", addr, length))
        self._answer(b"R")
        (n,) = struct.unpack("<I", self._exactly(4))
        return self._exactly(n)

    def write(self, addr, data):
        """Writes `data` at `addr` in the process's memory, as the guest runs: all of it, or
        nothing if a page isn't the process's to write."""
        self._sock.sendall(struct.pack("<cQI", b"W", addr, len(data)) + bytes(data))
        self._answer(b"W")

    def maps(self):
        """The process's memory mappings, sorted by address: `Mapping`s, each with its file's
        path, a name like "[heap]", or "" in `name`."""
        self._sock.sendall(b"M")
        self._answer(b"M")
        (count,) = struct.unpack("<I", self._exactly(4))
        maps = []
        for _ in range(count):
            start, end, offset = struct.unpack("<3Q", self._exactly(24))
            perms = self._exactly(4).decode()
            maps.append(Mapping(start, end, offset, perms, self._string()))
        return maps

    def buttons(self):
        """The mouse buttons held in hyperlens's window (BUTTON_* bits), while it has the
        mouse; 0 when it doesn't."""
        self._sock.sendall(b"I")
        self._answer(b"I")
        return self._exactly(1)[0]

    def _string(self):
        (n,) = struct.unpack("<H", self._exactly(2))
        return self._exactly(n).decode(errors="replace")

    def page(self, expr=""):
        """The kernel browser's page for the C expression `expr` over the guest kernel's own
        types, such as 'task(1).mm' (see src/vmi/browse.rs), or the processes for "". Read as
        the guest runs."""
        data = expr.encode()
        self._sock.sendall(b"K" + struct.pack("<H", len(data)) + data)
        self._answer(b"K")
        string = self._string
        title, what = string(), string()
        (count,) = struct.unpack("<I", self._exactly(4))
        lines = []
        for _ in range(count):
            name, type_, value, link, watch = (string() for _ in range(5))
            lines.append((name, type_, value, link or None, watch or None))
        return Page(title, what, lines)

    def watch(self, expr):
        """Watches what the C expression `expr` names in the kernel's memory, as `page` reads
        it: every guest write to it shows in `writes` from now on, until `unwatch` or the
        connection closes. Returns the watch's number and what it watches. Every write to its
        pages, watched or not, takes a trip through hyperlens."""
        data = expr.encode()
        self._sock.sendall(b"A" + struct.pack("<H", len(data)) + data)
        self._answer(b"A")
        (n,) = struct.unpack("<I", self._exactly(4))
        return n, self._string()

    def unwatch(self, n):
        self._sock.sendall(struct.pack("<cI", b"X", n))
        self._answer(b"X")

    def writes(self):
        """The writes to the watches since the last call, oldest first: each its watch's
        number, the member it changed ("" for the whole value), the value before and after,
        the task that wrote it, and the code. A `Write` with `watch` None stands for that many
        (in `old`) dropped because too many came between two calls."""
        self._sock.sendall(b"H")
        self._answer(b"H")
        dropped, count = struct.unpack("<II", self._exactly(8))
        writes = [Write(None, "", str(dropped), "", "", "")] if dropped else []
        for _ in range(count):
            (n,) = struct.unpack("<I", self._exactly(4))
            writes.append(Write(n, *(self._string() for _ in range(5))))
        return writes

    def unpack(self, fmt, addr):
        """`struct.unpack(fmt, ...)` of the bytes at `addr`."""
        return struct.unpack(fmt, self.read(addr, struct.calcsize(fmt)))

    def draw(self, shapes):
        """Shows `shapes` (from `line`, `box`, `fill` and `text`) in place of the ones drawn
        before."""
        shapes = list(shapes)
        self._sock.sendall(b"D" + struct.pack("<I", len(shapes)) + b"".join(shapes))
