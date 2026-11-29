#!/usr/bin/env python3
"""Write docs/demo.svg, the animated terminal session at the top of the README.

The transcript below is a real session (Linux 7.3 guest, gdb 18), trimmed in a few places marked
`...`. The guest's serial console runs in the top pane and gdb in the bottom one. The animation
is plain CSS keyframes in the SVG, which GitHub plays in an <img>.

    scripts/demo-svg.py [OUT.svg]
"""

import html
import re
import sys

W = 980
FONT = 13
LH = 18
CW = FONT * 0.6  # Advance of one monospace character.
PAD = 16
COLS = int((W - 2 * PAD) // CW)
TYPE = 0.045     # Seconds per typed character.

GUEST_ROWS, GDB_ROWS = 13, 15
TITLE_H, HEAD_H, CAPTION_H = 34, 26, 44
GUEST_Y = TITLE_H
GUEST_TEXT_Y = GUEST_Y + HEAD_H + 6
GDB_Y = GUEST_TEXT_Y + GUEST_ROWS * LH + 12
GDB_TEXT_Y = GDB_Y + HEAD_H + 6
CAPTION_Y = GDB_TEXT_Y + GDB_ROWS * LH + 10
H = CAPTION_Y + CAPTION_H

HIT_EXECVE = ('syscall breakpoint 1: bash (PID 65) calls execve("/usr/bin/cat", ["cat", '
              '"/proc/version"], 0x562aaa946740)')
SIGTRAP = ["", "Program received signal SIGTRAP, Trace/breakpoint trap.",
           "0xffffffff8268a0b0 in ?? ()"]


def opens(path, flags="O_RDONLY|O_CLOEXEC"):
    return f'syscall breakpoint 2: cat (PID 65) calls openat(AT_FDCWD, "{path}", {flags})'


# (seconds to wait first, action, ...). Actions: caption TEXT; type PANE PROMPT CMD;
# out PANE LINES [SECONDS BETWEEN LINES]; append PANE TEXT (onto the last line).
SCRIPT = [
    (0.4, "caption", "Boot your own Linux kernel under KVM, with a gdb server"),
    (0.2, "type", "guest", "$ ", "hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio --gdb 1234"),
    (0.3, "out", "guest", ["hyperlens: gdb server on 127.0.0.1:1234; in gdb: target remote 127.0.0.1:1234"]),
    (0.3, "out", "guest", [
        "[    0.003207] ACPI BIOS Error (bug): A valid RSDP was not found (20260408/tbxfroot-222)",
        "[    0.070043] PCI: Fatal: No config space access function found",
        "hyperlens: initramfs shell. Exit it to reboot the guest.",
        "[guest /]# ",
    ], 0.12),
    (1.0, "caption", "Attach gdb at any moment: the guest freezes, and can't tell"),
    (0.2, "type", "gdb", "$ ", "gdb -q -ex 'target remote :1234'"),
    (0.3, "append", "guest", "hyperlens: gdb connected from 127.0.0.1:58098; guest stopped"),
    (0.1, "out", "gdb", ["0xffffffff826901cf in ?? ()"]),
    (0.8, "caption", "Read the kernel's process list from outside: no agent, no symbols"),
    (0.2, "type", "gdb", "(gdb) ", "monitor ps"),
    (0.2, "out", "gdb", [
        "  PID  PPID   UID S COMMAND",
        ">   0     0     0 R [swapper/0]",
        "    1     0     0 S /bin/bash /init nokaslr",
        "    2     0     0 S [kthreadd]",
        "  ...",
        "   64     1     0 S bash -l",
    ], 0.05),
    (1.6, "caption", "Stop when any process calls execve, and see its arguments"),
    (0.2, "type", "gdb", "(gdb) ", "monitor break-syscall execve"),
    (0.2, "out", "gdb", ["syscall breakpoint 1: execve (59, 32-bit 11) for any process"]),
    (0.4, "type", "gdb", "(gdb) ", "continue"),
    (0.5, "type", "guest", "", "cat /proc/version"),
    (0.3, "out", "gdb", [HIT_EXECVE] + SIGTRAP, 0.05),
    (1.8, "caption", "Then only cat's openat calls: paths are read from cat's own memory"),
    (0.2, "type", "gdb", "(gdb) ", "monitor break-syscall openat cat"),
    (0.2, "out", "gdb", ["syscall breakpoint 2: openat (257, 32-bit 295) for `cat`"]),
    (0.4, "type", "gdb", "(gdb) ", "continue"),
    (0.3, "out", "gdb", [opens("/usr/lib/glibc-hwcaps/x86-64-v3/libc.so.6")] + SIGTRAP, 0.05),
    (0.5, "type", "gdb", "(gdb) ", "continue"),
    (0.3, "out", "gdb", [opens("/usr/lib/libc.so.6")], 0.05),
    (0.1, "out", "gdb", ["  ..."]),
    (0.5, "type", "gdb", "(gdb) ", "continue"),
    (0.3, "out", "gdb", [opens("/proc/version", "O_RDONLY")] + SIGTRAP, 0.05),
    (1.6, "caption", "Look at the stopped process's memory map"),
    (0.2, "type", "gdb", "(gdb) ", "monitor maps 65"),
    (0.2, "out", "gdb", [
        "56128ccf6000-56128ccf8000 r--p 00000000 /usr/bin/cat",
        "56128ccf8000-56128cd02000 r-xp 00002000 /usr/bin/cat",
        "5612aa846000-5612aa867000 rw-p 00000000 [heap]",
        "7ff096424000-7ff0965d3000 r-xp 00024000 /usr/lib/libc.so.6",
        "  ...",
        "7ff096759000-7ff09675b000 r-xp 00000000 [vdso]",
        "7ffd842ac000-7ffd842cd000 rw-p 00000000 [stack]",
    ], 0.05),
    (1.8, "caption", "Trace cat's calls from here on, like strace, without stopping it"),
    (0.2, "type", "gdb", "(gdb) ", "monitor trace-syscall all cat"),
    (0.2, "out", "gdb", ["syscall trace 3: every system call for `cat`"]),
    (1.2, "caption", "Detach: the guest carries on, and the trace keeps printing on its console"),
    (0.2, "type", "gdb", "(gdb) ", "detach"),
    (0.2, "out", "gdb", ["[Inferior 1 (Remote target) detached]"]),
    (0.2, "out", "guest", [
        "hyperlens: gdb detached; the guest runs on",
        "[cat 65] newfstat(3, {st_mode=S_IFREG|0444, st_size=0, ...}) = 0",
        "[cat 65] fadvise64(3, 0, 0, POSIX_FADV_SEQUENTIAL) = 0",
        "  ...",
        '[cat 65] read(3, "Linux version 7.3.5-2-cachyos (l"..., 262144) = 144',
        "Linux version 7.3.5-2-cachyos (linux-cachyos@cachyos) (clang version 23.1.5, LLD 23.1.5) "
        "#1 SMP PREEMPT_DYNAMIC Fri, 20 Nov 2026 19:34:15 +0000",
        '[cat 65] write(1, "Linux version 7.3.5-2-cachyos (l"..., 144) = 144',
        '[cat 65] read(3, "", 262144) = 0',
        "[cat 65] close(3) = 0",
        "  ...",
        "[cat 65] exit_group(0) = ?",
        "[cat 65] +++ exited with 0 +++",
        "[guest /]# ",
    ], 0.1),
    (4.0, "end"),
]

# Colors, as classes. The terminal stays dark in both GitHub themes.
STYLE = """
.bg{fill:#0d1117}.chrome{fill:#161b22}.rule{stroke:#30363d}
text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono',monospace;font-size:13px;fill:#c9d1d9;white-space:pre}
.head{fill:#8b949e;font-size:12px}.title{fill:#8b949e;font-size:12px}
.p{fill:#7ee787}.g{fill:#79c0ff}.hl{fill:#56d4dd}.hit{fill:#e3b341;font-weight:bold}
.s{fill:#a5d6ff}.t{fill:#d2a8ff}.d{fill:#6e7681}.cap{fill:#e6edf3;font-size:14px;font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif}
.num{fill:#e3b341;font-size:14px;font-weight:bold;font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif}
"""

TOKENS = re.compile(r'(?P<s>"[^"]*")|(?P<hit>syscall (?:breakpoint|trace) \d+:|\+\+\+ .* \+\+\+$)'
                    r'|(?P<hl>^hyperlens:)|(?P<t>^\[[\w/-]+ \d+\] )'
                    r'|(?P<d>^\[\s*\d+\.\d+\])|(?P<gp>^\(gdb\) )|(?P<pp>^\$ |^\[guest /\]# )')
DIM_LINES = re.compile(r"^(Program received signal|0x[0-9a-f]+ in \?\? \(\)|\[Inferior|  \.\.\.$)")


def wrap(line, cols):
    """Splits `line` into rows of at most `cols`, at a ", " or space outside quotes."""
    rows = []
    while len(line) > cols:
        cut = -1
        for i in range(cols - 1, 0, -1):
            if line[i] == " " and line[:i].count('"') % 2 == 0:
                cut = i + 1
                break
        if cut <= 4:
            cut = cols
        rows.append(line[:cut].rstrip())
        line = "    " + line[cut:]
    rows.append(line)
    return rows


def spans(row):
    if DIM_LINES.match(row):
        return [(row, "d")]
    out, pos = [], 0
    for m in TOKENS.finditer(row):
        if m.start() > pos:
            out.append((row[pos:m.start()], None))
        kind = m.lastgroup
        out.append((m.group(), {"gp": "g", "pp": "p"}.get(kind, kind)))
        pos = m.end()
    if pos < len(row):
        out.append((row[pos:], None))
    return out


def tspan(text, cls):
    text = html.escape(text, quote=False)
    return f'<tspan class="{cls}">{text}</tspan>' if cls else f"<tspan>{text}</tspan>"


class Pane:
    def __init__(self, name, top, rows):
        self.name, self.top, self.rows = name, top, rows
        self.lines = []    # [time, row index, text, cover] cover = (start col, cols, t0, t1)
        self.used = 0      # Rows taken so far.
        self.scrolls = []  # (time, rows scrolled)

    def add(self, t, text, cover=None):
        for i, row in enumerate(wrap(text, COLS)):
            self.lines.append([t, self.used, row, cover if i == 0 else None])
            self.used += 1
        over = self.used - self.rows
        if over > 0 and (not self.scrolls or self.scrolls[-1][1] != over):
            self.scrolls.append((t, over))


def build():
    panes = {"guest": Pane("guest", GUEST_TEXT_Y, GUEST_ROWS), "gdb": Pane("gdb", GDB_TEXT_Y, GDB_ROWS)}
    captions, t = [], 0.0
    for step in SCRIPT:
        t += step[0]
        kind = step[1]
        if kind == "caption":
            captions.append((t, step[2]))
        elif kind == "type":
            _, _, pane, prompt, cmd = step
            p = panes[pane]
            t1 = t + len(cmd) * TYPE
            if prompt == "" and p.lines:
                # Typed at a prompt already on screen: it goes on a new line, as the console
                # shows it after hyperlens's own message.
                p.add(t, cmd, (0, len(cmd), t, t1))
            else:
                p.add(t, prompt + cmd, (len(prompt), len(cmd), t, t1))
            t = t1 + 0.25
        elif kind == "out":
            _, _, pane, lines, *gap = step
            for line in lines:
                panes[pane].add(t, line)
                t += gap[0] if gap else 0
        elif kind == "append":
            p = panes[step[2]]
            last = p.lines[-1]
            p.lines.append([t, last[1], step[3], None, len(last[2])])  # Same row, after it.
    return panes, captions, t


def pct(t, total):
    return f"{100 * t / total:.3f}%"


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "docs/demo.svg"
    panes, captions, total = build()
    css, body, n = [STYLE], [], 0

    def anim(name, frames):
        css.append(f"@keyframes {name}{{{''.join(frames)}}}.{name}{{animation:{name} {total:.2f}s infinite}}")

    def show(t0, t1=None):
        """Keyframes for opacity 0 before t0, 1 from t0 to t1 (or the end)."""
        f = [f"0%,{pct(max(t0 - 0.01, 0), total)}{{opacity:0}}", f"{pct(t0, total)}{{opacity:1}}"]
        if t1 is not None:
            f += [f"{pct(t1 - 0.01, total)}{{opacity:1}}", f"{pct(t1, total)},100%{{opacity:0}}"]
        else:
            f.append("100%{opacity:1}")
        return f

    body.append(f'<rect class="bg" width="{W}" height="{H}" rx="10"/>')
    body.append(f'<rect class="chrome" width="{W}" height="{TITLE_H}" rx="10"/>'
                f'<rect class="chrome" y="{TITLE_H - 10}" width="{W}" height="10"/>')
    for i, c in enumerate(["#ff5f56", "#ffbd2e", "#27c93f"]):
        body.append(f'<circle cx="{20 + i * 20}" cy="{TITLE_H / 2}" r="6" fill="{c}"/>')
    body.append(f'<text class="title" x="{W / 2}" y="{TITLE_H / 2 + 4}" text-anchor="middle">'
                f'hyperlens: debugging a running Linux guest from the outside</text>')

    heads = {"guest": (GUEST_Y, "INSIDE · the guest's serial console"),
             "gdb": (GDB_Y, "OUTSIDE · gdb, connected to hyperlens")}
    for name, p in panes.items():
        y, label = heads[name]
        if name == "gdb":
            body.append(f'<line class="rule" x1="0" x2="{W}" y1="{y}" y2="{y}"/>')
        body.append(f'<text class="head" x="{PAD}" y="{y + 18}">{label}</text>')
        body.append(f'<clipPath id="c{name}"><rect x="0" y="{p.top}" width="{W}" '
                    f'height="{p.rows * LH + 3}"/></clipPath>')
        body.append(f'<g clip-path="url(#c{name})"><g class="sc{name}">')
        for line in p.lines:
            t0, row, text, cover = line[:4]
            col = line[4] if len(line) > 4 else 0
            n += 1
            name_l = f"l{n}"
            anim(name_l, show(t0))
            y_text = p.top + row * LH + FONT
            x = PAD + col * CW
            body.append(f'<text class="{name_l}" x="{x:.1f}" y="{y_text}">'
                        + "".join(tspan(s, c) for s, c in spans(text)) + "</text>")
            if cover:
                c0, ncols, ty0, ty1 = cover
                cx = PAD + (col + c0) * CW
                wid = ncols * CW + 4
                name_c = f"k{n}"
                # The cover slides right one character at a time, then disappears.
                f = [f"0%,{pct(ty0, total)}{{transform:translateX(0);opacity:1}}",
                     f"{pct(ty1, total)}{{transform:translateX({wid:.1f}px);opacity:1}}",
                     f"{pct(ty1 + 0.01, total)},100%{{transform:translateX({wid:.1f}px);opacity:0}}"]
                css.append(f"@keyframes {name_c}{{{''.join(f)}}}.{name_c}{{animation:{name_c} "
                           f"{total:.2f}s infinite;animation-timing-function:steps({ncols},end)}}")
                body.append(f'<rect class="bg {name_c}" x="{cx:.1f}" y="{y_text - FONT}" '
                            f'width="{wid:.1f}" height="{LH}"/>')
        body.append("</g></g>")
        if p.scrolls:
            f, prev = ["0%{transform:translateY(0)}"], 0
            for ts, over in p.scrolls:
                f.append(f"{pct(max(ts - 0.01, 0), total)}{{transform:translateY({-prev * LH}px)}}")
                f.append(f"{pct(ts, total)}{{transform:translateY({-over * LH}px)}}")
                prev = over
            f.append(f"100%{{transform:translateY({-prev * LH}px)}}")
            anim(f"sc{name}", f)

    body.append(f'<line class="rule" x1="0" x2="{W}" y1="{CAPTION_Y}" y2="{CAPTION_Y}"/>')
    for i, (t0, text) in enumerate(captions):
        t1 = captions[i + 1][0] if i + 1 < len(captions) else None
        anim(f"cp{i}", show(t0, t1))
        body.append(f'<text class="cp{i}" x="{PAD}" y="{CAPTION_Y + 27}"><tspan class="num">'
                    f'{i + 1}/{len(captions)}</tspan><tspan class="cap" dx="10">'
                    f'{html.escape(text)}</tspan></text>')

    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" '
           f'height="{H}" role="img" aria-label="hyperlens demo: gdb attaches to a running Linux '
           f'guest, lists its processes, stops on its system calls, and leaves a trace of them '
           f'running after it detaches">\n'
           f'<style>{"".join(css)}</style>\n' + "\n".join(body) + "\n</svg>\n")
    with open(out_path, "w") as f:
        f.write(svg)
    print(f"{out_path}: {total:.1f} s, {len(svg) >> 10} KiB")


if __name__ == "__main__":
    main()
