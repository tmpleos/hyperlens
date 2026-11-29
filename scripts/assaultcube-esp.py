#!/usr/bin/env python3
"""Draw a box around each bot (and other player) in a running AssaultCube, over hyperlens's
window, from the host: red for enemies, green for teammates, each with its name above it and
its health beside it. Holding the mouse's forward side button ("mouse 5") in the window turns
the player to the enemy nearest the crosshair and keeps it there, its box yellow.

It reads the game's memory through hyperlens's lens socket (scripts/assaultcube.sh opens one
at target/assaultcube/lens), while the game runs: nothing stops the guest, and nothing runs in
it. Every frame it reads the players, where each one stands, and the matrix the game projects
the world onto the screen with, and draws a box from each player's feet to the top of its head.
Aiming writes the player's yaw and pitch, the angles the mouse turns, as the game's own bots
work theirs out (bot.cpp's AimToVec); there's no looking through walls, so it turns to enemies
behind them too.

    scripts/assaultcube.sh --virgl          # in one terminal; start a bot match
    scripts/assaultcube-esp.py              # in another; Ctrl-C takes the boxes off

The game isn't PIE, so its globals have the same addresses in every run, and they come from
its symbol table. Its debug information doesn't cover the game's own code, so the offsets in a
player (`playerent`) come from AssaultCube 1.3.0.2's source (source/src/entity.h), laid out
by the compiler, and checked against the game's code, whose `playerent` constructor sets
`clientnum` (0x1d8) to -1, `team` (0x320) to 4, `radius` (0x50) to 1.1 and `health` (0x100) to
100 at those offsets, and in play.
"""

import argparse
import math
import os
import struct
import subprocess
import sys
import time
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lens import BUTTON_FORWARD, Lens, LensError, box, fill, text, text_width  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLIENT = os.path.join(ROOT, "target/assaultcube/game/bin_unix/linux_64_client")
LENS = os.path.join(ROOT, "target/assaultcube/lens")
# The game's process, as the kernel names it (15 characters at most).
COMM = "linux_64_client"

# In a playerent. `o` is the eye's position: the feet are eyeheight below it, the top of the
# head aboveeye above. yaw and pitch are in degrees: yaw 0 looks along -y, pitch up from level.
O, YAW, RADIUS, EYEHEIGHT, ABOVEEYE = 0x08, 0x38, 0x50, 0x54, 0x5C
STATE, HEALTH, NAME, TEAM = 0x7A, 0x100, 0x219, 0x320
NAME_LEN = 16  # MAXNAMELEN 15, and its NUL.
PLAYERENT_READ = TEAM + 4
CS_ALIVE = 0
MAX_PITCH = 90.0  # physics.cpp's MAXPITCH.
# The game modes that have teams (protocol.h's m_teammode).
TEAM_MODES = {0, 4, 5, 7, 11, 13, 14, 16, 17, 20, 21}
MAX_PLAYERS = 256

ENEMY = 0xFFFF3030
TEAMMATE = 0xFF30FF30
TARGET = 0xFFFFE030
NAME_COLOR = 0xFFFFFFFF
SHADOW = 0xC0000000
HEALTH_BAR = 0xFF30FF30
HEALTH_GONE = 0xA0000000


@dataclass
class Player:
    addr: int
    name: str
    pos: tuple  # The eye's.
    radius: float
    eyeheight: float
    aboveeye: float
    health: int
    team: int
    alive: bool


def symbols():
    """The addresses of the game's globals that matter here, from its symbol table."""
    wanted = {"players", "player1", "mvpmatrix", "screenw", "screenh", "gamemode"}
    out = subprocess.run(["nm", CLIENT], capture_output=True, text=True, check=True).stdout
    found = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in wanted:
            found[parts[2]] = int(parts[0], 16)
    missing = wanted - found.keys()
    if missing:
        sys.exit(f"assaultcube-esp: {CLIENT} has no {', '.join(sorted(missing))}")
    return found


def player(lens, addr):
    """The player at `addr`, or None if it's gone from under us (a bot kicked, a map
    changing)."""
    try:
        data = lens.read(addr, PLAYERENT_READ)
    except LensError:
        return None
    name = data[NAME:NAME + NAME_LEN].split(b"\0")[0].decode(errors="replace")
    radius, eyeheight = struct.unpack_from("<2f", data, RADIUS)
    return Player(
        addr=addr,
        name=name,
        pos=struct.unpack_from("<3f", data, O),
        radius=radius,
        eyeheight=eyeheight,
        aboveeye=struct.unpack_from("<f", data, ABOVEEYE)[0],
        health=struct.unpack_from("<i", data, HEALTH)[0],
        team=struct.unpack_from("<i", data, TEAM)[0],
        alive=data[STATE] == CS_ALIVE,
    )


def project(m, x, y, z, size):
    """Where the world position (x, y, z) is on a screen of `size`, by the game's
    model-view-projection matrix `m` (column-major, as OpenGL has it), or None if it's behind
    the camera."""
    cx = x * m[0] + y * m[4] + z * m[8] + m[12]
    cy = x * m[1] + y * m[5] + z * m[9] + m[13]
    cw = x * m[3] + y * m[7] + z * m[11] + m[15]
    if cw < 0.1:
        return None
    return ((cx / cw + 1) / 2 * size[0], (1 - cy / cw) / 2 * size[1])


def angles_to(src, dst):
    """The yaw and pitch that look from `src` to `dst`, as the game's bots work them out."""
    dx, dy, dz = dst[0] - src[0], dst[1] - src[1], dst[2] - src[2]
    yaw = -math.degrees(math.atan2(dx, dy)) + 180
    pitch = math.degrees(math.atan2(dz, math.hypot(dx, dy)))
    return yaw % 360, max(-MAX_PITCH, min(MAX_PITCH, pitch))


def angle_off(yaw, pitch, to):
    """How far, in degrees, the view (yaw, pitch) is from the angles `to`."""
    dyaw = (to[0] - yaw + 180) % 360 - 180
    return math.hypot(dyaw, to[1] - pitch)


def frame(lens, syms, aim_fov):
    """One frame: aims if the forward side button is held, and returns the shapes to draw."""
    buf, _, count = lens.unpack("<Qii", syms["players"])
    (me_addr,) = lens.unpack("<Q", syms["player1"])
    matrix = lens.unpack("<16f", syms["mvpmatrix"])
    game_size = (lens.unpack("<i", syms["screenw"])[0], lens.unpack("<i", syms["screenh"])[0])
    (mode,) = lens.unpack("<i", syms["gamemode"])
    if not 0 < count <= MAX_PLAYERS or min(game_size) <= 0 or not me_addr:
        return []
    me = player(lens, me_addr)
    if me is None:
        return []
    others = [player(lens, p) for p in struct.unpack(f"<{count}Q", lens.read(buf, 8 * count))
              if p not in (0, me_addr)]
    others = [p for p in others if p is not None and p.alive]

    def enemy(p):
        return mode not in TEAM_MODES or p.team != me.team

    target = None
    if me.alive and lens.buttons() & BUTTON_FORWARD:
        yaw, pitch = lens.unpack("<2f", me_addr + YAW)
        candidates = [(angle_off(yaw, pitch, angles_to(me.pos, p.pos)), p)
                      for p in others if enemy(p)]
        candidates = [(off, p) for off, p in candidates if off <= aim_fov]
        if candidates:
            target = min(candidates, key=lambda c: c[0])[1]
            lens.write(me_addr + YAW, struct.pack("<2f", *angles_to(me.pos, target.pos)))
            # The view turned; the boxes go where it now looks next frame.

    # The game's screen in the lens's pixels; they're the same unless the game was given
    # another size.
    screen = lens.screen if min(lens.screen) > 0 else game_size
    scale = (screen[0] / game_size[0], screen[1] / game_size[1])
    name_size = max(8.0, screen[1] / 90)
    shapes = []
    for p in others:
        x, y, z = p.pos
        feet = project(matrix, x, y, z - p.eyeheight, game_size)
        head = project(matrix, x, y, z + p.aboveeye, game_size)
        if feet is None or head is None:
            continue
        (fx, fy), (_, hy) = feet, head
        h = (fy - hy) * scale[1]
        if h < 2:
            continue
        # As wide as the player is, for its height.
        w = h * (2 * p.radius) / (p.eyeheight + p.aboveeye)
        left, top = fx * scale[0] - w / 2, hy * scale[1]
        color = TARGET if p is target else ENEMY if enemy(p) else TEAMMATE
        width = max(1.0, h / 80) * (2 if p is target else 1)
        shapes.append(box(left, top, w, h, color, width))
        # Health beside it, from the bottom up.
        bar = max(2.0, w / 12)
        full = min(max(p.health, 0), 100) / 100
        shapes.append(fill(left - bar - 2, top, bar, h, HEALTH_GONE))
        shapes.append(fill(left - bar - 2, top + h * (1 - full), bar, h * full, HEALTH_BAR))
        # The name centered above it, over a shadow so it reads on any background.
        nx = left + w / 2 - text_width(p.name, name_size) / 2
        ny = top - name_size - 3
        shadow = max(1.0, name_size / 8)
        shapes.append(text(nx + shadow, ny + shadow, name_size, SHADOW, p.name))
        shapes.append(text(nx, ny, name_size, NAME_COLOR, p.name))
    return shapes


def run(lens, syms, rate, aim_fov):
    waiting = None
    while True:
        try:
            pid = lens.process(COMM)
        except LensError as e:
            if str(e) != waiting:
                print(f"assaultcube-esp: waiting for the game: {e}", file=sys.stderr)
                waiting = str(e)
            lens.draw([])
            time.sleep(1)
            continue
        print(f"assaultcube-esp: drawing on PID {pid}; hold mouse 5 to aim", file=sys.stderr)
        waiting = None
        next_frame = time.monotonic()
        try:
            while True:
                lens.draw(frame(lens, syms, aim_fov))
                next_frame = max(next_frame + 1 / rate, time.monotonic())
                time.sleep(max(0, next_frame - time.monotonic()))
        except LensError as e:
            # Most likely the game ended, or is still loading a map; look for it again.
            print(f"assaultcube-esp: {e}", file=sys.stderr)
            lens.draw([])
            time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description="Box AssaultCube's players in hyperlens's window.")
    parser.add_argument("--lens", default=LENS, metavar="PATH",
                        help=f"the lens socket of the hyperlens running the game (default {LENS})")
    parser.add_argument("--rate", type=float, default=60, help="frames a second (default 60)")
    parser.add_argument("--aim-fov", type=float, default=60, metavar="DEGREES",
                        help="aim only at enemies this close to the crosshair (default 60)")
    opts = parser.parse_args()
    syms = symbols()
    try:
        with Lens(opts.lens) as lens:
            run(lens, syms, opts.rate, opts.aim_fov)
    except (FileNotFoundError, ConnectionRefusedError):
        sys.exit(f"assaultcube-esp: no hyperlens at {opts.lens}; start scripts/assaultcube.sh")
    except ConnectionError:
        sys.exit("assaultcube-esp: hyperlens has ended")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
