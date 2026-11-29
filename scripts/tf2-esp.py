#!/usr/bin/env python3
"""Draw a box around each player in a Team Fortress 2 game you host yourself, over hyperlens's
window, from the host: red or blue for their team, with their name above and their health beside
it. Offline only: it draws nothing unless the game's connection to its server is the loopback
one of a server the game itself runs (`map ctf_2fort` in the console, and `tf_bot_add 8` for
bots), never on a server elsewhere.

It reads the game's memory through hyperlens's lens socket, while the game runs: nothing stops
the guest, nothing runs in it, and nothing is written.

    hyperlens run --gui --net --mem 8192 --cpus 8 --lens target/tf2/lens \\
        --rw ~/.local/share/Steam --rw ~/.steam -- steam -applaunch 440 -gl
    scripts/tf2-esp.py              # in another terminal; Ctrl-C takes the boxes off

TF2's libraries keep only the symbols they export, and move with each update, so everything is
found anew each time from what the game's own code does, as the engine finds it:

- client.so and engine.so are where the process maps them (the lens's `M`).
- Each library's `CreateInterface` walks a list of its interfaces by name; the list's head is
  the global its code loads, and each interface's factory function returns a global object
  (`lea rax, [rip+obj]; ret`).
- The engine's client interface (`VEngineClient014`) has, as virtual functions, short getters
  of the engine's client state: the local player's slot, whether it's in a game, its network
  channel, and the world-to-screen matrix the view was drawn with. Each is read from the
  getter's code, disassembled by objdump from the library's file.
- The client's entity list (`VClientEntityList003`) has the entities by index, players first,
  and each entity's virtual functions give its class, whether it's dormant (out of the server's
  sight, so not updated), and where it's drawn: GetAbsOrigin()'s position, which trails the
  server's latest by `cl_interp` and moves smoothly between its updates, as the model does.
- The client (`VClient017`) lists the classes the server sends, with the offset of each
  networked field (the "netvars"): a player's team, health, life state, size and class.
"""

import argparse
import functools
import os
import re
import struct
import subprocess
import sys
import time
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lens import Lens, LensError, box, fill, text, text_width  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LENS = os.path.join(ROOT, "target/tf2/lens")
# The game's process, as the kernel names it.
COMM = "tf_linux64"
TF2_DIR = os.path.expanduser("~/.local/share/Steam/steamapps/common/Team Fortress 2")

# Virtual function indices, as in the Source SDK's headers (cdll_int.h, icliententitylist.h,
# iclientnetworkable.h, inetchannelinfo.h), each checked against its code before it's used.
ENGINE_GET_LOCAL_PLAYER = 12
ENGINE_GET_MAX_CLIENTS = 21
ENGINE_IS_IN_GAME = 26
ENGINE_WORLD_TO_SCREEN = 36
ENGINE_GET_NET_CHANNEL = 72
CLIENT_GET_ALL_CLASSES = 8
# C_BaseEntity's: after IHandleEntity's two destructors, SetRefEHandle and GetRefEHandle,
# IClientUnknown's six getters, and IClientEntity's Release.
ENTITY_GET_ABS_ORIGIN = 11
LIST_GET_CLIENT_NETWORKABLE = 0
NETWORKABLE_GET_CLIENT_CLASS = 2
NETWORKABLE_IS_DORMANT = 8
NETCHAN_IS_LOOPBACK = 6
# The netadr_t type of a loopback address.
NA_LOOPBACK = 1
SIGNON_FULL = 6
LIFE_ALIVE = 0
TEAM_RED, TEAM_BLU = 2, 3

# A ClientClass, a RecvTable and a RecvProp (dt_recv.h), 64-bit.
CC_NAME, CC_TABLE, CC_NEXT = 0x10, 0x18, 0x20
RT_PROPS, RT_COUNT, RT_NAME = 0x00, 0x08, 0x18
# A RecvProp's name is at 0, its type right after it.
RP_SIZE, RP_NAME, RP_TABLE, RP_OFFSET = 0x60, 0x00, 0x40, 0x48
DPT_DATATABLE = 6

# TF2's classes, by m_iClass, and their health without overheal.
CLASSES = {1: ("SCOUT", 125), 2: ("SNIPER", 125), 3: ("SOLDIER", 200), 4: ("DEMO", 175),
           5: ("MEDIC", 150), 6: ("HEAVY", 300), 7: ("PYRO", 175), 8: ("SPY", 125),
           9: ("ENGINEER", 125)}

RED = 0xFFFF4040
BLU = 0xFF40A0FF
NAME_COLOR = 0xFFFFFFFF
SHADOW = 0xC0000000
HEALTH_BAR = 0xFF30FF30
OVERHEAL = 0xFF30C0FF
HEALTH_GONE = 0xA0000000


class Unexpected(Exception):
    """The game's code or data isn't what this script expects of it: another version, most
    likely."""


@dataclass
class Insn:
    addr: int
    text: str
    # The address objdump works out for a rip-relative operand, if there's one.
    target: int | None


@functools.lru_cache(maxsize=None)
def disassemble(path, addr, length=48):
    """The instructions at `addr` (a virtual address in the library's file) for `length`
    bytes, by objdump."""
    out = subprocess.run(
        ["objdump", "-d", "-M", "intel", "--no-show-raw-insn", f"--start-address={addr:#x}",
         f"--stop-address={addr + length:#x}", path],
        capture_output=True, text=True, check=True).stdout
    insns = []
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t(.*?)\s*(?:#\s*([0-9a-f]+)\b.*)?$", line)
        if m:
            target = int(m.group(3), 16) if m.group(3) else None
            insns.append(Insn(int(m.group(1), 16), m.group(2), target))
    return insns


def number(s):
    return int(s, 16) if s.startswith("0x") else int(s)


class Module:
    """A library as the game maps it, and its file on the host."""

    def __init__(self, base, path):
        self.base, self.path = base, path

    def code(self, runtime_addr, length=48):
        return disassemble(self.path, runtime_addr - self.base, length)

    def code_until_ret(self, runtime_addr, length=48):
        insns = []
        for i in self.code(runtime_addr, length):
            insns.append(i)
            if i.text.startswith(("ret", "jmp")):
                break
        return insns

    def export(self, name):
        out = subprocess.run(["nm", "-D", "--defined-only", self.path], capture_output=True,
                             text=True, check=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[2] == name:
                return self.base + int(parts[0], 16)
        raise Unexpected(f"{self.path} exports no {name}")


class Memory:
    def __init__(self, lens):
        self.lens = lens

    def u64(self, addr):
        return self.lens.unpack("<Q", addr)[0]

    def i32(self, addr):
        return self.lens.unpack("<i", addr)[0]

    def u8(self, addr):
        return self.lens.read(addr, 1)[0]

    def cstr(self, addr, limit=128):
        # A page at a time at most, so a string near a page's end doesn't read past it.
        n = min(limit, 0x1000 - addr % 0x1000)
        data = self.lens.read(addr, n)
        if b"\0" not in data and n < limit:
            data += self.lens.read(addr + n, limit - n)
        return data.split(b"\0")[0].decode(errors="replace")

    def vfunc(self, obj, index):
        return self.u64(self.u64(obj) + 8 * index)


def host_path(guest_path):
    """The host's file for a library the guest maps: the same path, since the guest runs on the
    host's root, or else the one in the TF2 install with that name."""
    if os.path.isfile(guest_path):
        return guest_path
    name = os.path.basename(guest_path)
    for sub in ("tf/bin/linux64", "bin/linux64"):
        path = os.path.join(TF2_DIR, sub, name)
        if os.path.isfile(path):
            return path
    raise Unexpected(f"can't find {guest_path} on the host")


def modules(lens):
    found = {}
    for m in lens.maps():
        name = os.path.basename(m.name)
        wanted = (name == "client.so" and "/tf/" in m.name) or name == "engine.so"
        if wanted and m.offset == 0 and name not in found:
            found[name] = Module(m.start, host_path(m.name))
    if len(found) < 2:
        raise LensError("the game hasn't loaded client.so and engine.so yet")
    return found["client.so"], found["engine.so"]


def interface(mem, module, name):
    """The object `CreateInterface(name)` returns, from `module`'s list of interfaces."""
    create = module.code_until_ret(module.export("CreateInterface"))
    if create[0].text.startswith("jmp"):
        # objdump writes a branch's target in hex, without 0x.
        create = module.code(module.base + int(create[0].text.split()[1], 16), 32)
    head = next((i.target for i in create if i.text.startswith("mov") and i.target), None)
    if head is None:
        raise Unexpected(f"{module.path}: CreateInterface loads no list")
    # InterfaceReg: its factory, its name, the next one.
    reg = mem.u64(module.base + head)
    while reg:
        if mem.cstr(mem.u64(reg + 8)) == name:
            factory = module.code_until_ret(mem.u64(reg))
            if len(factory) == 2 and factory[0].text.startswith("lea    rax,[rip"):
                return module.base + factory[0].target
            raise Unexpected(f"{name}'s factory isn't a global's address: {factory}")
        reg = mem.u64(reg + 0x10)
    raise Unexpected(f"{module.path} has no interface {name}")


def operand_offset(insn, pattern):
    m = re.search(pattern, insn.text)
    if not m:
        raise Unexpected(f"{insn.addr:#x}: `{insn.text}` isn't `{pattern}`")
    return number(m.group(1))


def expect(insns, *patterns):
    """Checks that `insns` begin with instructions matching `patterns`, and returns the
    numbers each pattern's group caught (one per pattern that has one)."""
    if len(insns) < len(patterns):
        raise Unexpected(f"too few instructions: {insns}")
    found = []
    for insn, pattern in zip(insns, patterns):
        m = re.fullmatch(pattern, insn.text)
        if not m:
            raise Unexpected(f"{insn.addr:#x}: `{insn.text}`, not `{pattern}`")
        found += [number(g) for g in m.groups()]
    return found


class Game:
    """Where things are in the running game, found from its code once."""

    def __init__(self, lens):
        self.mem = mem = Memory(lens)
        self.client, self.engine = client, engine = modules(lens)
        engine_client = interface(mem, engine, "VEngineClient014")
        self.entity_list = interface(mem, client, "VClientEntityList003")
        chl = interface(mem, client, "VClient017")

        def getter(obj, index, module=engine):
            return module.code_until_ret(mem.vfunc(obj, index))

        # GetLocalPlayer: the client state's slot, plus one.
        g = getter(engine_client, ENGINE_GET_LOCAL_PLAYER)
        expect(g, r"lea    rax,\[rip\+0x[0-9a-f]+\]")
        self.cl = engine.base + g[0].target
        (self.slot,) = expect(g[1:], r"mov    eax,DWORD PTR \[rax\+(0x[0-9a-f]+)\]",
                              r"add    eax,0x1")
        # GetMaxClients, IsInGame (signon state 6), GetNetChannelInfo: the same client state.
        g = getter(engine_client, ENGINE_GET_MAX_CLIENTS)
        self._same_cl(g)
        (self.max_clients,) = expect(g[1:], r"mov    eax,DWORD PTR \[rax\+(0x[0-9a-f]+)\]")
        g = getter(engine_client, ENGINE_IS_IN_GAME)
        self._same_cl(g)
        (self.signon,) = expect(g[1:], r"cmp    DWORD PTR \[rax\+(0x[0-9a-f]+)\],0x6")
        g = getter(engine_client, ENGINE_GET_NET_CHANNEL)
        self._same_cl(g)
        (self.netchan,) = expect(g[1:], r"mov    rax,QWORD PTR \[rax\+(0x[0-9a-f]+)\]")
        # WorldToScreenMatrix: a call to the engine renderer's, a global pointer's.
        g = getter(engine_client, ENGINE_WORLD_TO_SCREEN)
        expect(g, r"lea    rax,\[rip\+0x[0-9a-f]+\]", r"mov    rdi,QWORD PTR \[rax\]",
               r"mov    rax,QWORD PTR \[rdi\]")
        (slot,) = expect(g[3:], r"jmp    QWORD PTR \[rax\+(0x[0-9a-f]+)\]")
        renderer = mem.u64(engine.base + g[0].target)
        self.matrix = self._matrix(renderer, slot // 8)

        # The entity list's GetClientNetworkable(i): where entity i's networkable is.
        self.entities, self.entity_stride = self._entity_array()
        # The client's classes and their fields' offsets.
        g = client.code_until_ret(mem.vfunc(chl, CLIENT_GET_ALL_CLASSES))
        loads = [i for i in g if i.target is not None]
        if not loads:
            raise Unexpected(f"GetAllClasses loads no global: {g}")
        head = mem.u64(client.base + loads[0].target)
        self.netvars = self._netvars(head)
        p = self.netvars.get("DT_TFPlayer")
        if p is None:
            raise Unexpected("no DT_TFPlayer among the client's classes")
        self.f_team = p["m_iTeamNum"]
        self.f_health = p["m_iHealth"]
        self.f_life = p["m_lifeState"]
        self.f_mins = p["m_Collision.m_vecMins"]
        self.f_maxs = p["m_Collision.m_vecMaxs"]
        self.f_class = p.get("m_PlayerClass.m_iClass")
        self.class_names = {}
        self.abs_origin = None
        self.loopback_offset = None
        self.names_at = None
        self.names_checked = None

    def _same_cl(self, g):
        if not g or g[0].target is None or self.engine.base + g[0].target != self.cl:
            raise Unexpected(f"not a getter of the client state: {g}")

    def _matrix(self, renderer, index):
        """Where the renderer keeps the world-to-screen matrix of the view the frame is drawn
        from. Its WorldToScreenMatrix() returns the matrix of the view on top of its stack of
        views while it draws one inside another (a sky box, a mirror), and otherwise its own
        copy, `lea rdx, [rdi+N]`: that copy's the one between frames, and the main view's."""
        g = self.engine.code_until_ret(self.mem.vfunc(renderer, index))
        for i in g:
            m = re.fullmatch(r"lea    r\w+,\[rdi\+(0x[0-9a-f]+)\]", i.text)
            if m:
                return renderer + number(m.group(1))
        raise Unexpected(f"WorldToScreenMatrix: {g}")

    def _entity_array(self):
        """The entity list's array of networkables, by index (CClientEntityList's
        m_EntityCacheInfo): its address and each entry's size, from GetClientNetworkable's
        code: `shl rsi, N; mov rax, [rsi+rdi+array]`."""
        g = self.client.code_until_ret(
            self.mem.vfunc(self.entity_list, LIST_GET_CLIENT_NETWORKABLE), 96)
        text = "\n".join(i.text for i in g)
        shift = re.search(r"shl    r\w+,0x([0-9a-f]+)", text)
        load = re.search(r"mov    rax,QWORD PTR \[r\w+\+r\w+\*1\+(0x[0-9a-f]+)\]", text)
        if not shift or not load:
            raise Unexpected("GetClientNetworkable:\n" + text)
        return self.entity_list + number(load.group(1)), 1 << int(shift.group(1), 16)

    def _netvars(self, head):
        """Each class's fields: {table name: {"m_name" or "m_table.m_name": offset}}, base
        classes' fields flattened into their subclasses'."""
        mem = self.mem
        out = {}

        def walk(table, base, prefix, fields, depth):
            if depth > 8:
                return
            props, count = mem.u64(table + RT_PROPS), mem.i32(table + RT_COUNT)
            if not 0 <= count <= 4096:
                raise Unexpected(f"a RecvTable with {count} props")
            data = mem.lens.read(props, count * RP_SIZE) if count else b""
            for k in range(count):
                name_p, kind = struct.unpack_from("<Qi", data, k * RP_SIZE + RP_NAME)
                sub = struct.unpack_from("<Q", data, k * RP_SIZE + RP_TABLE)[0]
                off = struct.unpack_from("<i", data, k * RP_SIZE + RP_OFFSET)[0]
                name = mem.cstr(name_p)
                if kind == DPT_DATATABLE and sub:
                    if name == "baseclass":
                        walk(sub, base + off, prefix, fields, depth + 1)
                    else:
                        fields.setdefault(prefix + name, base + off)
                        walk(sub, base + off, prefix + name + ".", fields, depth + 1)
                else:
                    fields.setdefault(prefix + name, base + off)

        cc, n = head, 0
        while cc and n < 1024:
            table = mem.u64(cc + CC_TABLE)
            tname = mem.cstr(mem.u64(table + RT_NAME))
            if tname in ("DT_TFPlayer", "DT_TFPlayerResource"):
                fields = {}
                walk(table, 0, "", fields, 0)
                out[tname] = fields
            cc, n = mem.u64(cc + CC_NEXT), n + 1
        return out

    # --- per frame ---

    def networkable(self, index):
        """Entity `index`'s IClientNetworkable, or 0."""
        return self.mem.u64(self.entities + index * self.entity_stride)

    def entity_class(self, net):
        """The entity of the networkable `net`: where the entity starts, its class's name,
        and where in it its dormant flag is (None if not known). The class is found once for
        each vtable, from IClientNetworkable's GetIClientUnknown (0), `lea rax, [rdi-N]`, the
        entity; GetClientClass (2), `lea rax, [rip+class]`; and for players, IsDormant (8),
        `movzx eax, byte [rdi+N]`."""
        mem = self.mem
        vt = mem.u64(net)
        if vt not in self.class_names:
            g = self.client.code_until_ret(mem.u64(vt))
            (back,) = expect(g, r"lea    rax,\[rdi-(0x[0-9a-f]+)\]", r"ret")
            g = self.client.code_until_ret(mem.u64(vt + 8 * NETWORKABLE_GET_CLIENT_CLASS))
            name = None
            if g and g[0].text.startswith("lea    rax,[rip") and g[0].target:
                name = mem.cstr(mem.u64(self.client.base + g[0].target + CC_NAME))
            dormant = None
            if name == "CTFPlayer":
                g = self.client.code_until_ret(mem.u64(vt + 8 * NETWORKABLE_IS_DORMANT))
                for i in g:
                    m = re.fullmatch(r"movzx  eax,BYTE PTR \[rdi\+(0x[0-9a-f]+)\]", i.text)
                    if m:
                        dormant = back + number(m.group(1))
                        break
                else:
                    raise Unexpected(f"IsDormant: {g}")
            self.class_names[vt] = (back, name, dormant)
        back, name, dormant = self.class_names[vt]
        return net - back, name, dormant

    def abs_origin_offset(self, ent):
        """Where an entity keeps the position it's drawn at: GetAbsOrigin() works it out (from
        the positions the server sent, `cl_interp` behind the latest, for smooth movement) and
        returns `lea rax, [rbx+N]`. Found once, from a player."""
        if self.abs_origin is None:
            g = self.client.code_until_ret(self.mem.vfunc(ent, ENTITY_GET_ABS_ORIGIN), 64)
            leas = [i for i in g if re.fullmatch(r"lea    rax,\[r\w+\+0x[0-9a-f]+\]", i.text)]
            if not leas or not g[-1].text.startswith("ret"):
                raise Unexpected(f"GetAbsOrigin: {g}")
            self.abs_origin = operand_offset(leas[-1], r"\+(0x[0-9a-f]+)\]")
        return self.abs_origin

    def player_name(self, index):
        """Player `index`'s name, from the player resource entity's `string_t m_szName[N]`,
        the member right before its networked `m_iPing[N]`, "unconnected" for the slots no one
        has. None if it isn't there."""
        mem = self.mem
        r = self.netvars.get("DT_TFPlayerResource", {})
        ping = r.get("m_iPing")
        n = sum(1 for k in r if k.startswith("m_iPing."))
        if ping is None or not 0 < index < n:
            return None
        ent = self.resource()
        if not ent:
            return None
        names = ent + ping - 8 * n
        try:
            # The last slot is someone's only in a full game of the most players there can be.
            if self.names_checked != ent:
                if mem.cstr(mem.u64(names + 8 * (n - 1))) != "unconnected":
                    return None
                self.names_checked = ent
            name = mem.u64(names + 8 * index)
            return mem.cstr(name, 32) if name else None
        except LensError:
            return None

    def resource(self):
        """The player resource entity, found once among the entities after the players."""
        net = self.networkable(self.names_at) if self.names_at else 0
        if net:
            ent, name, _ = self.entity_class(net)
            if name == "CTFPlayerResource":
                return ent
        self.names_at = None
        for i in range(self.mem.i32(self.cl + self.max_clients) + 1, 2048):
            net = self.networkable(i)
            if net:
                try:
                    ent, name, _ = self.entity_class(net)
                except (LensError, Unexpected):
                    continue
                if name == "CTFPlayerResource":
                    self.names_at = i
                    return ent
        return 0

    def in_game(self):
        return self.mem.i32(self.cl + self.signon) == SIGNON_FULL

    def offline(self):
        """Whether the game's connection is to a server it runs itself."""
        chan = self.mem.u64(self.cl + self.netchan)
        if not chan:
            return False
        if self.loopback_offset is None:
            # CNetChan::IsLoopback() is its remote address's: `add rdi, N` and a jump to
            # netadr_t::IsLoopback(), `cmp dword [rdi], 1` (NA_LOOPBACK).
            g = self.engine.code_until_ret(self.mem.vfunc(chan, NETCHAN_IS_LOOPBACK))
            (offset,) = expect(g, r"add    rdi,(0x[0-9a-f]+)", r"jmp    [0-9a-f]+ .*")
            callee = self.engine.code_until_ret(self.engine.base + int(g[1].text.split()[1], 16))
            expect(callee, r"cmp    DWORD PTR \[rdi\],0x1", r"sete   al", r"ret")
            self.loopback_offset = offset
        return self.mem.i32(chan + self.loopback_offset) == NA_LOOPBACK


@dataclass
class Player:
    index: int
    name: str
    origin: tuple
    mins: tuple
    maxs: tuple
    team: int
    health: int
    max_health: int
    klass: str


def project(m, x, y, z, size):
    """Where the world point (x, y, z) is on a screen of `size`, by the engine's world-to-screen
    matrix `m` (row-major, as VMatrix keeps it), or None if it's behind the camera."""
    w = m[12] * x + m[13] * y + m[14] * z + m[15]
    if w < 0.01:
        return None
    sx = (m[0] * x + m[1] * y + m[2] * z + m[3]) / w
    sy = (m[4] * x + m[5] * y + m[6] * z + m[7]) / w
    return ((sx + 1) / 2 * size[0], (1 - sy) / 2 * size[1])


def players(game):
    """The players to draw: alive, not dormant, not the local one."""
    mem = game.mem
    if not game.in_game():
        return []
    me = mem.i32(game.cl + game.slot) + 1
    count = mem.i32(game.cl + game.max_clients)
    if not 0 < count <= 256:
        return []
    out = []
    for i in range(1, count + 1):
        if i == me:
            continue
        net = game.networkable(i)
        if not net:
            continue
        try:
            ent, klass, dormant = game.entity_class(net)
            if klass != "CTFPlayer" or (dormant is not None and mem.u8(ent + dormant)):
                continue
            origin = game.abs_origin_offset(ent)
            data = mem.lens.read(ent, max(origin, game.f_team, game.f_health, game.f_life,
                                          game.f_mins, game.f_maxs,
                                          game.f_class or 0) + 12)
        except LensError:
            continue
        if data[game.f_life] != LIFE_ALIVE:
            continue
        cls = struct.unpack_from("<i", data, game.f_class)[0] if game.f_class else 0
        name, max_health = CLASSES.get(cls, ("", 0))
        out.append(Player(
            index=i,
            name=game.player_name(i) or name,
            origin=struct.unpack_from("<3f", data, origin),
            mins=struct.unpack_from("<3f", data, game.f_mins),
            maxs=struct.unpack_from("<3f", data, game.f_maxs),
            team=struct.unpack_from("<i", data, game.f_team)[0],
            health=struct.unpack_from("<i", data, game.f_health)[0],
            max_health=max_health,
            klass=name,
        ))
    return out


def frame(game, screen):
    """The shapes for one frame: none unless the game is on a server of its own."""
    if not game.offline():
        return []
    matrix = game.mem.lens.unpack("<16f", game.matrix)
    name_size = max(8.0, screen[1] / 90)
    shapes = []
    for p in players(game):
        # The 2D box around the projected corners of the player's 3D box.
        points = []
        for cx in (p.mins[0], p.maxs[0]):
            for cy in (p.mins[1], p.maxs[1]):
                for cz in (p.mins[2], p.maxs[2]):
                    pt = project(matrix, p.origin[0] + cx, p.origin[1] + cy, p.origin[2] + cz,
                                 screen)
                    if pt is None:
                        break
                    points.append(pt)
        if len(points) < 8:
            continue
        left, right = min(x for x, _ in points), max(x for x, _ in points)
        top, bottom = min(y for _, y in points), max(y for _, y in points)
        w, h = right - left, bottom - top
        if h < 2 or right < 0 or bottom < 0 or left > screen[0] or top > screen[1]:
            continue
        color = RED if p.team == TEAM_RED else BLU
        shapes.append(box(left, top, w, h, color, max(1.0, h / 120)))
        # Health beside it, from the bottom up; overheal past the class's health in blue.
        bar = max(2.0, w / 12)
        full = p.max_health or max(p.health, 1)
        shapes.append(fill(left - bar - 2, top, bar, h, HEALTH_GONE))
        part = min(max(p.health, 0), full) / full
        shapes.append(fill(left - bar - 2, top + h * (1 - part), bar, h * part, HEALTH_BAR))
        if p.health > full:
            over = min((p.health - full) / (full / 2), 1)
            shapes.append(fill(left - bar - 2, top + h * (1 - over), bar, h * over, OVERHEAL))
        label = f"{p.name} {p.health}"
        nx = left + w / 2 - text_width(label, name_size) / 2
        ny = top - name_size - 3
        shadow = max(1.0, name_size / 8)
        shapes.append(text(nx + shadow, ny + shadow, name_size, SHADOW, label))
        shapes.append(text(nx, ny, name_size, NAME_COLOR, label))
    return shapes


def run(lens, rate):
    waiting = None
    while True:
        try:
            pid = lens.process(COMM)
            game = Game(lens)
        except LensError as e:
            if str(e) != waiting:
                print(f"tf2-esp: waiting for the game: {e}", file=sys.stderr)
                waiting = str(e)
            lens.draw([])
            time.sleep(1)
            continue
        print(f"tf2-esp: drawing on PID {pid}", file=sys.stderr)
        waiting = None
        screen = lens.screen
        told = False
        next_frame = time.monotonic()
        try:
            while True:
                shapes = frame(game, screen)
                elsewhere = game.in_game() and not game.offline()
                if elsewhere and not told:
                    print("tf2-esp: on a server elsewhere; drawing nothing", file=sys.stderr)
                told = elsewhere
                lens.draw(shapes)
                next_frame = max(next_frame + 1 / rate, time.monotonic())
                time.sleep(max(0, next_frame - time.monotonic()))
        except LensError as e:
            # Most likely the game ended.
            print(f"tf2-esp: {e}", file=sys.stderr)
            lens.draw([])
            time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description="Box TF2's players in hyperlens's window, "
                                     "in games on a server of the game's own.")
    parser.add_argument("--lens", default=LENS, metavar="PATH",
                        help=f"the lens socket of the hyperlens running TF2 (default {LENS})")
    parser.add_argument("--rate", type=float, default=165, help="frames a second (default 165)")
    opts = parser.parse_args()
    try:
        with Lens(opts.lens) as lens:
            run(lens, opts.rate)
    except (FileNotFoundError, ConnectionRefusedError):
        sys.exit(f"tf2-esp: no hyperlens at {opts.lens}; start TF2 with --lens {opts.lens}")
    except ConnectionError:
        sys.exit("tf2-esp: hyperlens has ended")
    except Unexpected as e:
        sys.exit(f"tf2-esp: the game isn't as this script knows it: {e}")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
