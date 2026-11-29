# Games

[← hyperlens](../README.md)

## Running Doom

`scripts/doom.sh` runs Doom in the guest, in a window. It builds
[fbDOOM](https://github.com/maximevince/fbDOOM), the original Doom source ported to the Linux
framebuffer, statically linked, and fetches the free [Freedoom](https://freedoom.github.io) game
data, both pinned and cached in `target/doom`, then puts them on a disk image
(`target/doom/disk.img`, rebuilt by `scripts/mkdisk.py` on every run) and boots from it. Saved
games and settings go on a second disk, `target/doom/saves.img`, which is made once (`mkdisk.py
--empty`) and kept between runs; delete it to start over. The kernel needs virtio_blk and ext4
built in. Its options go to hyperlens:

```sh
scripts/doom.sh                          # HYPERLENS_KERNEL picks the kernel
scripts/doom.sh --gdb 1234               # to debug it from another terminal
scripts/doom.sh --display-socket PATH    # no window: hyperlens view PATH shows it
```

fbDOOM draws to `/dev/fb0`, the 640x400 screen being exactly Doom's 320x200 doubled, and reads
the window's keys from the console keyboard in raw mode, so the keymap doesn't matter. The keys
are Doom's: the arrows move, Ctrl fires, Space opens doors and Esc shows the menu. Quit Game in
the menu ends it and the guest. `DOOM_ARGS` go to it (`DOOM_ARGS="-warp 1 1"` skips the menu
and starts the first level).

`scripts/doom-health.py [VALUE]` sets the player's health in a Doom started with
`scripts/doom.sh --gdb 1234`, from the host, while it runs: with `hyperlens monitor` (see
[Looking inside the guest kernel](debugging.md#looking-inside-the-guest-kernel)) it reads the player's map
object pointer in the `fbdoom` process and writes both healths there (1337 by default), at the
addresses fbDOOM's debug information gives. No gdb attaches, and nothing runs in the guest.

fbDOOM is built with debug information and without PIE, so gdb takes its symbols as they are.
Stop the guest in Doom's process with a system call breakpoint, then read its state, change it,
or watch it:

```
$ gdb -ex 'target remote :1234' target/doom/fbdoom/fbdoom/fbdoom
(gdb) monitor break-syscall clock_nanosleep fbdoom
(gdb) continue
syscall breakpoint 1: fbdoom (PID 69) calls clock_nanosleep(CLOCK_REALTIME, 0, {tv_sec=0, tv_nsec=1000000}, NULL)
(gdb) monitor delete-syscall all
(gdb) print players[0].health
$1 = 100
(gdb) watch -l players[0].health
(gdb) set var players[0].mo->health = 1337
(gdb) set var players[0].health = 1337
(gdb) continue
```

The watch is four aligned bytes, so it's a debug register and costs nothing while Doom runs; it
stops the guest when something hurts the player, and `bt` then shows what did. The player's
health is its map object's, `mo->health`; `players[0].health` is the copy the status bar shows,
in three digits, so 1337 reads 337%.

## Running AssaultCube

`scripts/assaultcube.sh` runs [AssaultCube](https://assault.cubers.net), a free first-person
shooter in OpenGL, in the guest, in a window. It fetches the official Linux release, pinned and
cached in `target/assaultcube`, and puts it on a disk image with the libraries it needs from the
host: SDL2, SDL2_image, OpenAL, libvorbis, libX11 and Mesa (on Arch, `sdl2-compat sdl2_image
openal libvorbis libx11 mesa`). The disk is rebuilt when the scripts that make it change. The
game's settings go on a second disk, `target/assaultcube/home.img`, kept between runs; delete it
to start over. The kernel needs virtio_blk, ext4 and simpledrm built in. Its options go to
hyperlens, after the script's own `--mem 2048 --cpus 4`:

```sh
scripts/assaultcube.sh                          # HYPERLENS_KERNEL picks the kernel
scripts/assaultcube.sh --cpus 8                 # more cores for the renderer
scripts/assaultcube.sh --virgl                  # rendered on the host's GPU
scripts/assaultcube.sh --virgl --screen 2560x1440   # the game plays at the screen's size
scripts/assaultcube.sh --display-socket PATH    # no window: hyperlens view PATH shows it
```

Without `--gpu` or `--virgl` there's no GPU: the kernel's simpledrm makes the framebuffer a DRM
device, SDL opens it through KMS, and Mesa's llvmpipe renders on the vCPUs, through GBM, into
the 640x400 screen (the game plays at the screen's size, `--screen`'s if given). The game holds
its 200 frames per second cap on `ac_origin`, using about three host cores. There's no sound
card, so it plays silently. A bot match on `ac_africa` runs at about 130 frames per second on
the 4 vCPUs.

With `--virgl` Mesa's virgl driver renders on the host's GPU through the virtio GPU (see
[OpenGL](how-it-works.md#opengl-virgl)), and the game runs at the screen's 60 frames per second, as SDL
waits for each page flip; `--gpu` gives it the virtio GPU without 3D, and llvmpipe. Linux's
virtio_gpu shows only XRGB8888 framebuffers, and SDL 3's KMSDRM backend makes ARGB8888 ones,
which the kernel takes and then refuses to show (`SETCRTC` fails with EINVAL, under QEMU's
virtio-gpu-gl too). So with either the game gets `scripts/kms-xrgb.c` preloaded, which makes the
framebuffers XRGB8888 as they're made: the layout is the same, and the screen ignores alpha
anyway.

Click in the window to give the game the mouse, and Ctrl+Alt to take it back (see
[Keyboard and mouse](how-it-works.md#keyboard-and-mouse)): the mouse aims, the left button fires, and W, A, S and D move. The
disk has psmouse for it (`mkdisk.py --mouse`). Starting a match takes the menus: Singleplayer, a
game mode, the bots' skill and a map. T then `/quit` and Enter ends the game and the guest, and
saves its settings; closing the window doesn't. `AC_ARGS` go to the game.

`scripts/assaultcube-esp.py` draws a box around each bot (and other player) in the window, from
the host, while the game runs: red for enemies, green for teammates, with its name above it and
its health beside it. Holding the mouse's forward side button ("mouse 5") in the window, while
it has the mouse, turns the player to the enemy nearest the crosshair (within `--aim-fov`
degrees, 60 by default) and keeps it there, its box yellow. It works through the
[lens](lens.md#drawing-over-the-screen-from-the-host) that `scripts/assaultcube.sh` opens on
`target/assaultcube/lens` (unless it's given `--lens` itself): every frame it reads the game's
players and the matrix it projects the world onto the screen with, projects each player's feet
and the top of its head, and draws the box between them; aiming writes the player's yaw and
pitch, worked out as the game's own bots work theirs. Nothing stops the guest, and nothing runs
in it:

```sh
scripts/assaultcube.sh --virgl          # start a bot match
scripts/assaultcube-esp.py              # in another terminal; Ctrl-C takes the boxes off
```

The game isn't PIE, so its globals (`players`, `player1`, `mvpmatrix`, ...) come from its symbol
table. Its debug information covers only ENet, so the offsets in a player come from
AssaultCube 1.3.0.2's source, laid out by the compiler, and checked against the game's own
code (its constructor sets the radius, health and team at those offsets) and in play. There's
no looking through walls: it boxes, and turns to, enemies behind them
too.

## Running Team Fortress 2

TF2 runs through Steam with `hyperlens run`, its library writable so updates and settings stay,
on a 165 Hz monitor here:

```sh
hyperlens run --gui --vulkan --net --mem 8192 --cpus 8 --screen 2560x1440@165 \
    --rw ~/.local/share/Steam --rw ~/.steam -- steam -applaunch 440
```

Ctrl+Alt+F makes the window fullscreen. TF2's 64-bit Linux build renders through DXVK on Venus
by default, at 90 to 130 FPS in game (its own counter, `cl_showfps 1`); with `-gl` after `440`
it renders through OpenGL on virgl instead, at about 200. On first start Steam pre-compiles its
Vulkan shaders, in `fossilize_replay` processes, unless Shader Pre-Caching is off.

`scripts/tf2-esp.py` draws a box around each player of a Team Fortress 2 game in the window,
from the host, through the [lens](lens.md#drawing-over-the-screen-from-the-host): red or blue for the
team, with the name and health above it and a health bar beside it, through walls too. Only in
a game the game hosts itself: it draws nothing unless its connection to the server is the
loopback one (`map ctf_2fort` in the console, then `tf_bot_add 8` for bots). It only reads:

```sh
hyperlens run --gui --net --mem 8192 --cpus 8 --screen 2560x1440@165 --lens target/tf2/lens \
    --rw ~/.local/share/Steam --rw ~/.steam -- steam -applaunch 440 -gl
scripts/tf2-esp.py                  # in another terminal; Ctrl-C takes the boxes off
```

TF2's libraries export only `CreateInterface`, and change with each update, so the script
finds everything anew each time from the game's own code, disassembled with objdump: where
the lens's `M` says client.so and engine.so are mapped, the interfaces their
`CreateInterface` lists, the engine client's getters (the local player, whether it's in a game,
its network channel, the world-to-screen matrix the frame was drawn with), the entity list's
array, each entity's class, dormant flag and drawn position (`GetAbsOrigin`, which moves as
smoothly as the model, `cl_interp` behind the server), and the offsets of the fields the server
sends, from the client's class tables. Players' names come from the player resource entity.
