#!/usr/bin/env bash
# Run Doom in a hyperlens guest, on the guest's screen: in a window, or with --display-socket
# on a socket for `hyperlens view`.
#
# It's fbDOOM (the original source ported to the Linux framebuffer), which draws to /dev/fb0 and
# reads the keyboard from the console. It's built with debug symbols and without PIE, so gdb can
# use its symbols as they are, and the Freedoom game data is fetched. Both are pinned and cached
# in target/doom; then it puts them on a fresh disk image (target/doom/disk.img, built by
# scripts/mkdisk.py on every run, so what the guest writes there lasts until the next run) and
# boots from it. Saved games and Doom's settings go on a second disk, target/doom/saves.img,
# made once and kept: delete it to start over.
#
#     scripts/doom.sh [HYPERLENS_OPTION]...      # e.g. --gdb 1234, --display-socket PATH
#
# HYPERLENS_KERNEL picks the kernel (default /boot/vmlinuz-linux, or else the running kernel in
# /boot). DOOM_ARGS are Doom's options.
set -euo pipefail

FBDOOM_REPO=https://github.com/maximevince/fbDOOM.git
FBDOOM_COMMIT=e52885ff8a4cba99586c33b09339a9a56a69c041
FREEDOOM_URL=https://github.com/freedoom/freedoom/releases/download/v0.13.0/freedoom-0.13.0.zip
FREEDOOM_SHA256=3f9b264f3e3ce503b4fb7f6bdcb1f419d93c7b546f4df3e874dd878db9688f59

root=$(cd "$(dirname "$0")/.." && pwd)
cache=$root/target/doom
mkdir -p "$cache"
source "$root/scripts/guest-kernel.sh"
guest_kernel doom.sh drivers/virtio/virtio_pci drivers/block/virtio_blk fs/ext4/ext4

# A window, unless the screen goes to a socket instead.
screen=(--display)
for arg; do
    [[ $arg == --display || $arg == --display-socket ]] && screen=()
done

src=$cache/fbdoom
binary=$src/fbdoom/fbdoom
if [[ ! -x $binary ]]; then
    echo "doom.sh: building fbDOOM" >&2
    rm -rf "$src"
    git init -q "$src"
    git -C "$src" fetch -q --depth 1 "$FBDOOM_REPO" "$FBDOOM_COMMIT"
    git -C "$src" checkout -q FETCH_HEAD
    # Static, so the disk needs no libraries; its code predates C23's bool keywords.
    if ! make -C "$src/fbdoom" -j"$(nproc)" NOSDL=1 LDFLAGS="-static -Wl,--gc-sections" \
        CC="cc -std=gnu17 -no-pie -fno-omit-frame-pointer" >"$cache/fbdoom-build.log" 2>&1; then
        cat "$cache/fbdoom-build.log" >&2
        exit 1
    fi
fi
# The text version doom.sh used to build as well, and its build logs.
rm -rf "$cache/doom-ascii" "$cache/doom-ascii-build.log" "$cache/build.log"

wad=$cache/freedoom1.wad
if [[ ! -f $wad ]]; then
    zip=$cache/freedoom.zip
    echo "doom.sh: downloading Freedoom" >&2
    curl -fsSL -o "$zip" "$FREEDOOM_URL"
    echo "$FREEDOOM_SHA256  $zip" | sha256sum -c --quiet
    unzip -q -o -j "$zip" '*/freedoom1.wad' -d "$cache"
    rm "$zip"
fi

disk=$cache/disk.img
"$root/scripts/mkdisk.py" "$disk" --force --add "$binary" --add "$wad:/root/freedoom1.wad" \
    >/dev/null
rm -f "$cache/initramfs.cpio"  # what doom.sh booted before it used a disk
saves=$cache/saves.img
[[ -f $saves ]] || "$root/scripts/mkdisk.py" "$saves" --empty --size 32 >/dev/null

# The saves disk goes on /mnt, where fbDOOM keeps its files (/mnt/.fdoom.tar/). It's written
# through at once, since closing the window or quitting with the escape key ends hyperlens
# without the guest syncing. fbDOOM finds the screen's keyboard itself, through /dev/tty0.
run="mkdir -p /mnt && mount -o sync /dev/vdb /mnt && cd /root"
run+=" && fbdoom -iwad freedoom1.wad ${DOOM_ARGS-}"

cargo build -q --release --manifest-path "$root/Cargo.toml"
exec "$root/target/release/hyperlens" linux "$kernel" --disk "$disk" --disk "$saves" \
    --mem 1024 "${screen[@]}" "$@" --run "$run"
