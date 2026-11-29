#!/usr/bin/env bash
# Run AssaultCube, the free first-person shooter, in a hyperlens guest, on the guest's screen: in
# a window, or with --display-socket on a socket for `hyperlens view`.
#
# Without a GPU the guest draws with Mesa's software renderer, llvmpipe: SDL2 opens the screen
# through KMS, on the DRM device (/dev/dri/card0) that the kernel's simpledrm makes of the
# framebuffer, and Mesa renders into it through GBM (kms_swrast). With --virgl it draws on the
# host's GPU: the DRM device is virtio_gpu's, and Mesa's virgl driver sends the game's OpenGL to
# virglrenderer on the host (--gpu gives it the virtio GPU without 3D, and llvmpipe). virtio_gpu
# shows only XRGB8888 framebuffers, and SDL makes ARGB8888 ones, so with either the game gets
# scripts/kms-xrgb.c preloaded, which makes them XRGB8888. The official Linux release is
# fetched, pinned and cached in target/assaultcube, and put on a disk image
# (target/assaultcube/disk.img) with the libraries it needs from the host: SDL2, SDL2_image,
# OpenAL, libvorbis, X11's client library, and Mesa's. The disk is rebuilt when this script or
# the scripts building it change. The game's settings go on a second disk,
# target/assaultcube/home.img, made once and kept: delete it to start over.
#
#     scripts/assaultcube.sh [HYPERLENS_OPTION]...    # e.g. --virgl, --cpus 8,
#                                                     # --screen 2560x1440, --display-socket PATH
#
# The game plays at the screen's size: 640x400, or --screen's. hyperlens opens a lens on
# target/assaultcube/lens for scripts/assaultcube-esp.py, unless it's given --lens PATH.
#
# HYPERLENS_KERNEL picks the kernel (default /boot/vmlinuz-linux, or else the running kernel in
# /boot). AC_ARGS are the game's options.
set -euo pipefail

AC_URL=https://github.com/assaultcube/AC/releases/download/v1.3.0.2/AssaultCube_v1.3.0.2_LockdownEdition_RC1.tar.bz2
AC_SHA256=9b3118e7929253f0114fa06cad8310faab646d177b4660406011152f34086b55

root=$(cd "$(dirname "$0")/.." && pwd)
cache=$root/target/assaultcube
mkdir -p "$cache"
source "$root/scripts/guest-kernel.sh"
guest_kernel assaultcube.sh drivers/virtio/virtio_pci drivers/block/virtio_blk fs/ext4/ext4 \
    drivers/gpu/drm/sysfb/simpledrm

# A window, unless the screen goes to a socket instead.
screen=(--display)
# A lens for scripts/assaultcube-esp.py, unless one is asked for.
lens=(--lens "$cache/lens")
gpu=
size=640x400
previous=
for arg; do
    [[ $arg == --display || $arg == --display-socket ]] && screen=()
    [[ $arg == --gpu || $arg == --virgl ]] && gpu=1
    [[ $arg == --lens ]] && lens=()
    [[ $previous == --screen ]] && size=$arg
    previous=$arg
done
if [[ ! $size =~ ^([0-9]+)x([0-9]+)$ ]]; then
    echo "assaultcube.sh: --screen: WIDTHxHEIGHT, not $size" >&2
    exit 1
fi
width=${BASH_REMATCH[1]} height=${BASH_REMATCH[2]}

game=$cache/game
client=$game/bin_unix/linux_64_client
if [[ ! -x $client ]]; then
    tarball=$cache/assaultcube.tar.bz2
    echo "assaultcube.sh: downloading AssaultCube" >&2
    curl -fsSL -o "$tarball" "$AC_URL"
    echo "$AC_SHA256  $tarball" | sha256sum -c --quiet
    rm -rf "$game"
    mkdir -p "$game"
    tar -xjf "$tarball" -C "$game"
    rm "$tarball"
fi

# Where the host's loader finds a library: its ld.so.cache entry for 64-bit x86. awk reads to
# the end, since ldconfig dies of SIGPIPE if it stops early, and pipefail would end the script.
host_lib() {
    /sbin/ldconfig -p | awk -v name="$1" '$1 == name && /x86-64/ && !found { print $NF; found = 1 }'
}

missing=$(ldd "$client" | awk '/not found/ { print $1 }')
if [[ -n $missing ]]; then
    echo "assaultcube.sh: the host lacks libraries the game needs:" $missing >&2
    exit 1
fi

disk=$cache/disk.img
built_from=("$0" "$root/scripts/mkdisk.py" "$root/scripts/mkinitramfs.py"
    "$root/scripts/kms-xrgb.c" "$client")
stale=
for source in "${built_from[@]}"; do
    [[ -f $disk && $disk -nt $source ]] || stale=1
done
if [[ -n $stale ]]; then
    echo "assaultcube.sh: building the disk" >&2
    cc -O2 -shared -fPIC -o "$cache/kms-xrgb.so" "$root/scripts/kms-xrgb.c"
    add=(--add "$client:/opt/ac/bin_unix/linux_64_client"
        --add "$cache/kms-xrgb.so:/opt/ac/kms-xrgb.so")
    while IFS= read -r -d '' file; do
        add+=(--add "$file:/opt/ac/${file#"$game/"}")
    done < <(find "$game/config" "$game/packages" "$game/mods" "$game/bot" -type f -print0)
    # What's loaded with dlopen, so ldd doesn't see it: SDL3 when SDL2 is sdl2-compat, which
    # runs on it; SDL's KMS and input pieces (it finds input devices through libudev, which
    # needs no udev daemon for that); and Mesa's EGL, GBM, software and virgl drivers.
    for name in libSDL3.so.0 libEGL.so.1 libEGL_mesa.so.0 libgbm.so.1 libdrm.so.2 libudev.so.1; do
        lib=$(host_lib "$name")
        if [[ -n $lib ]]; then
            add+=(--add "$lib:$lib")
        elif [[ $name != libSDL3.so.0 ]]; then
            echo "assaultcube.sh: the host has no $name" >&2
            exit 1
        fi
    done
    libdir=$(dirname "$(host_lib libgbm.so.1)")
    for file in "$libdir/dri/kms_swrast_dri.so" "$libdir/dri/swrast_dri.so" \
        "$libdir/dri/virtio_gpu_dri.so" "$libdir/gbm/dri_gbm.so" \
        /usr/share/glvnd/egl_vendor.d/50_mesa.json; do
        if [[ ! -f $file ]]; then
            echo "assaultcube.sh: the host has no $file (Mesa's)" >&2
            exit 1
        fi
        add+=(--add "$file:$file")
    done
    "$root/scripts/mkdisk.py" "$disk" --force --mouse "$kernel" --gpu "$kernel" "${add[@]}" \
        >/dev/null
fi
home=$cache/home.img
[[ -f $home ]] || "$root/scripts/mkdisk.py" "$home" --empty --size 64 >/dev/null

# The home disk goes on /mnt, the game's home directory for settings and logs. It's written
# through at once, since closing the window ends hyperlens without the guest syncing. There's
# no sound card, so SDL and OpenAL get their silent drivers.
run="mkdir -p /mnt && mount -o sync /dev/vdb /mnt && cd /opt/ac"
[[ -n $gpu ]] && run+=" && export LD_PRELOAD=/opt/ac/kms-xrgb.so"
run+=" && SDL_VIDEODRIVER=kmsdrm SDL_AUDIODRIVER=dummy ALSOFT_DRIVERS=null"
run+=" ./bin_unix/linux_64_client --home=/mnt --init -w$width -h$height -t1 ${AC_ARGS-}"

cargo build -q --release --manifest-path "$root/Cargo.toml"
exec "$root/target/release/hyperlens" linux "$kernel" --disk "$disk" --disk "$home" \
    --mem 2048 --cpus 4 "${screen[@]}" "${lens[@]}" "$@" --run "$run"
