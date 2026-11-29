#!/usr/bin/env python3
"""Build an ext4 disk image the guest can boot from, holding what mkinitramfs.py would put in an
initramfs: the host's bash and coreutils, the same init, and what `--net`, `--dedicated-cpus`,
`--mouse` and `--add` add.

    scripts/mkdisk.py OUT.img [--size MiB] [--net BZIMAGE] [--dedicated-cpus BZIMAGE]
                      [--mouse BZIMAGE] [--add FILE[:GUEST_PATH]]...
    hyperlens linux BZIMAGE --disk OUT.img

With `--empty` it holds no files at all: a second disk for the guest to mount and keep data on.

Without `--initrd`, hyperlens boots from its first disk (`root=/dev/vda rw`). The kernel needs
virtio_blk and ext4 built in, as most distribution kernels have them. The guest can write the
disk, and what it writes survives it: init syncs and remounts the root read-only before it
resets the guest.

The files are laid out in a temporary directory and `mkfs.ext4 -d` copies them into the image,
so no root is needed, and no mount. They keep the owner they have on the host, which doesn't
matter to the guest's root. There's no /dev/console on the disk: the kernel opens it before it
mounts the disk, and mounts devtmpfs there itself.

The image is sparse: `--size` (by default, room for the files plus 256 MiB) costs only what is
written. An existing OUT is left alone unless `--force` says to replace it.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

import mkinitramfs

FREE_MIB = 256
LABEL = "hyperlens"


class Tree:
    """Writes the guest's files into a directory, as `mkinitramfs.Cpio` writes them into an
    archive."""

    def __init__(self, root):
        self.root = root
        self.bytes = 0

    def _path(self, name):
        return os.path.join(self.root, name)

    def dir(self, name):
        os.makedirs(self._path(name), exist_ok=True)
        os.chmod(self._path(name), 0o755)

    def file(self, name, data, mode=0o755):
        path = self._path(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, mode)
        self.bytes += len(data)

    def symlink(self, name, target):
        os.symlink(target, self._path(name))

    def chardev(self, name, major, minor):
        """Device nodes need root to make; the guest gets them from devtmpfs."""


def main():
    parser = argparse.ArgumentParser(
        description="Build a bootable ext4 disk image from the host's bash and coreutils.")
    parser.add_argument("out", metavar="OUT.img")
    parser.add_argument("--size", type=int, metavar="MiB",
                        help=f"the disk's size (default: the files plus {FREE_MIB} MiB)")
    parser.add_argument("--force", action="store_true", help="replace OUT if it exists")
    parser.add_argument("--empty", action="store_true",
                        help="no files, for a data disk rather than one to boot from")
    mkinitramfs.add_arguments(parser)
    args = parser.parse_args()
    if args.empty and (args.add or args.net or args.dedicated_cpus or args.mouse or args.gpu):
        parser.error("--empty takes no --add, --net, --dedicated-cpus, --mouse or --gpu")

    mkfs = shutil.which("mkfs.ext4") or shutil.which("mkfs.ext4", path="/usr/sbin:/sbin")
    if not mkfs:
        sys.exit("mkdisk: mkfs.ext4 not found; it comes with e2fsprogs")
    if os.path.lexists(args.out) and not args.force:
        sys.exit(f"mkdisk: {args.out} exists; --force replaces it")

    with tempfile.TemporaryDirectory(prefix="mkdisk-") as root:
        tree = Tree(root)
        count = 0 if args.empty else mkinitramfs.write_tree(
            tree, args.add, args.net, args.dedicated_cpus, args.mouse, args.gpu)
        # ext4's metadata and its journal take room of their own, about 5% of a small disk.
        needed = (tree.bytes * 21 // 20 >> 20) + 16
        size = args.size if args.size is not None else needed + FREE_MIB
        if size < needed:
            sys.exit(f"mkdisk: the files need about {needed} MiB; --size {size} is too small")
        if args.force and os.path.lexists(args.out):
            os.remove(args.out)
        with open(args.out, "xb") as f:
            f.truncate(size << 20)
        result = subprocess.run(
            [mkfs, "-q", "-F", "-L", LABEL, "-E", "root_owner=0:0", "-d", root, args.out],
            capture_output=True, text=True)
        if result.returncode != 0:
            os.remove(args.out)
            sys.exit(f"mkdisk: mkfs.ext4 failed:\n{result.stderr}")

    print(f"{args.out}: {count} files, {tree.bytes >> 20} MiB of {size} MiB")


if __name__ == "__main__":
    main()
