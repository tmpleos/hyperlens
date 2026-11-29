# Setting up the guest

[← hyperlens](../README.md)

## Running your own programs

`mkinitramfs.py --add` copies more programs or files into the initramfs, with the shared
libraries they load: a path, or the name of a program on the host's `PATH`. Programs go to
`/usr/bin` and other files to `/root`, unless `:GUEST_PATH` says where. `--run` then runs a
command in the guest instead of the shell, and the guest reboots when it ends, which ends
hyperlens:

```sh
scripts/mkinitramfs.py /tmp/initramfs.cpio --add ./myprog --add data.bin:/root/data.bin
hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio --run 'myprog /root/data.bin'
```

The command goes to the guest on the kernel command line, hex-encoded, so anything a shell
takes works, pipes and quotes too, up to about 900 bytes. Only the files and their libraries are
copied: an interpreter's modules, or a program's data files, need an `--add` of their own.

## Networking

With `--net` the guest gets a network card whose cable runs to passt, a user-mode network stack
that hyperlens starts on the other end of a socket pair. No root is needed: the guest's TCP, UDP
and ICMP become ordinary sockets of passt's, so the guest reaches whatever the host can. The
addresses are fixed, as in QEMU's user networking: the guest is 10.0.2.15/24, its gateway
10.0.2.2 is also the host's own loopback (a server on the host's 127.0.0.1:8000 is the guest's
10.0.2.2:8000), and 10.0.2.3 forwards DNS to the host's resolver. IPv4 only.

Most distribution kernels build `virtio_net` as a module, so `mkinitramfs.py --net BZIMAGE`
copies it in, with the modules it depends on, from the host's `/lib/modules` for that kernel's
version, plus `ip` and `insmod`. Init loads them and sets `eth0` up from the `hyperlens.net=`
option `--net` adds to the kernel command line:

```sh
scripts/mkinitramfs.py /tmp/initramfs.cpio --net /boot/vmlinuz-linux
hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio --net \
    --run 'exec 3<>/dev/tcp/example.com/80; printf "HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n" >&3; head -1 <&3'
```

The test initramfs has no `curl`, but bash's `/dev/tcp` does for a quick check, and
`--add curl` adds it (HTTPS also needs the CA certificates: `--add /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt`).

## Disks

`--disk FILE` gives the guest a virtio disk whose sectors are FILE's bytes, read and written in
place as the guest asks; `:ro` makes it read-only. Linux has `virtio_blk` built in on most
distribution kernels, so no module is needed. hyperlens locks the file while it runs (shared
with `:ro`), so a second one can't write it at the same time.

`scripts/mkdisk.py` builds an ext4 image holding what `mkinitramfs.py` would put in an
initramfs, with the same `--add` and `--net` options, and the guest boots from it: without
`--initrd`, hyperlens adds `root=/dev/vda rw` to the kernel command line (unless `--append` names
a `root=`). It needs `mkfs.ext4` (e2fsprogs) but no root, and the kernel needs ext4 built in.
The image is sparse, `--size MiB` big (the files plus 256 MiB by default); what the guest writes
stays on it, since init syncs and remounts the root read-only before it resets the guest:

```sh
scripts/mkdisk.py /tmp/disk.img --add curl
hyperlens linux /boot/vmlinuz-linux --disk /tmp/disk.img
```

A disk can also be raw data next to an initramfs, as `/dev/vda` here:

```sh
hyperlens linux /boot/vmlinuz-linux --initrd /tmp/initramfs.cpio --disk data.bin:ro \
    --run 'head -c 64 /dev/vda | od -c'
```
