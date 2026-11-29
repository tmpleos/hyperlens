# Sourced by the scripts that boot a game from a disk: picks the guest's kernel and checks that
# it has what the guest needs built in.
#
#     guest_kernel SCRIPT DRIVER...     # sets $kernel, or exits
#
# HYPERLENS_KERNEL picks the kernel; without it /boot/vmlinuz-linux, or else the kernel in /boot
# that's running now (distros name kernels differently). DRIVERs are paths in modules.builtin
# without kernel/ and .ko (fs/ext4/ext4). The guest mounts its root from a virtio disk before it
# could load a module, so those have to be built in. Its modules.builtin says, when the kernel's
# version is known and its modules are installed; otherwise the kernel's own error has to do.
guest_kernel() {
    local script=$1 candidate version builtin driver
    shift
    kernel=${HYPERLENS_KERNEL:-/boot/vmlinuz-linux}
    if [[ -z ${HYPERLENS_KERNEL-} && ! -f $kernel ]]; then
        for candidate in /boot/vmlinuz-*; do
            if [[ $(file -bL "$candidate" 2>/dev/null) == *", version $(uname -r) "* ]]; then
                kernel=$candidate
                break
            fi
        done
    fi
    if [[ ! -f $kernel ]]; then
        echo "$script: no kernel at $kernel; set HYPERLENS_KERNEL to a bzImage" >&2
        exit 1
    fi
    version=$(file -bL "$kernel" 2>/dev/null | sed -n 's/.*, version \([^ ]*\) .*/\1/p')
    builtin=/usr/lib/modules/$version/modules.builtin
    if [[ -n $version && -f $builtin ]]; then
        for driver; do
            if ! grep -qx "kernel/$driver.ko" "$builtin"; then
                echo "$script: $kernel ($version) doesn't have ${driver##*/} built in; set" \
                    "HYPERLENS_KERNEL to another bzImage" >&2
                exit 1
            fi
        done
    fi
}
