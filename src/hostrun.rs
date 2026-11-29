//! `hyperlens run`: a program of the host's, run in a guest booted from the host's own root.
//!
//! The guest runs the host's kernel (the one running, found in /usr/lib/modules or /boot) and
//! mounts the host's `/` as its root, read-only, through virtio-fs (`root=hostroot
//! rootfstype=virtiofs`), with no initramfs. Its init is a script hyperlens writes into a
//! directory of the run's own (`RunDir`), in the user's runtime directory, which the root shows
//! too: the kernel runs it from there. It lays a tmpfs over the root (overlayfs, from the host's
//! modules), so the guest can write anywhere and none of it reaches the host, moves into that,
//! and starts udev, which loads the drivers the devices need, as on the host. Then it runs the
//! command as the user, with their user and group IDs, home and working directory, on the
//! console, or with `--gui` in a sway session on the screen, and resets the guest when it ends.
//!
//! The run's directory is shared writable as well, as `hlrun`, at the same path: the command's
//! exit status comes back through it, and sway's log goes there. Directories given with `--rw`
//! are shared writable at their own paths, over the overlay, so what the guest writes there
//! lands on the host: a game's library, say.

use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::framebuffer::Mode;
use crate::passt;

/// The tags of the root's and the run directory's file systems.
pub const ROOT_TAG: &str = "hostroot";
pub const RUN_TAG: &str = "hlrun";

/// The init, which runs as root in three steps: `boot` on the host's read-only root, `root`
/// in the overlay, and `session` as the user inside sway. Its settings are in `env`, next to it.
const INIT: &str = r#"#!/bin/bash
# The init of `hyperlens run` (see src/hostrun.rs in hyperlens), written for this run.
set -u
. "${0%/*}/env"
export PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin

# Resets the guest once the console has sent all it was given (TCSADRAIN), with the kernel's
# messages off (even its emergencies), so "Restarting system" doesn't follow the program's
# output; sysrq's reset, which prints regardless, if reboot(2) can't.
restart() {
    sync
    stty "$(stty -g <"$TTY")" <"$TTY" 2>/dev/null
    echo 0 >/proc/sys/kernel/printk
    reboot -ff 2>/dev/null
    echo b >/proc/sysrq-trigger
    sleep 60
}

die() {
    echo "hyperlens run: $*" >"$TTY"
    restart
}

case ${1:-boot} in
boot)
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t tmpfs -o mode=0755 tmpfs /run || die "can't mount a tmpfs on /run"
    modprobe overlay || die "can't load overlayfs: no modules for this kernel ($(uname -r))?"
    mkdir -p /run/hl/upper /run/hl/work /run/hl/root
    mount -t overlay -o lowerdir=/,upperdir=/run/hl/upper,workdir=/run/hl/work overlay \
        /run/hl/root || die "can't lay an overlay over the host's root"
    cd /run/hl/root || die "no overlay"
    mount --move /dev dev && mount --move /proc proc && mount --move /sys sys ||
        die "can't move /dev, /proc and /sys"
    mount -t tmpfs -o mode=0755 tmpfs run || die "can't mount a tmpfs on /run"
    mkdir -p ".$RUN" && mount -t virtiofs "$RUN_TAG" ".$RUN" || die "can't mount $RUN"
    # Onto / itself, as switch_root does, not merely chroot into it: the kernel counts a
    # process whose root isn't the top of its namespace's as chrooted, and refuses it user
    # namespaces, which bwrap needs (Steam, Flatpak).
    mount --move . / || die "can't move the overlay onto /"
    exec chroot . /bin/bash "$RUN/init" root
    ;;
root)
    # /tmp is the host's, under the overlay like the rest: writable, and the guest's writes
    # stay in the guest, but the host's files there are there, such as a working directory.
    mkdir -p /dev/pts /dev/shm
    mount -t devpts -o mode=0620,ptmxmode=0666 devpts /dev/pts
    mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /dev/shm
    ln -sf /proc/self/fd /dev/fd
    ln -sf /proc/self/fd/0 /dev/stdin
    ln -sf /proc/self/fd/1 /dev/stdout
    ln -sf /proc/self/fd/2 /dev/stderr
    # Last, so nothing mounted on /dev/shm hides them.
    for share in "${SHARES[@]}"; do
        tag=${share%%:*} dir=${share#*:}
        mkdir -p "$dir" && mount -t virtiofs "$tag" "$dir" || die "can't mount $dir"
    done
    # The host's name, as the guest is the host's system: programs that tie what they keep to
    # the machine, such as Steam's saved login and Chromium's profile lock, take it for the host.
    echo "${HOST_NAME:-hyperlens}" >/proc/sys/kernel/hostname
    ip link set lo up 2>/dev/null
    # udev loads the drivers for the devices (virtio_gpu, psmouse, virtio_net, ...) and tells
    # libinput and Mesa what they are. Only the kinds of device a program uses are replayed:
    # the host's rules for the rest can take a while, such as NFS's, which waits ten seconds
    # for a mount on each new backing device, and is masked.
    if [ -x /usr/lib/systemd/systemd-udevd ]; then
        mkdir -p /etc/udev/rules.d && ln -sf /dev/null /etc/udev/rules.d/99-nfs.rules
        /usr/lib/systemd/systemd-udevd --daemon 2>/dev/null
        udevadm trigger --type=subsystems --action=add
        udevadm trigger --type=devices --action=add --subsystem-match=pci \
            --subsystem-match=virtio --subsystem-match=serio --subsystem-match=input \
            --subsystem-match=drm --subsystem-match=graphics --subsystem-match=net \
            --subsystem-match=sound --subsystem-match=misc
        udevadm settle --timeout=20
    fi
    if [ -n "$NET" ]; then
        IFS=, read -r addr gateway dns <<<"$NET"
        if ip link set eth0 up && ip addr add "$addr" dev eth0 &&
            ip route add default via "$gateway"; then
            rm -f /etc/resolv.conf
            echo "nameserver $dns" >/etc/resolv.conf
        else
            echo "hyperlens run: couldn't set up eth0" >"$TTY"
        fi
    fi
    runtime=/run/user/$USER_ID
    mkdir -p -m 0700 "$runtime" && chown "$USER_ID:$GROUP_ID" "$runtime"
    user=(setpriv --reuid="$USER_ID" --regid="$GROUP_ID" --init-groups --
        env -i "${ENVIRONMENT[@]}" XDG_RUNTIME_DIR="$runtime")
    if [ -n "$GUI" ]; then
        # The session opens the devices itself (libseat's noop backend), as the user.
        chmod 0666 /dev/dri/* /dev/input/event* 2>/dev/null
        # The program's output goes to the console, which is the user's terminal.
        chown "$USER_ID" "$TTY"
        "${user[@]}" LIBSEAT_BACKEND=noop $RENDERER dbus-run-session -- sway -c "$RUN/sway.conf" \
            >"$RUN/sway.log" 2>&1 </dev/null
        [ -e "$RUN/status" ] || echo "hyperlens run: sway ended; its log is $RUN/sway.log" >"$TTY"
    else
        # A session of its own, with the console as its terminal, so ^C reaches it.
        setsid -c -w "${user[@]}" bash -c 'cd "$1" 2>/dev/null; shift; exec "$@"' -- \
            "$CWD" "${COMMAND[@]}" <"$TTY" >"$TTY" 2>&1
        echo $? >"$RUN/status"
    fi
    restart
    ;;
session)
    cd "$CWD" 2>/dev/null
    "${COMMAND[@]}" </dev/null >"$TTY" 2>&1
    echo $? >"$RUN/status"
    swaymsg exit
    ;;
esac
"#;

/// The sway configuration of a `--gui` run: a black screen with the command's windows on it,
/// and the session's step of the init as the one program it starts.
const SWAY_CONFIG: &str = "\
output * bg #000000 solid_color
default_border none
focus_follows_mouse no
";

/// What a run is: the command and the user it runs as, and what the guest has.
pub struct Plan {
    pub command: Vec<String>,
    pub gui: bool,
    /// With `gui`: the GPU renders in 3D, so sway can too; without it, it draws on the vCPUs.
    pub accelerated: bool,
    pub net: bool,
    /// Host directories shared writable, each with its tag.
    pub writable: Vec<(String, PathBuf)>,
    /// The host's keyboard layout, for sway (`xkb_layout`).
    pub layout: Option<String>,
    /// With `gui`: the screen, whose size and refresh rate sway's output takes (the EDID's
    /// mode, which Linux would otherwise rank below the 60 Hz one of the same size).
    pub screen: Option<Mode>,
}

/// The run's directory, which the guest's init is in. Dropping it removes it.
pub struct RunDir {
    path: PathBuf,
}

impl RunDir {
    /// Makes the directory, in `$XDG_RUNTIME_DIR` (or the temporary directory), and writes the
    /// init and its settings into it.
    pub fn create(plan: &Plan) -> io::Result<Self> {
        let base = match std::env::var_os("XDG_RUNTIME_DIR") {
            Some(dir) if Path::new(&dir).is_dir() => PathBuf::from(dir),
            _ => std::env::temp_dir(),
        };
        let path = base.join(format!("hyperlens-run-{}", std::process::id()));
        // A leftover from a run whose process had the same ID.
        if path.exists() {
            std::fs::remove_dir_all(&path)?;
        }
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let dir = Self { path };
        let init = dir.path.join("init");
        std::fs::write(&init, INIT)?;
        std::fs::set_permissions(&init, std::fs::Permissions::from_mode(0o755))?;
        std::fs::write(dir.path.join("env"), environment(&dir.path, plan)?)?;
        if plan.gui {
            let mut config = SWAY_CONFIG.to_owned();
            if let Some(mode) = plan.screen {
                let Mode { width, height, refresh } = mode;
                config.push_str(&format!("output * mode {width}x{height}@{refresh}Hz\n"));
            }
            if let Some(layout) = &plan.layout {
                config.push_str(&format!("input type:keyboard xkb_layout {layout}\n"));
            }
            config.push_str(&format!("exec /bin/bash {} session\n", init.display()));
            std::fs::write(dir.path.join("sway.conf"), config)?;
        }
        Ok(dir)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The kernel command line that boots the host's root with this run's init.
    pub fn cmdline(&self) -> String {
        format!(
            "root={ROOT_TAG} rootfstype=virtiofs ro init={} quiet loglevel=3 net.ifnames=0",
            self.path.join("init").display()
        )
    }

    /// The command's exit status, if it got to run and end.
    pub fn status(&self) -> Option<u8> {
        let status = std::fs::read_to_string(self.path.join("status")).ok()?;
        status.trim().parse::<u16>().ok().map(|s| s.min(255) as u8)
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The init's settings, as bash assignments.
fn environment(run: &Path, plan: &Plan) -> io::Result<String> {
    // SAFETY: plain syscalls with no arguments.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let home = std::env::var("HOME").unwrap_or_else(|_| "/".into());
    let user = std::env::var("USER").unwrap_or_default();
    let cwd = std::env::current_dir()?;
    let host_name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let mut keep = vec![
        format!("HOME={home}"),
        format!("USER={user}"),
        format!("LOGNAME={user}"),
        format!("SHELL={}", std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".into())),
        "PATH=/usr/local/bin:/usr/bin:/bin".to_owned(),
        format!("TERM={}", std::env::var("TERM").unwrap_or_else(|_| "linux".into())),
    ];
    for name in ["LANG", "LC_ALL", "LANGUAGE", "TZ"] {
        if let Ok(value) = std::env::var(name) {
            keep.push(format!("{name}={value}"));
        }
    }
    let net = if plan.net {
        format!("{}/{},{},{}", passt::GUEST_ADDR, passt::PREFIX_LEN, passt::GATEWAY, passt::DNS)
    } else {
        String::new()
    };
    let shares: Vec<String> =
        plan.writable.iter().map(|(tag, dir)| format!("{tag}:{}", dir.display())).collect();
    let renderer = if plan.accelerated { "" } else { "WLR_RENDERER=pixman" };
    let lines = [
        format!("RUN={}", quote(&run.display().to_string())),
        format!("RUN_TAG={RUN_TAG}"),
        "TTY=/dev/hvc0".to_owned(),
        format!("USER_ID={uid}"),
        format!("GROUP_ID={gid}"),
        format!("HOST_NAME={}", quote(host_name.trim())),
        format!("CWD={}", quote(&cwd.display().to_string())),
        format!("NET={}", quote(&net)),
        format!("GUI={}", if plan.gui { "1" } else { "" }),
        format!("RENDERER={renderer}"),
        format!("SHARES=({})", shares.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ")),
        format!("ENVIRONMENT=({})", keep.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ")),
        format!(
            "COMMAND=({})",
            plan.command.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ")
        ),
    ];
    Ok(lines.join("\n") + "\n")
}

/// `s` quoted for bash: in single quotes, which keep every character but `'` as it is.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The host's running kernel: its release, and the bzImage it boots from, which is
/// `/usr/lib/modules/RELEASE/vmlinuz` on Arch and Fedora, or the `/boot/vmlinuz*` of that
/// release.
pub fn host_kernel() -> io::Result<PathBuf> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let release = release.trim();
    let modules = Path::new("/usr/lib/modules").join(release).join("vmlinuz");
    if modules.is_file() {
        return Ok(modules);
    }
    let mut candidates: Vec<PathBuf> = std::fs::read_dir("/boot")?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("vmlinuz")))
        .collect();
    candidates.sort();
    for path in candidates {
        let Ok(image) = std::fs::read(&path) else { continue };
        if kernel_release(&image).as_deref() == Some(release) {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no bzImage of the running kernel ({release}) in /usr/lib/modules or /boot"),
    ))
}

/// The release a bzImage says it is: the first word of the version string its setup header's
/// `kernel_version` points to (0x200 bytes on).
pub fn kernel_release(image: &[u8]) -> Option<String> {
    let at = u16::from_le_bytes(image.get(0x20e..0x210)?.try_into().ok()?);
    let version = image.get(usize::from(at) + 0x200..)?.split(|&b| b == 0).next()?;
    Some(String::from_utf8_lossy(version).split(' ').next()?.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_for_bash() {
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("it's $HOME"), r"'it'\''s $HOME'");
    }

    #[test]
    fn reads_a_bzimages_release() {
        let mut image = vec![0u8; 0x400];
        image[0x20e..0x210].copy_from_slice(&0x100u16.to_le_bytes());
        image[0x300..0x316].copy_from_slice(b"7.3.5-2-cachyos (b@h)\0");
        assert_eq!(kernel_release(&image).as_deref(), Some("7.3.5-2-cachyos"));
        assert_eq!(kernel_release(&image[..0x20f]), None);
    }

    #[test]
    fn writes_the_init_and_its_settings() {
        let plan = Plan {
            command: vec!["echo".into(), "it's".into()],
            gui: true,
            accelerated: false,
            net: true,
            writable: vec![("hlrw0".into(), "/home/u/games".into())],
            layout: Some("de".into()),
            screen: Some(Mode::new(2560, 1440).unwrap().with_refresh(165).unwrap()),
        };
        let dir = RunDir::create(&plan).unwrap();
        let env = std::fs::read_to_string(dir.path().join("env")).unwrap();
        assert!(env.contains(r"COMMAND=('echo' 'it'\''s')"), "{env}");
        assert!(env.contains("SHARES=('hlrw0:/home/u/games')"), "{env}");
        assert!(env.contains("NET='10.0.2.15/24,10.0.2.2,10.0.2.3'"), "{env}");
        assert!(env.contains("RENDERER=WLR_RENDERER=pixman"), "{env}");
        let sway = std::fs::read_to_string(dir.path().join("sway.conf")).unwrap();
        assert!(sway.contains("xkb_layout de\n") && sway.contains(" session\n"), "{sway}");
        assert!(sway.contains("output * mode 2560x1440@165Hz\n"), "{sway}");
        assert!(dir.cmdline().contains(&format!("init={}/init", dir.path().display())));
        assert_eq!(dir.status(), None);
        std::fs::write(dir.path().join("status"), "3\n").unwrap();
        assert_eq!(dir.status(), Some(3));
        let path = dir.path().to_owned();
        drop(dir);
        assert!(!path.exists());
    }
}
