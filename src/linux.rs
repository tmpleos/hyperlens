//! Loading a Linux `bzImage` with the x86 64-bit boot protocol.
//!
//! See the kernel's Documentation/arch/x86/boot.rst. The loader copies the protected-mode kernel to
//! 1 MiB, puts the initrd as high as the kernel allows, and fills in the "zero page" (`struct
//! boot_params`) with the command line, the initrd and an e820 memory map, and the framebuffer
//! if there is one (see `framebuffer`). The vCPU then enters the kernel's 64-bit entry point
//! with `rsi` pointing at the zero page.

use thiserror::Error;

use crate::framebuffer::{self, FRAMEBUFFER_ADDR};
use crate::memory::{GuestMemory, MemoryError, PAGE_SIZE, RamRange};

pub const ZERO_PAGE_ADDR: u64 = 0x7000;
pub const CMDLINE_ADDR: u64 = 0x20000;
pub const KERNEL_ADDR: u64 = 0x10_0000;
/// The 64-bit entry point sits 0x200 bytes into the protected-mode kernel.
const ENTRY_64_OFFSET: u64 = 0x200;

/// Start of the legacy VGA and BIOS hole, which isn't RAM on a PC.
const LOW_RAM_END: u64 = 0x9_fc00;
const BIOS_START: u64 = 0xf_0000;

/// The oldest protocol with `xloadflags`, which says whether the 64-bit entry point exists.
const MIN_PROTOCOL: u16 = 0x020c;
const HDRS_MAGIC: &[u8; 4] = b"HdrS";
const XLF_KERNEL_64: u16 = 1 << 0;
const LOADER_UNDEFINED: u8 = 0xff;

const E820_RAM: u32 = 1;
const E820_RESERVED: u32 = 2;
const E820_MAX_ENTRIES: usize = 128;

/// `screen_info.orig_video_isVGA` for a linear framebuffer set up through VESA, which Linux
/// takes as it is. EFI's type would also work, but brings EFI quirks.
const VIDEO_TYPE_VLFB: u8 = 0x23;
/// `screen_info.capabilities`: don't apply the quirks for known machines' firmware.
const VIDEO_CAPABILITY_SKIP_QUIRKS: u32 = 1 << 0;
/// A VESA framebuffer's `lfb_size` counts 64 KiB units.
const VLFB_SIZE_UNIT: usize = 64 << 10;

/// Offsets into `struct screen_info`, at the start of the zero page.
mod si {
    pub const ORIG_VIDEO_IS_VGA: usize = 0x0f;
    pub const LFB_WIDTH: usize = 0x12;
    pub const LFB_HEIGHT: usize = 0x14;
    pub const LFB_DEPTH: usize = 0x16;
    pub const LFB_BASE: usize = 0x18;
    pub const LFB_SIZE: usize = 0x1c;
    pub const LFB_LINELENGTH: usize = 0x24;
    /// Size and position in bits of red, green, blue and the unused byte, one byte each.
    pub const COLOR_LAYOUT: usize = 0x26;
    pub const CAPABILITIES: usize = 0x36;
}

/// Offsets into `struct boot_params` (the zero page), whose setup header part mirrors the image.
mod bp {
    pub const E820_ENTRIES: usize = 0x1e8;
    pub const SETUP_HEADER: usize = 0x1f1;
    pub const SETUP_SECTS: usize = 0x1f1;
    pub const BOOT_FLAG: usize = 0x1fe;
    pub const JUMP: usize = 0x200;
    pub const HEADER: usize = 0x202;
    pub const VERSION: usize = 0x206;
    pub const TYPE_OF_LOADER: usize = 0x210;
    pub const RAMDISK_IMAGE: usize = 0x218;
    pub const RAMDISK_SIZE: usize = 0x21c;
    pub const CMD_LINE_PTR: usize = 0x228;
    pub const INITRD_ADDR_MAX: usize = 0x22c;
    pub const KERNEL_ALIGNMENT: usize = 0x230;
    pub const XLOADFLAGS: usize = 0x236;
    pub const CMDLINE_SIZE: usize = 0x238;
    pub const PREF_ADDRESS: usize = 0x258;
    pub const INIT_SIZE: usize = 0x260;
    /// Where the fields after the setup header begin; the header can't extend past this.
    pub const SETUP_HEADER_LIMIT: usize = 0x290;
    pub const E820_TABLE: usize = 0x2d0;
}

#[derive(Debug, Error)]
pub enum LinuxError {
    #[error("not a bzImage (no \"HdrS\" boot header)")]
    NotBzImage,
    #[error("boot protocol {major}.{minor:02} is too old; need 2.12 or newer", major = .0 >> 8, minor = .0 & 0xff)]
    ProtocolTooOld(u16),
    #[error("kernel has no 64-bit entry point (not built for x86-64?)")]
    No64BitEntry,
    #[error("kernel image is truncated")]
    Truncated,
    #[error("command line is {len} bytes; this kernel accepts at most {max}")]
    CmdlineTooLong { len: usize, max: usize },
    #[error(
        "{have} MiB of guest memory is too little for this kernel and initrd; need at least {need} MiB",
        have = .have >> 20, need = .need.div_ceil(1 << 20)
    )]
    TooLittleMemory { need: u64, have: u64 },
    #[error(transparent)]
    Memory(#[from] MemoryError),
}

/// The parts of the bzImage setup header the loader needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupHeader {
    pub setup_sects: u8,
    pub version: u16,
    pub initrd_addr_max: u32,
    pub kernel_alignment: u32,
    pub cmdline_size: u32,
    pub pref_address: u64,
    pub init_size: u32,
    /// Length of the setup header in bytes, starting at offset 0x1f1.
    header_len: usize,
}

fn le<const N: usize>(image: &[u8], off: usize) -> Result<[u8; N], LinuxError> {
    image.get(off..off + N).and_then(|b| b.try_into().ok()).ok_or(LinuxError::Truncated)
}

fn u16_at(image: &[u8], off: usize) -> Result<u16, LinuxError> {
    le(image, off).map(u16::from_le_bytes)
}

fn u32_at(image: &[u8], off: usize) -> Result<u32, LinuxError> {
    le(image, off).map(u32::from_le_bytes)
}

fn u64_at(image: &[u8], off: usize) -> Result<u64, LinuxError> {
    le(image, off).map(u64::from_le_bytes)
}

impl SetupHeader {
    pub fn parse(image: &[u8]) -> Result<Self, LinuxError> {
        if image.get(bp::HEADER..bp::HEADER + 4) != Some(HDRS_MAGIC)
            || u16_at(image, bp::BOOT_FLAG)? != 0xaa55
        {
            return Err(LinuxError::NotBzImage);
        }
        let version = u16_at(image, bp::VERSION)?;
        if version < MIN_PROTOCOL {
            return Err(LinuxError::ProtocolTooOld(version));
        }
        if u16_at(image, bp::XLOADFLAGS)? & XLF_KERNEL_64 == 0 {
            return Err(LinuxError::No64BitEntry);
        }
        // The two-byte short jump at 0x200 skips over the header, so its target is the header end.
        let jump_target = bp::HEADER + usize::from(image[bp::JUMP + 1]);
        let header_end = jump_target.min(bp::SETUP_HEADER_LIMIT);
        if image.len() < header_end {
            return Err(LinuxError::Truncated);
        }
        let setup_sects = match image[bp::SETUP_SECTS] {
            0 => 4, // Very old kernels left it zero, meaning 4.
            n => n,
        };
        Ok(Self {
            setup_sects,
            version,
            initrd_addr_max: u32_at(image, bp::INITRD_ADDR_MAX)?,
            kernel_alignment: u32_at(image, bp::KERNEL_ALIGNMENT)?,
            cmdline_size: u32_at(image, bp::CMDLINE_SIZE)?,
            pref_address: u64_at(image, bp::PREF_ADDRESS)?,
            init_size: u32_at(image, bp::INIT_SIZE)?,
            header_len: header_end - bp::SETUP_HEADER,
        })
    }

    /// File offset of the protected-mode kernel: after the boot sector and the setup sectors.
    pub fn kernel_offset(&self) -> usize {
        (usize::from(self.setup_sects) + 1) * 512
    }

    /// End of the memory the kernel decompresses into when loaded at `KERNEL_ADDR` without KASLR.
    ///
    /// A relocatable kernel runs at the load address rounded up to `kernel_alignment`, but never
    /// below `pref_address` (`CONFIG_PHYSICAL_START`); it needs `init_size` bytes from there.
    pub fn kernel_end(&self) -> u64 {
        let align = u64::from(self.kernel_alignment.max(1));
        let base = KERNEL_ADDR.next_multiple_of(align).max(self.pref_address);
        base + u64::from(self.init_size)
    }
}

/// Where the loader put things, for the vCPU's initial state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    pub entry: u64,
    pub zero_page: u64,
    pub initrd: Option<(u64, u64)>,
}

/// One e820 entry: (start, length, type).
pub type E820Entry = (u64, u64, u32);

/// A PC memory map for the pieces of RAM `ram`, the first at 0 (around the legacy hole) and the
/// rest above 4 GiB. A framebuffer is reserved, so Linux puts nothing else there, such as a PCI
/// BAR.
pub fn e820_map(ram: &[RamRange], framebuffer: Option<framebuffer::Mode>) -> Vec<E820Entry> {
    let low = ram.first().map_or(0, |r| r.len);
    let mut map = vec![
        (0, LOW_RAM_END, E820_RAM),
        (LOW_RAM_END, 0xa_0000 - LOW_RAM_END, E820_RESERVED),
        (BIOS_START, KERNEL_ADDR - BIOS_START, E820_RESERVED),
        (KERNEL_ADDR, low - KERNEL_ADDR, E820_RAM),
    ];
    if let Some(mode) = framebuffer {
        map.push((FRAMEBUFFER_ADDR, mode.size() as u64, E820_RESERVED));
    }
    map.extend(ram.iter().skip(1).map(|r| (r.gpa, r.len, E820_RAM)));
    map
}

/// Loads `image` (and `initrd`) into guest memory and writes the zero page and command line,
/// telling the kernel about `framebuffer` if given.
pub fn load(
    mem: &mut GuestMemory,
    image: &[u8],
    initrd: Option<&[u8]>,
    cmdline: &str,
    framebuffer: Option<framebuffer::Mode>,
) -> Result<Loaded, LinuxError> {
    let header = SetupHeader::parse(image)?;
    // The kernel and the initrd go below 4 GiB.
    let ram = mem.ranges();
    let mem_size = ram[0].len;

    let max_cmdline = header.cmdline_size as usize;
    if cmdline.len() > max_cmdline {
        return Err(LinuxError::CmdlineTooLong { len: cmdline.len(), max: max_cmdline });
    }
    let kernel = image.get(header.kernel_offset()..).ok_or(LinuxError::Truncated)?;
    let kernel_end = header.kernel_end();
    if kernel_end > mem_size {
        return Err(LinuxError::TooLittleMemory { need: kernel_end, have: mem_size });
    }

    // The initrd goes at the top of what the kernel can reach, clear of its decompression area.
    let initrd = match initrd {
        None => None,
        Some(data) => {
            let top = mem_size.min(u64::from(header.initrd_addr_max) + 1);
            let len = data.len() as u64;
            let start = top.checked_sub(len).map(|s| s & !(PAGE_SIZE as u64 - 1));
            match start {
                Some(start) if start >= kernel_end => {
                    mem.write(start, data)?;
                    Some((start, len))
                }
                _ => {
                    let need = (kernel_end + len).next_multiple_of(PAGE_SIZE as u64);
                    return Err(LinuxError::TooLittleMemory { need, have: mem_size });
                }
            }
        }
    };

    mem.write(KERNEL_ADDR, kernel)?;
    mem.write(CMDLINE_ADDR, cmdline.as_bytes())?;
    mem.write(CMDLINE_ADDR + cmdline.len() as u64, &[0])?;
    mem.write(ZERO_PAGE_ADDR, &zero_page(image, &header, initrd, &ram, framebuffer))?;

    Ok(Loaded { entry: KERNEL_ADDR + ENTRY_64_OFFSET, zero_page: ZERO_PAGE_ADDR, initrd })
}

/// Builds `struct boot_params`: the image's setup header plus what the boot loader fills in.
fn zero_page(
    image: &[u8],
    header: &SetupHeader,
    initrd: Option<(u64, u64)>,
    ram: &[RamRange],
    framebuffer: Option<framebuffer::Mode>,
) -> Vec<u8> {
    let mut zp = vec![0u8; PAGE_SIZE];
    let hdr = bp::SETUP_HEADER..bp::SETUP_HEADER + header.header_len;
    zp[hdr.clone()].copy_from_slice(&image[hdr]);

    let put32 =
        |zp: &mut [u8], off: usize, v: u32| zp[off..off + 4].copy_from_slice(&v.to_le_bytes());
    zp[bp::TYPE_OF_LOADER] = LOADER_UNDEFINED;
    put32(&mut zp, bp::CMD_LINE_PTR, CMDLINE_ADDR as u32);
    if let Some((start, len)) = initrd {
        // Both fit in 32 bits: the initrd sits below `initrd_addr_max`.
        put32(&mut zp, bp::RAMDISK_IMAGE, start as u32);
        put32(&mut zp, bp::RAMDISK_SIZE, len as u32);
    }

    if let Some(mode) = framebuffer {
        screen_info(&mut zp, mode);
    }

    let map = e820_map(ram, framebuffer);
    debug_assert!(map.len() <= E820_MAX_ENTRIES);
    zp[bp::E820_ENTRIES] = map.len() as u8;
    for (i, &(addr, size, kind)) in map.iter().enumerate() {
        let off = bp::E820_TABLE + i * 20;
        zp[off..off + 8].copy_from_slice(&addr.to_le_bytes());
        zp[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
        put32(&mut zp, off + 16, kind);
    }
    zp
}

/// Fills in `screen_info` for a 32-bit XRGB framebuffer at `FRAMEBUFFER_ADDR`.
fn screen_info(zp: &mut [u8], mode: framebuffer::Mode) {
    let put16 =
        |zp: &mut [u8], off: usize, v: u16| zp[off..off + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |zp: &mut [u8], off: usize, v: u32| zp[off..off + 4].copy_from_slice(&v.to_le_bytes());
    zp[si::ORIG_VIDEO_IS_VGA] = VIDEO_TYPE_VLFB;
    put16(zp, si::LFB_WIDTH, mode.width);
    put16(zp, si::LFB_HEIGHT, mode.height);
    put16(zp, si::LFB_DEPTH, (framebuffer::BYTES_PER_PIXEL * 8) as u16);
    // Below 4 GiB, so the upper half (`ext_lfb_base`) stays zero.
    put32(zp, si::LFB_BASE, FRAMEBUFFER_ADDR as u32);
    put32(zp, si::LFB_SIZE, mode.size().div_ceil(VLFB_SIZE_UNIT) as u32);
    // `Mode::new` keeps the stride within 16 bits.
    put16(zp, si::LFB_LINELENGTH, mode.stride() as u16);
    // Red, green, blue, unused: 8 bits each, at bits 16, 8, 0 and 24.
    zp[si::COLOR_LAYOUT..si::COLOR_LAYOUT + 8].copy_from_slice(&[8, 16, 8, 8, 8, 0, 8, 24]);
    put32(zp, si::CAPABILITIES, VIDEO_CAPABILITY_SKIP_QUIRKS);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SETUP_SECTS: u8 = 2;
    const HEADER_END: usize = 0x26c;

    /// A minimal image with a valid setup header, followed by `payload` as the kernel.
    fn fake_bzimage(payload: &[u8]) -> Vec<u8> {
        let mut img = vec![0u8; (usize::from(SETUP_SECTS) + 1) * 512];
        let put = |img: &mut Vec<u8>, off: usize, bytes: &[u8]| {
            img[off..off + bytes.len()].copy_from_slice(bytes)
        };
        img[bp::SETUP_SECTS] = SETUP_SECTS;
        put(&mut img, bp::BOOT_FLAG, &0xaa55u16.to_le_bytes());
        put(&mut img, bp::JUMP, &[0xeb, (HEADER_END - bp::HEADER) as u8]);
        put(&mut img, bp::HEADER, HDRS_MAGIC);
        put(&mut img, bp::VERSION, &0x020fu16.to_le_bytes());
        put(&mut img, 0x211, &[0x01]); // loadflags: LOADED_HIGH
        put(&mut img, bp::INITRD_ADDR_MAX, &0x7fff_ffffu32.to_le_bytes());
        put(&mut img, bp::KERNEL_ALIGNMENT, &0x20_0000u32.to_le_bytes());
        put(&mut img, bp::XLOADFLAGS, &XLF_KERNEL_64.to_le_bytes());
        put(&mut img, bp::CMDLINE_SIZE, &2047u32.to_le_bytes());
        put(&mut img, bp::PREF_ADDRESS, &0x100_0000u64.to_le_bytes());
        put(&mut img, bp::INIT_SIZE, &0x40_0000u32.to_le_bytes());
        img.extend_from_slice(payload);
        img
    }

    fn mem(mib: usize) -> GuestMemory {
        GuestMemory::new(mib << 20).unwrap()
    }

    fn read_u32(mem: &GuestMemory, gpa: u64) -> u32 {
        let mut b = [0; 4];
        mem.read(gpa, &mut b).unwrap();
        u32::from_le_bytes(b)
    }

    #[test]
    fn parses_setup_header() {
        let h = SetupHeader::parse(&fake_bzimage(&[])).unwrap();
        assert_eq!((h.setup_sects, h.version, h.header_len), (2, 0x020f, HEADER_END - 0x1f1));
        assert_eq!(h.kernel_offset(), 3 * 512);
        // Load address 1 MiB rounds up to 2 MiB, but pref_address (16 MiB) wins.
        assert_eq!(h.kernel_end(), 0x100_0000 + 0x40_0000);
    }

    #[test]
    fn rejects_bad_images() {
        assert!(matches!(SetupHeader::parse(&[0; 1024]), Err(LinuxError::NotBzImage)));
        assert!(matches!(SetupHeader::parse(&[0; 16]), Err(LinuxError::NotBzImage)));

        let mut old = fake_bzimage(&[]);
        old[bp::VERSION..bp::VERSION + 2].copy_from_slice(&0x0206u16.to_le_bytes());
        let err = SetupHeader::parse(&old).unwrap_err();
        assert_eq!(err.to_string(), "boot protocol 2.06 is too old; need 2.12 or newer");

        let mut no64 = fake_bzimage(&[]);
        no64[bp::XLOADFLAGS] = 0;
        assert!(matches!(SetupHeader::parse(&no64), Err(LinuxError::No64BitEntry)));
    }

    #[test]
    fn loads_kernel_initrd_and_zero_page() {
        let mut m = mem(64);
        let img = fake_bzimage(b"KERNEL");
        let loaded = load(&mut m, &img, Some(b"INITRD"), "console=ttyS0", None).unwrap();

        assert_eq!(loaded.entry, KERNEL_ADDR + 0x200);
        let mut buf = [0u8; 6];
        m.read(KERNEL_ADDR, &mut buf).unwrap();
        assert_eq!(&buf, b"KERNEL");

        let (start, len) = loaded.initrd.unwrap();
        assert_eq!((start, len), ((64 << 20) - 4096, 6));
        m.read(start, &mut buf).unwrap();
        assert_eq!(&buf, b"INITRD");

        let mut cmdline = [0u8; 14];
        m.read(CMDLINE_ADDR, &mut cmdline).unwrap();
        assert_eq!(&cmdline, b"console=ttyS0\0");

        let zp = ZERO_PAGE_ADDR;
        assert_eq!(read_u32(&m, zp + 0x202), u32::from_le_bytes(*HDRS_MAGIC));
        assert_eq!(read_u32(&m, zp + bp::CMD_LINE_PTR as u64), CMDLINE_ADDR as u32);
        assert_eq!(read_u32(&m, zp + bp::RAMDISK_IMAGE as u64), start as u32);
        assert_eq!(read_u32(&m, zp + bp::RAMDISK_SIZE as u64), 6);
        let mut loader = [0u8; 1];
        m.read(zp + bp::TYPE_OF_LOADER as u64, &mut loader).unwrap();
        assert_eq!(loader[0], 0xff);
    }

    #[test]
    fn writes_e820_map() {
        let mut m = mem(64);
        load(&mut m, &fake_bzimage(&[]), None, "", None).unwrap();
        let zp = ZERO_PAGE_ADDR;
        let mut n = [0u8; 1];
        m.read(zp + bp::E820_ENTRIES as u64, &mut n).unwrap();
        assert_eq!(n[0], 4);
        let last = zp + bp::E820_TABLE as u64 + 3 * 20;
        assert_eq!(m.read_u64(last).unwrap(), KERNEL_ADDR);
        assert_eq!(m.read_u64(last + 8).unwrap(), (64 << 20) - KERNEL_ADDR);
        assert_eq!(read_u32(&m, last + 16), E820_RAM);
        assert_eq!(m.read_u64(zp + bp::RAMDISK_IMAGE as u64).unwrap() & 0xffff_ffff, 0);
    }

    #[test]
    fn e820_map_is_sorted_and_disjoint() {
        let fb = framebuffer::Mode::new(640, 400).unwrap();
        let low = |len| RamRange { gpa: 0, len, offset: 0 };
        let high = RamRange { gpa: 1 << 32, len: 5 << 30, offset: 3 << 30 };
        for map in [
            e820_map(&[low(256 << 20)], None),
            e820_map(&[low(3 << 30)], Some(fb)),
            e820_map(&[low(3 << 30), high], Some(fb)),
        ] {
            for pair in map.windows(2) {
                assert!(pair[0].0 + pair[0].1 <= pair[1].0, "{pair:x?}");
            }
        }
        let map = e820_map(&[low(256 << 20)], None);
        assert_eq!(map.iter().filter(|e| e.2 == E820_RAM).map(|e| e.1).sum::<u64>() >> 20, 256 - 1);
        // 8 GiB: 3 below 4 GiB (less the legacy hole), and 5 above.
        let map = e820_map(&[low(3 << 30), high], Some(fb));
        assert_eq!(map.last(), Some(&(1 << 32, 5 << 30, E820_RAM)));
        assert_eq!(
            map.iter().filter(|e| e.2 == E820_RAM).map(|e| e.1).sum::<u64>() >> 20,
            8192 - 1
        );
    }

    #[test]
    fn describes_the_framebuffer() {
        let mut m = mem(64);
        let mode = framebuffer::Mode::new(640, 400).unwrap();
        load(&mut m, &fake_bzimage(&[]), None, "", Some(mode)).unwrap();
        let zp = ZERO_PAGE_ADDR;
        let mut info = [0u8; 0x40];
        m.read(zp, &mut info).unwrap();
        let u16_at = |off: usize| u16::from_le_bytes([info[off], info[off + 1]]);
        assert_eq!(info[si::ORIG_VIDEO_IS_VGA], VIDEO_TYPE_VLFB);
        assert_eq!((u16_at(si::LFB_WIDTH), u16_at(si::LFB_HEIGHT)), (640, 400));
        assert_eq!((u16_at(si::LFB_DEPTH), u16_at(si::LFB_LINELENGTH)), (32, 2560));
        assert_eq!(read_u32(&m, zp + si::LFB_BASE as u64), 0xd000_0000);
        // 1000 KiB rounds up to 16 units of 64 KiB.
        assert_eq!(read_u32(&m, zp + si::LFB_SIZE as u64), 16);

        let mut n = [0u8; 1];
        m.read(zp + bp::E820_ENTRIES as u64, &mut n).unwrap();
        assert_eq!(n[0], 5);
        let last = zp + bp::E820_TABLE as u64 + 4 * 20;
        assert_eq!(m.read_u64(last).unwrap(), FRAMEBUFFER_ADDR);
        assert_eq!(m.read_u64(last + 8).unwrap(), 2560 * 400);
        assert_eq!(read_u32(&m, last + 16), E820_RESERVED);
    }

    #[test]
    fn no_framebuffer_leaves_screen_info_empty() {
        let mut m = mem(64);
        load(&mut m, &fake_bzimage(&[]), None, "", None).unwrap();
        let mut info = [0u8; 0x40];
        m.read(ZERO_PAGE_ADDR, &mut info).unwrap();
        assert_eq!(info, [0; 0x40]);
    }

    #[test]
    fn initrd_respects_initrd_addr_max() {
        let mut img = fake_bzimage(&[]);
        img[bp::INITRD_ADDR_MAX..bp::INITRD_ADDR_MAX + 4]
            .copy_from_slice(&(32u32 << 20).wrapping_sub(1).to_le_bytes());
        let loaded = load(&mut mem(64), &img, Some(&[1; 5000]), "", None).unwrap();
        assert_eq!(loaded.initrd, Some(((32 << 20) - 8192, 5000)));
    }

    #[test]
    fn refuses_to_overlap_or_overflow() {
        // 16 MiB + 4 MiB init_size doesn't fit in 16 MiB of RAM.
        let err = load(&mut mem(16), &fake_bzimage(&[]), None, "", None).unwrap_err();
        assert!(matches!(err, LinuxError::TooLittleMemory { need: 0x140_0000, .. }), "{err}");

        // 4 MiB of initrd can't sit above a kernel that ends at 20 MiB in 22 MiB of RAM.
        let err =
            load(&mut mem(22), &fake_bzimage(&[]), Some(&vec![0; 4 << 20]), "", None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "22 MiB of guest memory is too little for this kernel and initrd; need at least 24 MiB"
        );

        let long = "x".repeat(2048);
        let err = load(&mut mem(64), &fake_bzimage(&[]), None, &long, None).unwrap_err();
        assert!(matches!(err, LinuxError::CmdlineTooLong { len: 2048, max: 2047 }));
    }
}
