//! The EDID of the virtio GPU's one screen: the 128 bytes a monitor describes itself with (VESA
//! E-EDID 1.4), so the guest knows the screen's size and how often it refreshes.
//!
//! Without one, Linux's virtio_gpu offers the screen's size at 60 Hz, and paces the page flips
//! of a compositor (and the games it shows) to that. The EDID's one detailed timing, its
//! preferred mode, is the screen's size at its refresh rate, with the least blanking Linux
//! accepts: there's no cable whose timing matters, and it keeps the pixel clock, which the timing
//! holds in 16 bits of 10 kHz, low enough for 2560x1440 at 165 Hz.

use crate::framebuffer::Mode;

pub const LEN: usize = 128;

/// The highest pixel clock a detailed timing holds, in 10 kHz.
const MAX_CLOCK: u64 = u16::MAX as u64;
/// The most pixels across or down a detailed timing holds.
const MAX_ACTIVE: u16 = 4095;
/// Blanking: front porch, sync and back porch, in pixels across and lines down.
const H_BLANK: [u16; 3] = [8, 32, 40];
const H_BLANK_TIGHT: [u16; 3] = [8, 32, 8];
const V_BLANK: [u16; 3] = [3, 5, 6];
/// Millimetres a pixel takes, in 1/10000 mm: 96 per inch.
const PIXEL_PITCH: u32 = 2646;

/// `mode`'s EDID, or `None` if a detailed timing can't hold it: more than 4095 pixels across or
/// down, or a pixel clock above 655.35 MHz (2560x1440 goes to 172 Hz, 3840x2160 to 77 Hz).
pub fn edid(mode: Mode) -> Option<[u8; LEN]> {
    let timing = detailed_timing(mode)?;
    let mut e = [0u8; LEN];
    e[..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
    // "HYP": three letters of five bits, A being 1, big-endian.
    let id = |c: u8| u16::from(c - b'A' + 1);
    e[8..10].copy_from_slice(&((id(b'H') << 10) | (id(b'Y') << 5) | id(b'P')).to_be_bytes());
    e[10..12].copy_from_slice(&1u16.to_le_bytes()); // Product code.
    e[17] = 36; // Made in 2026 (1990 + 36).
    e[18] = 1; // EDID 1.4.
    e[19] = 4;
    e[20] = 0xa5; // Digital, 8 bits a colour, DisplayPort.
    let (width_mm, height_mm) = size_mm(mode);
    e[21] = ((width_mm + 5) / 10).min(255) as u8;
    e[22] = ((height_mm + 5) / 10).min(255) as u8;
    e[23] = 120; // Gamma 2.2, as (gamma - 1) * 100.
    e[24] = 0x06; // RGB 4:4:4, sRGB, the first detailed timing is the preferred mode.
    // sRGB's red, green, blue and white points, as monitors give them.
    e[25..35].copy_from_slice(&[0xee, 0x91, 0xa3, 0x54, 0x4c, 0x99, 0x26, 0x0f, 0x50, 0x54]);
    // No established timings (35..38); the eight standard timings unused.
    e[38..54].fill(0x01);
    e[54..72].copy_from_slice(&timing);
    // The monitor's name, then two unused descriptors.
    e[72..77].copy_from_slice(&[0, 0, 0, 0xfc, 0]);
    e[77..90].copy_from_slice(b"hyperlens\n   ");
    e[93] = 0x10;
    e[111] = 0x10;
    // No extensions (126); a checksum that makes the bytes add up to 0 (127).
    let sum = e[..LEN - 1].iter().fold(0u8, |sum, b| sum.wrapping_add(*b));
    e[LEN - 1] = sum.wrapping_neg();
    Some(e)
}

fn size_mm(mode: Mode) -> (u32, u32) {
    let mm = |pixels: u16| (u32::from(pixels) * PIXEL_PITCH).div_ceil(10_000);
    (mm(mode.width), mm(mode.height))
}

/// The 18-byte detailed timing descriptor of `mode`.
fn detailed_timing(mode: Mode) -> Option<[u8; 18]> {
    let (width, height) = (mode.width, mode.height);
    if width > MAX_ACTIVE || height > MAX_ACTIVE {
        return None;
    }
    let clock = |h: [u16; 3]| {
        let total =
            |active: u16, blank: [u16; 3]| u64::from(active) + blank.iter().sum::<u16>() as u64;
        (total(width, h) * total(height, V_BLANK) * u64::from(mode.refresh)).div_ceil(10_000)
    };
    let h = [H_BLANK, H_BLANK_TIGHT].into_iter().find(|&h| clock(h) <= MAX_CLOCK)?;
    let clock = clock(h) as u16;
    let ([hfront, hsync, _], [vfront, vsync, _]) = (h, V_BLANK);
    let (hblank, vblank): (u16, u16) = (h.iter().sum(), V_BLANK.iter().sum());
    let (width_mm, height_mm) = size_mm(mode);
    let (width_mm, height_mm) = (width_mm.min(4095) as u16, height_mm.min(4095) as u16);
    let lo = |v: u16| (v & 0xff) as u8;
    let hi = |v: u16, shift: u32| ((v >> 8) as u8) << shift;
    let mut d = [0u8; 18];
    d[0..2].copy_from_slice(&clock.to_le_bytes());
    d[2] = lo(width);
    d[3] = lo(hblank);
    d[4] = hi(width, 4) | hi(hblank, 0);
    d[5] = lo(height);
    d[6] = lo(vblank);
    d[7] = hi(height, 4) | hi(vblank, 0);
    d[8] = lo(hfront);
    d[9] = lo(hsync);
    d[10] = ((vfront as u8 & 0xf) << 4) | (vsync as u8 & 0xf);
    d[11] =
        hi(hfront, 6) | hi(hsync, 4) | (((vfront >> 4) as u8 & 3) << 2) | ((vsync >> 4) as u8 & 3);
    d[12] = lo(width_mm);
    d[13] = lo(height_mm);
    d[14] = hi(width_mm, 4) | hi(height_mm, 0);
    // Digital separate sync, both positive.
    d[17] = 0x1e;
    Some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(width: u16, height: u16, hz: u16) -> Mode {
        Mode::new(width, height).unwrap().with_refresh(hz).unwrap()
    }

    /// What Linux's drm_edid reads from a detailed timing: active, totals, sync, and the
    /// refresh rate it works out (`drm_mode_vrefresh`).
    fn decode(d: &[u8]) -> (u16, u16, u32, u32, u32) {
        let clock = u32::from(u16::from_le_bytes([d[0], d[1]])) * 10_000;
        let width = u16::from(d[2]) | (u16::from(d[4] >> 4) << 8);
        let hblank = u32::from(d[3]) | (u32::from(d[4] & 0xf) << 8);
        let height = u16::from(d[5]) | (u16::from(d[7] >> 4) << 8);
        let vblank = u32::from(d[6]) | (u32::from(d[7] & 0xf) << 8);
        let (htotal, vtotal) = (u32::from(width) + hblank, u32::from(height) + vblank);
        let refresh = (clock as f64 / f64::from(htotal * vtotal)).round() as u32;
        (width, height, htotal, vtotal, refresh)
    }

    #[test]
    fn describes_the_screen() {
        let e = edid(mode(2560, 1440, 165)).unwrap();
        assert_eq!(&e[..8], &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]);
        assert_eq!(e.iter().fold(0u8, |s, b| s.wrapping_add(*b)), 0, "the checksum");
        assert_eq!((e[18], e[19]), (1, 4));
        assert_eq!(&e[8..10], &[0x23, 0x30], "HYP");
        let (width, height, _, _, refresh) = decode(&e[54..72]);
        assert_eq!((width, height, refresh), (2560, 1440, 165));
        assert_eq!(&e[77..86], b"hyperlens");
        assert_eq!((e[21], e[22]), (68, 38), "a 96 DPI screen's size in cm");
    }

    #[test]
    fn keeps_the_rate_across_sizes() {
        for (w, h, hz) in [(640, 400, 60), (1920, 1080, 240), (2560, 1440, 172), (3840, 2160, 75)] {
            let e = edid(mode(w, h, hz)).unwrap_or_else(|| panic!("{w}x{h}@{hz}"));
            let (width, height, htotal, vtotal, refresh) = decode(&e[54..72]);
            assert_eq!((width, height, refresh), (w, h, u32::from(hz)), "{w}x{h}@{hz}");
            assert!(htotal > u32::from(w) && vtotal > u32::from(h));
            // Sync starts after the picture and ends within the blanking.
            let d = &e[54..72];
            assert!(d[8] > 0 && u32::from(d[8]) + u32::from(d[9]) < htotal - u32::from(w));
        }
    }

    #[test]
    fn refuses_what_a_timing_cant_hold() {
        assert!(edid(mode(3840, 2160, 144)).is_none(), "above 655.35 MHz");
        assert!(edid(mode(5120, 1440, 60)).is_none(), "more than 4095 across");
    }
}
