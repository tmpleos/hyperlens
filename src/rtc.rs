//! The CMOS real-time clock (an MC146818) on ports 0x70 and 0x71, showing the host's UTC time.
//!
//! Without it the ports float to 0xff, so the "update in progress" bit looks stuck on and Linux
//! spends over a second waiting on it, twice, before giving up on the clock. The clock is
//! read-only: setting the time and the alarm and periodic interrupts aren't modelled. The other
//! CMOS bytes are plain RAM.

use std::time::{SystemTime, UNIX_EPOCH};

pub const INDEX_PORT: u16 = 0x70;
pub const DATA_PORT: u16 = 0x71;

const SECONDS: u8 = 0x00;
const MINUTES: u8 = 0x02;
const HOURS: u8 = 0x04;
const WEEKDAY: u8 = 0x06;
const DAY: u8 = 0x07;
const MONTH: u8 = 0x08;
const YEAR: u8 = 0x09;
const REG_A: u8 = 0x0a;
const REG_B: u8 = 0x0b;
const REG_C: u8 = 0x0c;
const REG_D: u8 = 0x0d;
/// Not standardized; ACPI's FADT points at it, and it's the common choice.
const CENTURY: u8 = 0x32;

/// 32.768 kHz time base, 1024 Hz periodic rate, and no update in progress.
const REG_A_VALUE: u8 = 0x26;
const REG_B_24_HOUR: u8 = 0x02;
const REG_B_BINARY: u8 = 0x04;
/// The battery is fine and the time is valid.
const REG_D_VALID: u8 = 0x80;
/// Bit 7 of the index port masks NMIs on a PC rather than selecting a register.
const INDEX_MASK: u8 = 0x7f;

pub struct Rtc {
    index: u8,
    ram: [u8; 128],
}

impl Default for Rtc {
    fn default() -> Self {
        let mut ram = [0; 128];
        ram[usize::from(REG_B)] = REG_B_24_HOUR;
        Self { index: 0, ram }
    }
}

impl Rtc {
    pub fn covers(port: u16) -> bool {
        port == INDEX_PORT || port == DATA_PORT
    }

    pub fn write(&mut self, port: u16, value: u8) {
        if port == INDEX_PORT {
            self.index = value & INDEX_MASK;
            return;
        }
        match self.index {
            REG_A | REG_C | REG_D => {} // Read-only here, or status the guest can't change.
            // The clock always counts in 24-hour mode; the BCD or binary choice is honoured.
            REG_B => self.ram[usize::from(REG_B)] = value | REG_B_24_HOUR,
            index => self.ram[usize::from(index)] = value,
        }
    }

    pub fn read(&mut self, port: u16) -> u8 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.read_at(port, now)
    }

    fn read_at(&self, port: u16, unix_secs: u64) -> u8 {
        if port == INDEX_PORT {
            return 0xff; // Write-only on real hardware.
        }
        let time = DateTime::from_unix(unix_secs);
        let encode = |v: u32| {
            let v = v as u8;
            if self.ram[usize::from(REG_B)] & REG_B_BINARY != 0 {
                v
            } else {
                ((v / 10) << 4) | (v % 10)
            }
        };
        match self.index {
            SECONDS => encode(time.second),
            MINUTES => encode(time.minute),
            HOURS => encode(time.hour),
            WEEKDAY => encode(time.weekday),
            DAY => encode(time.day),
            MONTH => encode(time.month),
            YEAR => encode(time.year % 100),
            CENTURY => encode(time.year / 100),
            REG_A => REG_A_VALUE,
            REG_C => 0,
            REG_D => REG_D_VALID,
            index => self.ram[usize::from(index)],
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DateTime {
    year: u32,
    month: u32,
    day: u32,
    /// 1 is Sunday, as the RTC counts.
    weekday: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

impl DateTime {
    /// Converts seconds since 1970 to a UTC date (Howard Hinnant's `civil_from_days`).
    fn from_unix(secs: u64) -> Self {
        let days = secs / 86400;
        let rem = secs % 86400;
        // Shift the epoch to 0000-03-01 so leap days fall at the end of each 400-year era.
        let z = days + 719_468;
        let era = z / 146_097;
        let doe = z % 146_097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = era * 400 + yoe + u64::from(month <= 2);
        Self {
            year: year as u32,
            month: month as u32,
            day: day as u32,
            // 1970-01-01 was a Thursday, day 5 counting Sunday as 1.
            weekday: ((days + 4) % 7 + 1) as u32,
            hour: (rem / 3600) as u32,
            minute: (rem / 60 % 60) as u32,
            second: (rem % 60) as u32,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(year: u32, month: u32, day: u32, weekday: u32, hms: (u32, u32, u32)) -> DateTime {
        DateTime { year, month, day, weekday, hour: hms.0, minute: hms.1, second: hms.2 }
    }

    #[test]
    fn converts_unix_time() {
        assert_eq!(DateTime::from_unix(0), dt(1970, 1, 1, 5, (0, 0, 0)));
        assert_eq!(DateTime::from_unix(1_000_000_000), dt(2001, 9, 9, 1, (1, 46, 40)));
        assert_eq!(DateTime::from_unix(951_782_400), dt(2000, 2, 29, 3, (0, 0, 0)));
        assert_eq!(DateTime::from_unix(4_107_542_399), dt(2100, 2, 28, 1, (23, 59, 59)));
        assert_eq!(DateTime::from_unix(4_107_542_400), dt(2100, 3, 1, 2, (0, 0, 0)));
    }

    fn read_reg(rtc: &mut Rtc, index: u8, now: u64) -> u8 {
        rtc.write(INDEX_PORT, index);
        rtc.read_at(DATA_PORT, now)
    }

    #[test]
    fn reads_time_in_bcd_by_default() {
        let mut rtc = Rtc::default();
        let t = 1_000_000_000; // 2001-09-09 01:46:40, a Sunday.
        let regs = [SECONDS, MINUTES, HOURS, WEEKDAY, DAY, MONTH, YEAR, CENTURY];
        let values: Vec<u8> = regs.iter().map(|&r| read_reg(&mut rtc, r, t)).collect();
        assert_eq!(values, [0x40, 0x46, 0x01, 0x01, 0x09, 0x09, 0x01, 0x20]);
    }

    #[test]
    fn switches_to_binary() {
        let mut rtc = Rtc::default();
        rtc.write(INDEX_PORT, REG_B);
        rtc.write(DATA_PORT, REG_B_BINARY);
        assert_eq!(read_reg(&mut rtc, REG_B, 0), REG_B_BINARY | REG_B_24_HOUR);
        assert_eq!(read_reg(&mut rtc, SECONDS, 1_000_000_000), 40);
    }

    #[test]
    fn status_registers_report_a_working_clock() {
        let mut rtc = Rtc::default();
        assert_eq!(read_reg(&mut rtc, REG_A, 0) & 0x80, 0, "update-in-progress must be clear");
        assert_eq!(read_reg(&mut rtc, REG_D, 0), REG_D_VALID);
        // The NMI mask bit in the index doesn't change which register is selected.
        assert_eq!(read_reg(&mut rtc, 0x80 | REG_D, 0), REG_D_VALID);
    }

    #[test]
    fn other_bytes_are_ram() {
        let mut rtc = Rtc::default();
        rtc.write(INDEX_PORT, 0x40);
        rtc.write(DATA_PORT, 0x5a);
        assert_eq!(read_reg(&mut rtc, 0x40, 0), 0x5a);
        assert!(!Rtc::covers(0x72));
    }
}
