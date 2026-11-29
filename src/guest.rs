//! A tiny built-in guest program, used to prove the VM boots into long mode and can do port I/O.

use std::io::Write;

use crate::vm::{Machine, Result, Vm};

pub const LOAD_ADDR: u64 = 0x10000;
pub const STACK_TOP: u64 = 0x8000;
pub const MEM_SIZE: usize = 16 << 20;
pub const MESSAGE: &[u8] = b"Hello from the guest\n";

/// 64-bit code: print `MESSAGE` to COM1 one byte at a time, then halt.
/// Followed by `MESSAGE` and a NUL terminator; see `program()`.
const CODE: [u8; 20] = [
    0x48, 0x8d, 0x35, 0x0d, 0x00, 0x00, 0x00, //       lea  rsi, [rip + 0xd]   ; -> message
    0x66, 0xba, 0xf8, 0x03, //                         mov  dx, 0x3f8
    0xac, //                                     next: lodsb
    0x84, 0xc0, //                                     test al, al
    0x74, 0x03, //                                     jz   done
    0xee, //                                           out  dx, al
    0xeb, 0xf8, //                                     jmp  next
    0xf4, //                                     done: hlt
];

pub fn program() -> Vec<u8> {
    [&CODE[..], MESSAGE, &[0]].concat()
}

/// Builds a VM with the hello program loaded and the vCPU at its first instruction.
pub fn hello_vm<W: Write>(serial_out: W) -> Result<Vm<W>> {
    let mut vm = Vm::new(Machine::Bare, MEM_SIZE, serial_out)?;
    vm.memory_mut().write(LOAD_ADDR, &program())?;
    vm.enter_long_mode(LOAD_ADDR, STACK_TOP, 0)?;
    Ok(vm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lea_points_at_message() {
        let disp = i32::from_le_bytes(CODE[3..7].try_into().unwrap());
        // rip-relative: displacement counts from the end of the 7-byte lea.
        assert_eq!(7 + disp as usize, CODE.len());
        assert_eq!(&program()[CODE.len()..], [MESSAGE, &[0]].concat());
    }

    #[test]
    fn jumps_land_on_instruction_boundaries() {
        let jz_target = 16 + CODE[15] as i8 as isize;
        let jmp_target = 19 + CODE[18] as i8 as isize;
        assert_eq!(CODE[jz_target as usize], 0xf4, "jz should land on hlt");
        assert_eq!(CODE[jmp_target as usize], 0xac, "jmp should land on lodsb");
    }
}
