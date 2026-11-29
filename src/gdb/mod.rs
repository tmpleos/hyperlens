//! A GDB remote protocol stub, so gdb can debug the guest: `target remote :1234`.

pub mod client;
pub mod packet;
pub mod regs;
pub mod stub;
