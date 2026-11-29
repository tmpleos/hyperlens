//! hyperlens: a KVM-based hypervisor for debugging a running Linux guest from the outside.

pub mod browser;
pub mod console;
pub mod debugger;
pub mod display;
pub mod framebuffer;
pub mod gdb;
pub mod guest;
pub mod hostrun;
pub mod i8042;
pub mod lens;
pub mod linux;
pub mod memory;
pub mod mptable;
pub mod overlay;
pub mod passt;
pub mod pci;
pub mod rtc;
pub mod serial;
pub mod view;
pub mod virtio;
pub mod virtiofsd;
pub mod vm;
pub mod vmi;
pub mod x86;
