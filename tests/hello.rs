//! Boots the built-in guest under real KVM. Skips (passes with a note) when /dev/kvm is missing.

use std::path::Path;

use hyperlens::guest;
use hyperlens::vm::ExitReason;

#[test]
fn hello_guest_prints_and_halts() {
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping hello_guest_prints_and_halts: /dev/kvm not available");
        return;
    }
    let mut vm = guest::hello_vm(Vec::new()).expect("create VM");
    assert_eq!(vm.run().expect("run guest"), ExitReason::Halted);
    vm.with_console_output(|out| assert_eq!(out.as_slice(), guest::MESSAGE));
}
