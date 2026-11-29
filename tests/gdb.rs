//! Drives the gdb stub over TCP against the built-in guest on real KVM, the way gdb would.
//! Skips when /dev/kvm is missing.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

use hyperlens::debugger::{self, Outcome, Start};
use hyperlens::gdb::packet::{Decoder, Incoming, encode, from_hex};
use hyperlens::guest::{self, LOAD_ADDR, MESSAGE};
use hyperlens::vm::ExitReason;

/// Offsets into the hello guest's code (see `guest::CODE`).
const LODSB_NEXT: u64 = 12;
const OUT: u64 = 16;
const JMP: u64 = 17;
const HLT: u64 = 19;
const MESSAGE_OFFSET: u64 = 20;
/// rip is register 16 in the layout, after sixteen 8-byte GPRs.
const RIP_HEX: std::ops::Range<usize> = 16 * 16..17 * 16;

/// A `Write` the test can read while the VM owns it.
#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Client {
    stream: TcpStream,
    decoder: Decoder,
    pending: Vec<Incoming>,
    acks: bool,
}

impl Client {
    fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        Self { stream, decoder: Decoder::default(), pending: Vec::new(), acks: true }
    }

    fn read_more(&mut self) {
        let mut buf = [0u8; 4096];
        let n = self.stream.read(&mut buf).unwrap();
        assert!(n > 0, "stub closed the connection");
        if self.acks {
            // Acks arrive as plain bytes; the decoder drops them, which is all we need.
            assert!(buf[..n].iter().all(|&b| b != b'-'), "stub rejected a packet");
        }
        self.decoder.feed(&buf[..n], &mut self.pending);
    }

    fn recv(&mut self) -> String {
        while self.pending.is_empty() {
            self.read_more();
        }
        match self.pending.remove(0) {
            Incoming::Packet(p) => {
                if self.acks {
                    self.stream.write_all(b"+").unwrap();
                }
                String::from_utf8(p).unwrap()
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    fn ask(&mut self, packet: &str) -> String {
        self.stream.write_all(&encode(packet.as_bytes())).unwrap();
        self.recv()
    }

    fn rip(&mut self) -> u64 {
        let g = self.ask("g");
        u64::from_le_bytes(from_hex(&g[RIP_HEX]).unwrap().try_into().unwrap())
    }
}

#[test]
fn gdb_stub_breaks_steps_and_watches_the_hello_guest() {
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping gdb_stub_breaks_steps_and_watches_the_hello_guest: no /dev/kvm");
        return;
    }
    let console = SharedBuf::default();
    let mut vm = guest::hello_vm(console.clone()).expect("create VM");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let output = console.clone();

    let client = std::thread::spawn(move || {
        let console = || output.0.lock().unwrap().clone();
        let mut gdb = Client::connect(addr);
        assert!(gdb.ask("qSupported:swbreak+;hwbreak+").contains("swbreak+"));
        assert_eq!(gdb.ask("QStartNoAckMode"), "OK");
        gdb.acks = false;
        assert!(gdb.ask("qXfer:features:read:target.xml:0,fff").contains("i386:x86-64"));
        assert_eq!(gdb.ask("?"), "T05thread:1;");
        assert_eq!(gdb.rip(), LOAD_ADDR, "stopped before the first instruction");

        // Memory reads see the program; register writes stick.
        assert_eq!(gdb.ask(&format!("m{:x},4", LOAD_ADDR)), "488d350d");
        assert_eq!(gdb.ask("Pf=efbeadde00000000"), "OK"); // r15
        assert_eq!(gdb.ask("pf"), "efbeadde00000000");

        // An access watchpoint on the sixth message byte fires after the lodsb that reads it.
        let watched = LOAD_ADDR + MESSAGE_OFFSET + 5;
        assert_eq!(gdb.ask(&format!("Z4,{watched:x},1")), "OK");
        assert_eq!(gdb.ask("c"), format!("T05thread:1;awatch:{watched:x};"));
        assert_eq!(gdb.rip(), LOAD_ADDR + LODSB_NEXT);
        assert_eq!(console(), b"Hello");
        assert_eq!(gdb.ask(&format!("z4,{watched:x},1")), "OK");

        // A software breakpoint on `out`, hidden from memory reads.
        let out = LOAD_ADDR + OUT;
        assert_eq!(gdb.ask(&format!("Z0,{out:x},1")), "OK");
        assert_eq!(gdb.ask(&format!("m{out:x},1")), "ee", "the int3 must not show");
        assert_eq!(gdb.ask("c"), "T05thread:1;swbreak:;");
        assert_eq!(gdb.rip(), out);
        assert_eq!(gdb.ask(&format!("z0,{out:x},1")), "OK");

        // One step executes the `out` (an I/O exit underneath) and stops on the next instruction.
        assert_eq!(gdb.ask("vCont;s:1"), "T05thread:1;");
        assert_eq!(gdb.rip(), LOAD_ADDR + JMP);
        assert_eq!(console(), b"Hello ");

        // A hardware breakpoint on `hlt`, reached after the whole message is out.
        let hlt = LOAD_ADDR + HLT;
        assert_eq!(gdb.ask(&format!("Z1,{hlt:x},1")), "OK");
        assert_eq!(gdb.ask("c"), "T05thread:1;hwbreak:;");
        assert_eq!(gdb.rip(), hlt);
        assert_eq!(console(), MESSAGE);
        assert_eq!(gdb.ask(&format!("z1,{hlt:x},1")), "OK");

        // Unmapped memory is an error, not a crash.
        assert_eq!(gdb.ask("m7fffffff0000,8"), "E0e");

        // Continuing runs into `hlt`, which ends the bare machine.
        assert_eq!(gdb.ask("c"), "W00");
    });

    let outcome = debugger::run(&mut vm, Some(listener), Start::WaitForGdb, None, None, |_| {})
        .expect("debugger run");
    client.join().expect("client assertions");
    assert_eq!(outcome, Outcome::Exited(ExitReason::Halted));
}
