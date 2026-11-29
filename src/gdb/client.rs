//! The client side of the protocol, just enough for `hyperlens monitor`: one `monitor` command
//! sent to the gdb server of a running hyperlens, which stops the guest for it, then a detach,
//! which lets the guest run on.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use super::packet::{Decoder, Incoming, encode, from_hex, to_hex};

/// How long to wait for an answer. Finding the kernel, which the first command does, takes a
/// fraction of a second.
const TIMEOUT: Duration = Duration::from_secs(30);

fn failed(what: String) -> io::Error {
    io::Error::other(what)
}

struct Connection {
    stream: TcpStream,
    decoder: Decoder,
    packets: Vec<Incoming>,
}

impl Connection {
    fn send(&mut self, payload: &str) -> io::Result<()> {
        self.stream.write_all(&encode(payload.as_bytes()))
    }

    /// The next packet, acknowledged.
    fn receive(&mut self) -> io::Result<Vec<u8>> {
        loop {
            while !self.packets.is_empty() {
                match self.packets.remove(0) {
                    Incoming::Packet(p) => {
                        self.stream.write_all(b"+")?;
                        return Ok(p);
                    }
                    Incoming::Corrupt => self.stream.write_all(b"-")?,
                    Incoming::Interrupt => {}
                }
            }
            let mut buf = [0; 4096];
            let n = match self.stream.read(&mut buf) {
                Ok(0) => {
                    return Err(failed(
                        "the gdb server closed the connection; is gdb attached to it?".into(),
                    ));
                }
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
                {
                    return Err(failed("the gdb server didn't answer".into()));
                }
                Err(e) => return Err(e),
            };
            self.decoder.feed(&buf[..n], &mut self.packets);
        }
    }
}

/// Runs `command` on the gdb server at `addr` (`HOST:PORT`, or a port on localhost) and returns
/// its output.
pub fn monitor(addr: &str, command: &str) -> io::Result<String> {
    let addr = if addr.contains(':') { addr.to_owned() } else { format!("127.0.0.1:{addr}") };
    let stream = TcpStream::connect(&addr).map_err(|e| failed(format!("{addr}: {e}")))?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    let mut c = Connection { stream, decoder: Decoder::default(), packets: Vec::new() };

    c.send(&format!("qRcmd,{}", to_hex(command.as_bytes())))?;
    let mut output = Vec::new();
    loop {
        let packet = c.receive()?;
        match packet.as_slice() {
            b"OK" => break,
            [b'O', hex @ ..] => {
                let text = std::str::from_utf8(hex).ok().and_then(from_hex);
                output.extend(text.ok_or_else(|| failed("a garbled answer".into()))?);
            }
            [] => return Err(failed("this gdb server has no monitor commands".into())),
            other => {
                let other = String::from_utf8_lossy(other);
                return Err(failed(format!("the gdb server answered `{other}`")));
            }
        }
    }
    c.send("D")?;
    c.receive()?;
    Ok(String::from_utf8_lossy(&output).into_owned())
}
