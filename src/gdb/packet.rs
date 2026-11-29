//! GDB remote serial protocol framing: `$payload#checksum`, acks, and the out-of-band interrupt.

/// What arrives from gdb, as split out of the byte stream by `Decoder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// A packet with a valid checksum; the payload is between `$` and `#`.
    Packet(Vec<u8>),
    /// A packet whose checksum didn't match; gdb expects a `-` and resends it.
    Corrupt,
    /// Ctrl-C (0x03) sent outside a packet: stop the target.
    Interrupt,
}

/// The longest payload kept. gdb sends none longer than the `PacketSize` the stub offers
/// (0x4000), nor does the stub; this only bounds what a peer that never sends `#` makes us hold.
const MAX_PAYLOAD: usize = 1 << 20;

#[derive(Debug, Default)]
enum State {
    #[default]
    Idle,
    Payload,
    Checksum(Option<u8>),
}

/// Incremental parser for the bytes gdb sends. Acks (`+`/`-`) and noise between packets are
/// dropped.
#[derive(Debug, Default)]
pub struct Decoder {
    state: State,
    payload: Vec<u8>,
}

impl Decoder {
    pub fn feed(&mut self, data: &[u8], out: &mut Vec<Incoming>) {
        for &byte in data {
            match self.state {
                State::Idle => match byte {
                    b'$' => {
                        self.payload.clear();
                        self.state = State::Payload;
                    }
                    0x03 => out.push(Incoming::Interrupt),
                    _ => {}
                },
                State::Payload => match byte {
                    b'#' => self.state = State::Checksum(None),
                    // Too long to be a packet: dropped, and the rest is noise until a `$`.
                    _ if self.payload.len() == MAX_PAYLOAD => {
                        self.payload = Vec::new();
                        out.push(Incoming::Corrupt);
                        self.state = State::Idle;
                    }
                    _ => self.payload.push(byte),
                },
                State::Checksum(None) => self.state = State::Checksum(Some(byte)),
                State::Checksum(Some(high)) => {
                    let sent = hex_value(high).zip(hex_value(byte)).map(|(h, l)| h << 4 | l);
                    out.push(if sent == Some(checksum(&self.payload)) {
                        Incoming::Packet(std::mem::take(&mut self.payload))
                    } else {
                        Incoming::Corrupt
                    });
                    self.state = State::Idle;
                }
            }
        }
    }
}

pub fn checksum(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |sum, &b| sum.wrapping_add(b))
}

/// Frames a reply, escaping the bytes the protocol reserves (`$`, `#`, `}` and `*`).
pub fn encode(payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(payload.len());
    for &b in payload {
        if matches!(b, b'$' | b'#' | b'}' | b'*') {
            body.extend([b'}', b ^ 0x20]);
        } else {
            body.push(b);
        }
    }
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(b'$');
    out.extend_from_slice(&body);
    out.extend(format!("#{:02x}", checksum(&body)).bytes());
    out
}

fn hex_value(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|pair| Some(hex_value(pair[0])? << 4 | hex_value(pair[1])?))
        .collect()
}

/// Parses a big-endian hex number, as gdb writes addresses and lengths.
pub fn parse_hex(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(data: &[u8]) -> Vec<Incoming> {
        let mut out = Vec::new();
        Decoder::default().feed(data, &mut out);
        out
    }

    #[test]
    fn decodes_packets_acks_and_interrupts() {
        let stream = [&b"+"[..], &encode(b"qSupported:swbreak+"), b"-\x03", b"$g#67"].concat();
        assert_eq!(
            decode(&stream),
            [
                Incoming::Packet(b"qSupported:swbreak+".to_vec()),
                Incoming::Interrupt,
                Incoming::Packet(b"g".to_vec()),
            ]
        );
    }

    #[test]
    fn checks_the_checksum() {
        assert_eq!(decode(b"$g#67"), [Incoming::Packet(b"g".to_vec())]);
        assert_eq!(decode(b"$g#68"), [Incoming::Corrupt]);
        assert_eq!(decode(b"$g#zz"), [Incoming::Corrupt]);
    }

    #[test]
    fn decodes_across_reads() {
        let mut dec = Decoder::default();
        let mut out = Vec::new();
        for chunk in [&b"$m10"[..], b"00,4", b"#", b"8", b"e"] {
            dec.feed(chunk, &mut out);
        }
        assert_eq!(out, [Incoming::Packet(b"m1000,4".to_vec())]);
    }

    #[test]
    fn drops_packets_that_never_end() {
        let mut dec = Decoder::default();
        let mut out = Vec::new();
        dec.feed(b"$", &mut out);
        dec.feed(&vec![b'a'; MAX_PAYLOAD + 10], &mut out);
        assert_eq!(out, [Incoming::Corrupt]);
        assert!(dec.payload.capacity() == 0, "the long payload is freed");
        // The tail is noise; the next packet decodes.
        dec.feed(b"#00$g#67", &mut out);
        assert_eq!(out, [Incoming::Corrupt, Incoming::Packet(b"g".to_vec())]);
    }

    #[test]
    fn encodes_with_checksum_and_escapes() {
        assert_eq!(encode(b"OK"), b"$OK#9a");
        assert_eq!(encode(b""), b"$#00");
        // 'a' + '}' + 0x04 + 'b' = 0x144, so the checksum is 0x44.
        assert_eq!(encode(b"a$b"), b"$a}\x04b#44");
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(to_hex(&[0x00, 0xab, 0x10]), "00ab10");
        assert_eq!(from_hex("00AB10"), Some(vec![0x00, 0xab, 0x10]));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
        assert_eq!(parse_hex("ffffffff81000000"), Some(0xffff_ffff_8100_0000));
        assert_eq!(parse_hex(""), None);
    }
}
