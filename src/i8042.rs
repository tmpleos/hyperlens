//! The PC's keyboard controller, an i8042, on ports 0x60 and 0x64, with an AT keyboard behind it
//! that interrupts on IRQ 1, and a PS/2 mouse on its AUX port that interrupts on IRQ 12. Linux's
//! built-in i8042 and atkbd drivers make the keyboard `/dev/input/event0`, and the console's
//! keyboard on `tty0`; its psmouse driver, a module in most distribution kernels, makes the mouse
//! an event device of its own.
//!
//! The controller translates, as a PC's does by default: the keyboard speaks scan code set 2,
//! and the guest reads set 1. Only the result is modelled, so keys come out in set 1 and a guest
//! that turns translation off (`i8042.direct`) gets the wrong keys.
//!
//! The mouse is an IntelliMouse: three buttons and a wheel, which it reports, in a fourth byte
//! of each packet, once the driver knocks by setting the sample rate to 200, 100 and 80. Linux
//! probes for many touchpads before it settles on that; the mouse answers each command at once,
//! as a plain mouse would, so the probe is quick.
//!
//! Keys come in as Linux input key codes (`KEY_A` is 30), the codes the guest's
//! `/dev/input/event0` reports for them, and the mouse's movements as `Motion`, in the terms
//! of the mouse's event device.

use std::collections::VecDeque;

pub const DATA_PORT: u16 = 0x60;
/// Status register on reads, commands on writes.
pub const COMMAND_PORT: u16 = 0x64;
pub const IRQ: u32 = 1;
pub const AUX_IRQ: u32 = 12;

const STR_OBF: u8 = 0x01;
/// Set once the self-test passes; firmware has run it by the time Linux starts.
const STR_SYS: u8 = 0x04;
/// The last write was to the command port.
const STR_CMD: u8 = 0x08;
/// Set when the keyboard is not inhibited by a key lock.
const STR_UNLOCKED: u8 = 0x10;
/// The byte to read comes from the AUX port.
const STR_AUXDATA: u8 = 0x20;

const CTR_KBDINT: u8 = 0x01;
const CTR_AUXINT: u8 = 0x02;
const CTR_SYS: u8 = 0x04;
const CTR_KBDDIS: u8 = 0x10;
const CTR_AUXDIS: u8 = 0x20;
const CTR_XLATE: u8 = 0x40;
/// As firmware leaves it: the keyboard interrupt on, translation on, the AUX port off.
const CTR_DEFAULT: u8 = CTR_KBDINT | CTR_SYS | CTR_AUXDIS | CTR_XLATE;

const CMD_READ_CTR: u8 = 0x20;
const CMD_WRITE_CTR: u8 = 0x60;
const CMD_AUX_DISABLE: u8 = 0xa7;
const CMD_AUX_ENABLE: u8 = 0xa8;
const CMD_AUX_TEST: u8 = 0xa9;
const CMD_SELF_TEST: u8 = 0xaa;
const CMD_KBD_TEST: u8 = 0xab;
const CMD_KBD_DISABLE: u8 = 0xad;
const CMD_KBD_ENABLE: u8 = 0xae;
const CMD_WRITE_OUTPUT: u8 = 0xd1;
const CMD_KBD_LOOP: u8 = 0xd2;
const CMD_AUX_LOOP: u8 = 0xd3;
const CMD_AUX_SEND: u8 = 0xd4;
/// Pulses the CPU's reset line; `Vm` handles it before the controller sees it.
pub const CMD_PULSE_RESET: u8 = 0xfe;

const SELF_TEST_OK: u8 = 0x55;
const KBD_TEST_OK: u8 = 0x00;
const AUX_TEST_OK: u8 = 0x00;

const KBD_SET_LEDS: u8 = 0xed;
const KBD_ECHO: u8 = 0xee;
const KBD_SCAN_SET: u8 = 0xf0;
const KBD_GET_ID: u8 = 0xf2;
const KBD_SET_REPEAT: u8 = 0xf3;
const KBD_ENABLE: u8 = 0xf4;
const KBD_RESET_DISABLE: u8 = 0xf5;
const KBD_RESET_DEFAULT: u8 = 0xf6;
const KBD_RESEND: u8 = 0xfe;
const KBD_RESET: u8 = 0xff;

const ACK: u8 = 0xfa;
const NAK: u8 = 0xfe;
const BAT_OK: u8 = 0xaa;
/// A standard MF2 keyboard's ID, `ab 83`, as the controller passes it on when translating.
const KBD_ID: [u8; 2] = [0xab, 0x41];
/// "Set 2", translated.
const SCAN_SET_2: u8 = 0x41;
const EXTENDED: u8 = 0xe0;
const BREAK: u8 = 0x80;

const MOUSE_SET_SCALE_1_1: u8 = 0xe6;
const MOUSE_SET_SCALE_2_1: u8 = 0xe7;
const MOUSE_SET_RESOLUTION: u8 = 0xe8;
const MOUSE_GET_STATUS: u8 = 0xe9;
const MOUSE_SET_STREAM: u8 = 0xea;
const MOUSE_READ_DATA: u8 = 0xeb;
const MOUSE_RESET_WRAP: u8 = 0xec;
const MOUSE_SET_WRAP: u8 = 0xee;
const MOUSE_SET_REMOTE: u8 = 0xf0;
const MOUSE_GET_ID: u8 = 0xf2;
const MOUSE_SET_RATE: u8 = 0xf3;
const MOUSE_ENABLE: u8 = 0xf4;
const MOUSE_DISABLE: u8 = 0xf5;
const MOUSE_SET_DEFAULTS: u8 = 0xf6;
const MOUSE_RESEND: u8 = 0xfe;
const MOUSE_RESET: u8 = 0xff;

const MOUSE_ID: u8 = 0x00;
const INTELLIMOUSE_ID: u8 = 0x03;
/// The sample rates that turn on the wheel, set one after the other.
const INTELLIMOUSE_KNOCK: [u8; 3] = [200, 100, 80];
/// What a mouse starts with: 100 reports a second at 4 counts per millimetre.
const DEFAULT_RATE: u8 = 100;
const DEFAULT_RESOLUTION: u8 = 2;
/// The first byte of every packet has this bit set.
const PACKET_ALWAYS: u8 = 0x08;
const PACKET_X_NEGATIVE: u8 = 0x10;
const PACKET_Y_NEGATIVE: u8 = 0x20;
/// The most a packet moves each way, and turns the wheel.
const PACKET_MAX: i32 = 255;
const WHEEL_MAX: i32 = 7;
/// A movement takes at most this many packets; the rest of a longer one is lost.
const MOTION_PACKETS: i32 = 8;

/// Room for this many bytes of keys the guest hasn't read; keys past it are dropped, whole.
const KEY_BUFFER: usize = 64;
/// And for the mouse's packets.
const MOUSE_BUFFER: usize = 256;
/// Room for answers to commands on top of that, and for the controller's own: a driver waits
/// for each one, so a guest that has this many unread has stopped reading, and more are dropped.
const ANSWER_ROOM: usize = 16;

/// What the mouse did, in Linux's terms: it moved `dx` counts right and `dy` down (`REL_X`,
/// `REL_Y`), turned the wheel `wheel` notches away from the user (`REL_WHEEL`), and now holds
/// `buttons`: left, right and middle in bits 0 to 2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Motion {
    pub dx: i32,
    pub dy: i32,
    pub wheel: i32,
    pub buttons: u8,
}

pub const BUTTON_LEFT: u8 = 0x01;
pub const BUTTON_RIGHT: u8 = 0x02;
pub const BUTTON_MIDDLE: u8 = 0x04;
const BUTTONS: u8 = BUTTON_LEFT | BUTTON_RIGHT | BUTTON_MIDDLE;

/// Where the next byte the guest reads comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// The controller's reply; true if it comes as if from the AUX port (a loopback).
    Reply(bool),
    Keyboard,
    Mouse,
}

#[derive(Debug, Default)]
pub struct I8042 {
    ctr: u8,
    /// A controller command waiting for its byte on the data port.
    pending: Option<u8>,
    /// The controller's own replies, which the guest reads before the devices' bytes, each
    /// with whether it comes as if from the AUX port.
    replies: VecDeque<(u8, bool)>,
    keyboard: Keyboard,
    mouse: Mouse,
    last_was_command: bool,
    /// Where the byte the last status read announced comes from, until the guest reads it. A
    /// real controller holds that byte in its output buffer; without this a key arriving
    /// between the guest's status and data reads would come out as the mouse's.
    announced: Option<Next>,
    /// What a data read returns when there's nothing new, as the real output buffer keeps it.
    last_read: u8,
    /// The last device byte read was the keyboard's, so the mouse goes next if it has one.
    mouse_turn: bool,
}

impl I8042 {
    pub fn new() -> Self {
        Self { ctr: CTR_DEFAULT, keyboard: Keyboard::new(), ..Self::default() }
    }

    pub fn covers(port: u16) -> bool {
        port == DATA_PORT || port == COMMAND_PORT
    }

    pub fn read(&mut self, port: u16) -> u8 {
        if port == COMMAND_PORT {
            let status = self.status();
            self.announced = self.next();
            return status;
        }
        let next = self.next();
        self.announced = None;
        let byte = match next {
            Some(Next::Reply(_)) => self.replies.pop_front().map(|(byte, _)| byte),
            Some(Next::Keyboard) => {
                self.mouse_turn = true;
                self.keyboard.out.pop_front()
            }
            Some(Next::Mouse) => {
                self.mouse_turn = false;
                self.mouse.out.pop_front()
            }
            None => None,
        };
        if let Some(byte) = byte {
            self.last_read = byte;
        }
        self.last_read
    }

    /// What the last status read announced, as only a guest's own read or write changes it;
    /// otherwise the controller's replies first, then the devices' bytes, taking turns while
    /// both have some, so a stream of keys can't hold the mouse back, or the other way round.
    /// A device's bytes come only while its interface is enabled, as a disabled one holds them
    /// back.
    fn next(&self) -> Option<Next> {
        if self.announced.is_some() {
            return self.announced;
        }
        if let Some(&(_, aux)) = self.replies.front() {
            return Some(Next::Reply(aux));
        }
        let keyboard = self.ctr & CTR_KBDDIS == 0 && !self.keyboard.out.is_empty();
        let mouse = self.ctr & CTR_AUXDIS == 0 && !self.mouse.out.is_empty();
        match (keyboard, mouse) {
            (true, true) if self.mouse_turn => Some(Next::Mouse),
            (true, _) => Some(Next::Keyboard),
            (false, true) => Some(Next::Mouse),
            (false, false) => None,
        }
    }

    pub fn write(&mut self, port: u16, byte: u8) {
        self.last_was_command = port == COMMAND_PORT;
        // A command or a device's reply may come before the byte announced; a guest that
        // writes without reading first has flushed the controller, or doesn't care.
        self.announced = None;
        if port == COMMAND_PORT {
            self.pending = None;
            self.command(byte);
            return;
        }
        match self.pending.take() {
            Some(CMD_WRITE_CTR) => self.ctr = byte,
            Some(CMD_KBD_LOOP) => {
                self.keyboard.queue(&[byte]);
            }
            Some(CMD_AUX_LOOP) => self.reply(byte, true),
            Some(CMD_AUX_SEND) => self.mouse.command(byte),
            // The output port's lines go nowhere but reset, which Linux asks for with
            // `CMD_PULSE_RESET`.
            Some(_) => {}
            None => {
                // Sending to the keyboard enables its interface, as on a real controller.
                self.ctr &= !CTR_KBDDIS;
                self.keyboard.command(byte);
            }
        }
    }

    /// Queues one of the controller's own replies, unless the guest left too many unread.
    fn reply(&mut self, byte: u8, aux: bool) {
        if self.replies.len() < ANSWER_ROOM {
            self.replies.push_back((byte, aux));
        }
    }

    fn command(&mut self, command: u8) {
        match command {
            CMD_READ_CTR => self.reply(self.ctr, false),
            CMD_WRITE_CTR | CMD_WRITE_OUTPUT | CMD_KBD_LOOP | CMD_AUX_LOOP | CMD_AUX_SEND => {
                self.pending = Some(command);
            }
            CMD_AUX_DISABLE => self.ctr |= CTR_AUXDIS,
            CMD_AUX_ENABLE => self.ctr &= !CTR_AUXDIS,
            CMD_AUX_TEST => self.reply(AUX_TEST_OK, false),
            CMD_SELF_TEST => self.reply(SELF_TEST_OK, false),
            CMD_KBD_TEST => self.reply(KBD_TEST_OK, false),
            CMD_KBD_DISABLE => self.ctr |= CTR_KBDDIS,
            CMD_KBD_ENABLE => self.ctr &= !CTR_KBDDIS,
            _ => {}
        }
    }

    fn status(&self) -> u8 {
        let mut status = STR_SYS | STR_UNLOCKED;
        match self.next() {
            Some(Next::Reply(true) | Next::Mouse) => status |= STR_OBF | STR_AUXDATA,
            Some(_) => status |= STR_OBF,
            None => {}
        }
        if self.last_was_command {
            status |= STR_CMD;
        }
        status
    }

    /// The levels IRQ 1 and IRQ 12 should have: one is high while there's a byte to read from
    /// the keyboard or the controller, and the other while there's one from the AUX port, if
    /// the CTR turns that interrupt on. Each byte needs an edge of its own, so the lines drop
    /// after a data read (see `Vm`).
    pub fn irq_levels(&self) -> (bool, bool) {
        match self.next() {
            Some(Next::Reply(true) | Next::Mouse) => (false, self.ctr & CTR_AUXINT != 0),
            Some(_) => (self.ctr & CTR_KBDINT != 0, false),
            None => (false, false),
        }
    }

    /// Presses or releases the key with Linux input code `code`. Returns false for a key the
    /// keyboard doesn't have, or one dropped because the guest isn't reading them.
    pub fn key(&mut self, code: u16, pressed: bool) -> bool {
        self.keyboard.key(code, pressed)
    }

    /// Moves the mouse, turns its wheel or changes the buttons held. Returns false if the guest
    /// hasn't asked for movements (no driver, or it's disabled), or isn't reading them.
    pub fn mouse(&mut self, motion: Motion) -> bool {
        self.mouse.motion(motion)
    }
}

#[derive(Debug, Default)]
struct Keyboard {
    out: VecDeque<u8>,
    scanning: bool,
    /// A command waiting for its parameter byte.
    pending: Option<u8>,
    /// The last byte sent, for a resend.
    last_sent: u8,
}

impl Keyboard {
    fn new() -> Self {
        Self { scanning: true, ..Self::default() }
    }

    /// Sends `bytes`, unless the guest left too many unread: then they're dropped, whole.
    fn send(&mut self, bytes: &[u8]) {
        if self.queue(bytes)
            && let Some(&last) = bytes.last()
        {
            self.last_sent = last;
        }
    }

    /// Queues `bytes` as if the keyboard sent them, if there's room; returns whether it did.
    fn queue(&mut self, bytes: &[u8]) -> bool {
        let room = self.out.len() + bytes.len() <= KEY_BUFFER + ANSWER_ROOM;
        if room {
            self.out.extend(bytes);
        }
        room
    }

    fn command(&mut self, byte: u8) {
        if let Some(command) = self.pending.take() {
            self.send(&[ACK]);
            if command == KBD_SCAN_SET && byte == 0 {
                self.send(&[SCAN_SET_2]);
            }
            // LEDs, repeat rate and other scan sets: acknowledged, and nothing changes.
            return;
        }
        match byte {
            KBD_SET_LEDS | KBD_SCAN_SET | KBD_SET_REPEAT => {
                self.pending = Some(byte);
                self.send(&[ACK]);
            }
            KBD_ECHO => self.send(&[KBD_ECHO]),
            KBD_GET_ID => {
                self.send(&[ACK]);
                self.send(&KBD_ID);
            }
            KBD_ENABLE => {
                self.scanning = true;
                self.send(&[ACK]);
            }
            KBD_RESET_DISABLE => {
                self.scanning = false;
                self.out.clear();
                self.send(&[ACK]);
            }
            KBD_RESET_DEFAULT => self.send(&[ACK]),
            KBD_RESEND => {
                self.queue(&[self.last_sent]);
            }
            KBD_RESET => {
                self.scanning = true;
                self.out.clear();
                self.send(&[ACK, BAT_OK]);
            }
            // The key-type commands of scan set 3, which this keyboard doesn't do.
            0xf7..=0xfd => self.send(&[ACK]),
            _ => self.send(&[NAK]),
        }
    }

    fn key(&mut self, code: u16, pressed: bool) -> bool {
        let Some((extended, code)) = scancode(code) else { return false };
        if !self.scanning {
            return false;
        }
        let code = if pressed { code } else { code | BREAK };
        let bytes: &[u8] = if extended { &[EXTENDED, code] } else { &[code] };
        if self.out.len() + bytes.len() > KEY_BUFFER {
            return false;
        }
        self.send(bytes);
        true
    }
}

#[derive(Debug)]
struct Mouse {
    out: VecDeque<u8>,
    /// A command waiting for its parameter byte.
    pending: Option<u8>,
    /// Sending packets as it moves, once enabled; in remote mode only when asked.
    reporting: bool,
    remote: bool,
    /// Echoing every byte, for a test.
    wrap: bool,
    scaling_2_1: bool,
    resolution: u8,
    rate: u8,
    /// The last three sample rates set, for the IntelliMouse knock.
    rates: [u8; 3],
    wheel: bool,
    buttons: u8,
    /// The last byte sent, for a resend.
    last_sent: u8,
}

impl Default for Mouse {
    fn default() -> Self {
        Self {
            out: VecDeque::new(),
            pending: None,
            reporting: false,
            remote: false,
            wrap: false,
            scaling_2_1: false,
            resolution: DEFAULT_RESOLUTION,
            rate: DEFAULT_RATE,
            rates: [0; 3],
            wheel: false,
            buttons: 0,
            last_sent: 0,
        }
    }
}

impl Mouse {
    /// Sends `bytes`, unless the guest left too many unread: then they're dropped, whole.
    fn send(&mut self, bytes: &[u8]) {
        if self.out.len() + bytes.len() > MOUSE_BUFFER + ANSWER_ROOM {
            return;
        }
        self.out.extend(bytes);
        if let Some(&last) = bytes.last() {
            self.last_sent = last;
        }
    }

    /// What `MOUSE_SET_DEFAULTS` restores, and a reset too.
    fn set_defaults(&mut self) {
        self.reporting = false;
        self.remote = false;
        self.scaling_2_1 = false;
        self.resolution = DEFAULT_RESOLUTION;
        self.rate = DEFAULT_RATE;
    }

    fn command(&mut self, byte: u8) {
        if self.wrap && byte != MOUSE_RESET_WRAP && byte != MOUSE_RESET {
            self.send(&[byte]);
            return;
        }
        if let Some(command) = self.pending.take() {
            if command == MOUSE_SET_RATE {
                self.rate = byte;
                self.rates = [self.rates[1], self.rates[2], byte];
                if self.rates == INTELLIMOUSE_KNOCK {
                    self.wheel = true;
                }
            } else {
                self.resolution = byte & 3;
            }
            self.send(&[ACK]);
            return;
        }
        match byte {
            MOUSE_SET_RATE | MOUSE_SET_RESOLUTION => {
                self.pending = Some(byte);
                self.send(&[ACK]);
            }
            MOUSE_SET_SCALE_1_1 | MOUSE_SET_SCALE_2_1 => {
                self.scaling_2_1 = byte == MOUSE_SET_SCALE_2_1;
                self.send(&[ACK]);
            }
            MOUSE_GET_STATUS => {
                // Left, middle and right in bits 2 to 0, the other way round from a packet.
                let buttons = (self.buttons & BUTTON_LEFT) << 2
                    | (self.buttons & BUTTON_MIDDLE) >> 1
                    | (self.buttons & BUTTON_RIGHT) >> 1;
                let status = u8::from(self.remote) << 6
                    | u8::from(self.reporting) << 5
                    | u8::from(self.scaling_2_1) << 4
                    | buttons;
                self.send(&[ACK, status, self.resolution, self.rate]);
            }
            MOUSE_SET_STREAM | MOUSE_SET_REMOTE => {
                self.remote = byte == MOUSE_SET_REMOTE;
                self.send(&[ACK]);
            }
            MOUSE_READ_DATA => {
                self.send(&[ACK]);
                let packet = self.packet(0, 0, 0);
                self.send(&packet[..self.packet_len()]);
            }
            MOUSE_SET_WRAP | MOUSE_RESET_WRAP => {
                self.wrap = byte == MOUSE_SET_WRAP;
                self.send(&[ACK]);
            }
            MOUSE_GET_ID => {
                let id = if self.wheel { INTELLIMOUSE_ID } else { MOUSE_ID };
                self.send(&[ACK, id]);
            }
            MOUSE_ENABLE | MOUSE_DISABLE => {
                self.reporting = byte == MOUSE_ENABLE;
                self.send(&[ACK]);
            }
            MOUSE_SET_DEFAULTS => {
                self.set_defaults();
                self.send(&[ACK]);
            }
            MOUSE_RESEND => self.send(&[self.last_sent]),
            MOUSE_RESET => {
                self.set_defaults();
                self.wrap = false;
                self.wheel = false;
                self.rates = [0; 3];
                self.out.clear();
                self.send(&[ACK, BAT_OK, MOUSE_ID]);
            }
            _ => self.send(&[NAK]),
        }
    }

    fn packet_len(&self) -> usize {
        if self.wheel { 4 } else { 3 }
    }

    /// A packet moving `x` right and `y` up and turning the wheel `z` notches towards the user,
    /// with the buttons held.
    fn packet(&self, x: i32, y: i32, z: i32) -> [u8; 4] {
        let mut first = PACKET_ALWAYS | self.buttons;
        if x < 0 {
            first |= PACKET_X_NEGATIVE;
        }
        if y < 0 {
            first |= PACKET_Y_NEGATIVE;
        }
        // The low 8 bits of 9-bit two's complement, whose sign is in the first byte.
        [first, x as u8, y as u8, z as u8]
    }

    fn motion(&mut self, motion: Motion) -> bool {
        self.buttons = motion.buttons & BUTTONS;
        if !self.reporting || self.remote {
            return false;
        }
        // PS/2 counts up as positive, and the wheel towards the user.
        let max = PACKET_MAX * MOTION_PACKETS;
        let mut x = motion.dx.clamp(-max, max);
        let mut y = (-motion.dy).clamp(-max, max);
        let mut z = if self.wheel { (-motion.wheel).clamp(-max, max) } else { 0 };
        let mut packets = Vec::new();
        loop {
            let (px, py) = (x.clamp(-PACKET_MAX, PACKET_MAX), y.clamp(-PACKET_MAX, PACKET_MAX));
            let pz = z.clamp(-WHEEL_MAX - 1, WHEEL_MAX);
            packets.extend_from_slice(&self.packet(px, py, pz)[..self.packet_len()]);
            (x, y, z) = (x - px, y - py, z - pz);
            if (x, y, z) == (0, 0, 0) || packets.len() >= MOTION_PACKETS as usize * 4 {
                break;
            }
        }
        if self.out.len() + packets.len() > MOUSE_BUFFER {
            return false;
        }
        self.send(&packets);
        true
    }
}

/// The set 1 scan code for Linux input key code `code`, and whether it has the 0xe0 prefix.
/// Linux numbered the main block of keys after their set 1 codes, so those are the same.
fn scancode(code: u16) -> Option<(bool, u8)> {
    let extended = match code {
        // KEY_ESC to KEY_KPDOT, KEY_102ND, KEY_F11 and KEY_F12.
        1..=83 | 86..=88 => return Some((false, code as u8)),
        96 => 0x1c,  // KEY_KPENTER
        97 => 0x1d,  // KEY_RIGHTCTRL
        98 => 0x35,  // KEY_KPSLASH
        99 => 0x37,  // KEY_SYSRQ (Print Screen)
        100 => 0x38, // KEY_RIGHTALT
        102 => 0x47, // KEY_HOME
        103 => 0x48, // KEY_UP
        104 => 0x49, // KEY_PAGEUP
        105 => 0x4b, // KEY_LEFT
        106 => 0x4d, // KEY_RIGHT
        107 => 0x4f, // KEY_END
        108 => 0x50, // KEY_DOWN
        109 => 0x51, // KEY_PAGEDOWN
        110 => 0x52, // KEY_INSERT
        111 => 0x53, // KEY_DELETE
        125 => 0x5b, // KEY_LEFTMETA
        126 => 0x5c, // KEY_RIGHTMETA
        127 => 0x5d, // KEY_COMPOSE (Menu)
        _ => return None,
    };
    Some((true, extended))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: u16 = 30;
    const KEY_UP: u16 = 103;

    /// Runs a controller command the way Linux's `i8042_command` does: the command, its
    /// parameters, then as many reads as it expects replies, each after the status shows one.
    fn command(kbc: &mut I8042, command: u8, params: &[u8], replies: usize) -> Vec<u8> {
        kbc.write(COMMAND_PORT, command);
        for &param in params {
            kbc.write(DATA_PORT, param);
        }
        (0..replies)
            .map(|_| {
                assert_ne!(kbc.read(COMMAND_PORT) & STR_OBF, 0, "no reply to {command:#x}");
                kbc.read(DATA_PORT)
            })
            .collect()
    }

    /// Sends a byte to the keyboard and returns what it answers.
    fn keyboard(kbc: &mut I8042, byte: u8) -> Vec<u8> {
        kbc.write(DATA_PORT, byte);
        drain(kbc)
    }

    fn drain(kbc: &mut I8042) -> Vec<u8> {
        let mut out = Vec::new();
        while kbc.read(COMMAND_PORT) & STR_OBF != 0 {
            out.push(kbc.read(DATA_PORT));
        }
        out
    }

    #[test]
    fn passes_linuxs_controller_probe() {
        let mut kbc = I8042::new();
        // i8042_flush: nothing to read, and the key lock is off.
        let status = kbc.read(COMMAND_PORT);
        assert_eq!(status & STR_OBF, 0);
        assert_ne!(status & STR_UNLOCKED, 0);
        assert_eq!(command(&mut kbc, CMD_SELF_TEST, &[], 1), [SELF_TEST_OK]);
        // A stable CTR, translating.
        let ctr = command(&mut kbc, CMD_READ_CTR, &[], 1)[0];
        assert_eq!(command(&mut kbc, CMD_READ_CTR, &[], 1), [ctr]);
        assert_ne!(ctr & CTR_XLATE, 0);
        let disabled = (ctr | CTR_KBDDIS) & !CTR_KBDINT;
        command(&mut kbc, CMD_WRITE_CTR, &[disabled], 0);
        assert_eq!(command(&mut kbc, CMD_READ_CTR, &[], 1), [disabled]);
        assert_eq!(kbc.irq_levels(), (false, false));
        assert_eq!(command(&mut kbc, CMD_AUX_TEST, &[], 1), [AUX_TEST_OK]);
        assert_eq!(command(&mut kbc, CMD_KBD_TEST, &[], 1), [KBD_TEST_OK]);
    }

    #[test]
    fn answers_atkbds_probe() {
        let mut kbc = I8042::new();
        assert_eq!(keyboard(&mut kbc, KBD_GET_ID), [ACK, 0xab, 0x41]);
        assert_eq!(keyboard(&mut kbc, KBD_RESET_DISABLE), [ACK]);
        assert_eq!(keyboard(&mut kbc, KBD_SET_LEDS), [ACK]);
        assert_eq!(keyboard(&mut kbc, 0), [ACK]);
        assert_eq!(keyboard(&mut kbc, KBD_SET_REPEAT), [ACK]);
        assert_eq!(keyboard(&mut kbc, 0), [ACK]);
        assert_eq!(keyboard(&mut kbc, KBD_SCAN_SET), [ACK]);
        assert_eq!(keyboard(&mut kbc, 0), [ACK, SCAN_SET_2]);
        assert_eq!(keyboard(&mut kbc, KBD_RESET), [ACK, BAT_OK]);
        assert_eq!(keyboard(&mut kbc, KBD_RESEND), [BAT_OK]);
        assert_eq!(keyboard(&mut kbc, KBD_ECHO), [KBD_ECHO]);
        assert_eq!(keyboard(&mut kbc, 0xea), [NAK]);
    }

    #[test]
    fn a_guest_that_stops_reading_cant_grow_the_queues() {
        let mut kbc = I8042::new();
        kbc.write(COMMAND_PORT, CMD_AUX_ENABLE);
        for _ in 0..10_000 {
            kbc.write(COMMAND_PORT, CMD_READ_CTR);
            kbc.write(COMMAND_PORT, CMD_KBD_LOOP);
            kbc.write(DATA_PORT, 0x42);
            kbc.write(DATA_PORT, KBD_ECHO);
            kbc.write(DATA_PORT, KBD_RESEND);
            kbc.write(COMMAND_PORT, CMD_AUX_SEND);
            kbc.write(DATA_PORT, MOUSE_RESEND);
        }
        assert_eq!(kbc.replies.len(), ANSWER_ROOM);
        assert!(kbc.keyboard.out.len() <= KEY_BUFFER + ANSWER_ROOM);
        assert!(kbc.mouse.out.len() <= MOUSE_BUFFER + ANSWER_ROOM);
        // Once the guest reads them, the controller answers again.
        drain(&mut kbc);
        kbc.write(COMMAND_PORT, CMD_READ_CTR);
        assert_eq!(drain(&mut kbc), [kbc.ctr]);
    }

    #[test]
    fn sends_keys_in_set_1() {
        let mut kbc = I8042::new();
        assert!(kbc.key(KEY_A, true));
        assert!(kbc.key(KEY_A, false));
        assert!(kbc.key(KEY_UP, true));
        assert!(kbc.key(KEY_UP, false));
        assert_eq!(drain(&mut kbc), [0x1e, 0x9e, 0xe0, 0x48, 0xe0, 0xc8]);
        assert!(!kbc.key(0x2ff, true), "not a key");
    }

    #[test]
    fn a_disabled_keyboard_sends_nothing() {
        let mut kbc = I8042::new();
        keyboard(&mut kbc, KBD_RESET_DISABLE);
        assert!(!kbc.key(KEY_A, true));
        keyboard(&mut kbc, KBD_ENABLE);
        assert!(kbc.key(KEY_A, true));
        assert_eq!(drain(&mut kbc), [0x1e]);
    }

    #[test]
    fn the_keyboard_interface_holds_keys_while_disabled() {
        let mut kbc = I8042::new();
        kbc.write(COMMAND_PORT, CMD_KBD_DISABLE);
        kbc.key(KEY_A, true);
        assert_eq!(kbc.irq_levels(), (false, false));
        assert_eq!(drain(&mut kbc), []);
        // A controller reply still gets through, ahead of the held key.
        assert_eq!(command(&mut kbc, CMD_SELF_TEST, &[], 1), [SELF_TEST_OK]);
        kbc.write(COMMAND_PORT, CMD_KBD_ENABLE);
        assert_eq!(kbc.irq_levels(), (true, false));
        assert_eq!(drain(&mut kbc), [0x1e]);
        assert_eq!(kbc.irq_levels(), (false, false));
    }

    #[test]
    fn drops_keys_whole_when_the_guest_reads_none() {
        let mut kbc = I8042::new();
        let mut sent = 0;
        while kbc.key(KEY_UP, true) {
            sent += 1;
        }
        assert_eq!(sent, KEY_BUFFER / 2);
        let bytes = drain(&mut kbc);
        assert_eq!(bytes.len(), KEY_BUFFER);
        assert!(bytes.chunks(2).all(|key| key == [0xe0, 0x48]));
    }

    /// Sends a byte to the mouse and returns what it answers, all of it from the AUX port.
    fn mouse(kbc: &mut I8042, byte: u8) -> Vec<u8> {
        command(kbc, CMD_AUX_SEND, &[byte], 0);
        drain_aux(kbc)
    }

    fn drain_aux(kbc: &mut I8042) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let status = kbc.read(COMMAND_PORT);
            if status & STR_OBF == 0 {
                return out;
            }
            assert_ne!(status & STR_AUXDATA, 0, "a byte not from the AUX port after {out:x?}");
            out.push(kbc.read(DATA_PORT));
        }
    }

    /// A mouse as psmouse leaves it: reset, the wheel knocked on, and reporting.
    fn intellimouse() -> I8042 {
        let mut kbc = I8042::new();
        kbc.write(COMMAND_PORT, CMD_AUX_ENABLE);
        mouse(&mut kbc, MOUSE_RESET);
        for rate in INTELLIMOUSE_KNOCK {
            mouse(&mut kbc, MOUSE_SET_RATE);
            mouse(&mut kbc, rate);
        }
        mouse(&mut kbc, MOUSE_ENABLE);
        kbc
    }

    #[test]
    fn passes_linuxs_aux_probe() {
        let mut kbc = I8042::new();
        // i8042_check_aux: the loopback comes back from the AUX port.
        command(&mut kbc, CMD_AUX_LOOP, &[0x5a], 0);
        assert_eq!(kbc.read(COMMAND_PORT) & (STR_OBF | STR_AUXDATA), STR_OBF | STR_AUXDATA);
        assert_eq!(kbc.read(DATA_PORT), 0x5a);
        // The CTR shows the port being turned off and on.
        kbc.write(COMMAND_PORT, CMD_AUX_DISABLE);
        assert_ne!(command(&mut kbc, CMD_READ_CTR, &[], 1)[0] & CTR_AUXDIS, 0);
        kbc.write(COMMAND_PORT, CMD_AUX_ENABLE);
        let ctr = command(&mut kbc, CMD_READ_CTR, &[], 1)[0];
        assert_eq!(ctr & CTR_AUXDIS, 0);
        // With its interrupt on, a loopback raises IRQ 12, not IRQ 1.
        command(&mut kbc, CMD_WRITE_CTR, &[ctr | CTR_AUXINT], 0);
        command(&mut kbc, CMD_AUX_LOOP, &[0xa5], 0);
        assert_eq!(kbc.irq_levels(), (false, true));
        assert_eq!(kbc.read(DATA_PORT), 0xa5);
        assert_eq!(kbc.irq_levels(), (false, false));
        // i8042_check_mux: a plain controller echoes all three bytes, so it's no multiplexer.
        for byte in [0xf0, 0x56, 0xa4] {
            assert_eq!(command(&mut kbc, CMD_AUX_LOOP, &[byte], 1), [byte]);
        }
    }

    #[test]
    fn answers_psmouses_probe() {
        let mut kbc = I8042::new();
        kbc.write(COMMAND_PORT, CMD_AUX_ENABLE);
        assert_eq!(mouse(&mut kbc, MOUSE_RESET), [ACK, BAT_OK, MOUSE_ID]);
        assert_eq!(mouse(&mut kbc, MOUSE_GET_ID), [ACK, MOUSE_ID]);
        assert_eq!(mouse(&mut kbc, MOUSE_GET_STATUS), [ACK, 0, 2, 100]);
        // Synaptics' and BYD's probes: resolutions, then the status shows the last one.
        for _ in 0..4 {
            assert_eq!(mouse(&mut kbc, MOUSE_SET_RESOLUTION), [ACK]);
            assert_eq!(mouse(&mut kbc, 3), [ACK]);
        }
        assert_eq!(mouse(&mut kbc, MOUSE_GET_STATUS), [ACK, 0, 3, 100]);
        // A TrackPoint's: a command a mouse doesn't know.
        assert_eq!(mouse(&mut kbc, 0xe1), [NAK]);
        assert_eq!(mouse(&mut kbc, MOUSE_RESEND), [NAK]);
        // The wheel's knock.
        for rate in INTELLIMOUSE_KNOCK {
            mouse(&mut kbc, MOUSE_SET_RATE);
            mouse(&mut kbc, rate);
        }
        assert_eq!(mouse(&mut kbc, MOUSE_GET_ID), [ACK, INTELLIMOUSE_ID]);
        assert_eq!(mouse(&mut kbc, MOUSE_SET_SCALE_2_1), [ACK]);
        assert_eq!(mouse(&mut kbc, MOUSE_ENABLE), [ACK]);
        assert_eq!(mouse(&mut kbc, MOUSE_GET_STATUS), [ACK, 0x30, 3, 80]);
        assert_eq!(mouse(&mut kbc, MOUSE_SET_DEFAULTS), [ACK]);
        assert_eq!(mouse(&mut kbc, MOUSE_GET_STATUS), [ACK, 0, 2, 100]);
        // Wrap mode echoes until it's reset.
        assert_eq!(mouse(&mut kbc, MOUSE_SET_WRAP), [ACK]);
        assert_eq!(mouse(&mut kbc, 0x42), [0x42]);
        assert_eq!(mouse(&mut kbc, MOUSE_RESET_WRAP), [ACK]);
        // A reset forgets the wheel.
        assert_eq!(mouse(&mut kbc, MOUSE_RESET), [ACK, BAT_OK, MOUSE_ID]);
        assert_eq!(mouse(&mut kbc, MOUSE_GET_ID), [ACK, MOUSE_ID]);
        // The keyboard didn't hear any of it.
        assert_eq!(keyboard(&mut kbc, KBD_RESEND), [0]);
    }

    #[test]
    fn sends_movements_once_enabled() {
        let mut kbc = I8042::new();
        kbc.write(COMMAND_PORT, CMD_AUX_ENABLE);
        let right = Motion { dx: 5, ..Motion::default() };
        assert!(!kbc.mouse(right), "moved before the driver enabled it");
        mouse(&mut kbc, MOUSE_ENABLE);
        assert!(kbc.mouse(right));
        // Up and left, with the left button: PS/2 counts up as positive.
        assert!(kbc.mouse(Motion { dx: -2, dy: -3, wheel: 0, buttons: BUTTON_LEFT }));
        assert_eq!(drain_aux(&mut kbc), [0x08, 5, 0, 0x19, 0xfe, 3]);
        // No wheel before the knock.
        assert!(kbc.mouse(Motion { wheel: 1, ..Motion::default() }));
        assert_eq!(drain_aux(&mut kbc), [0x08, 0, 0]);
        mouse(&mut kbc, MOUSE_DISABLE);
        assert!(!kbc.mouse(right));
    }

    #[test]
    fn an_intellimouse_reports_its_wheel() {
        let mut kbc = intellimouse();
        // Away from the user is a notch up for Linux, and -1 for the mouse.
        let buttons = BUTTON_RIGHT | BUTTON_MIDDLE;
        assert!(kbc.mouse(Motion { dx: 1, dy: 2, wheel: 1, buttons }));
        assert_eq!(drain_aux(&mut kbc), [0x08 | 0x06 | 0x20, 1, 0xfe, 0xff]);
        assert_eq!(mouse(&mut kbc, MOUSE_GET_STATUS)[1], 0x20 | 0x03);
    }

    #[test]
    fn splits_long_movements() {
        let mut kbc = intellimouse();
        assert!(kbc.mouse(Motion { dx: 600, dy: 0, wheel: -10, buttons: 0 }));
        let bytes = drain_aux(&mut kbc);
        assert_eq!(bytes, [0x08, 255, 0, 7, 0x08, 255, 0, 3, 0x08, 90, 0, 0]);
        // Very long ones are cut short.
        assert!(kbc.mouse(Motion { dx: -100_000, ..Motion::default() }));
        let bytes = drain_aux(&mut kbc);
        assert_eq!(bytes.len(), 8 * 4);
        assert!(bytes.chunks(4).all(|p| p == [0x18, 1, 0, 0]), "{bytes:x?}"); // -255
    }

    #[test]
    fn the_aux_interface_holds_movements_while_disabled() {
        let mut kbc = intellimouse();
        kbc.write(COMMAND_PORT, CMD_AUX_DISABLE);
        assert!(kbc.mouse(Motion { dx: 1, ..Motion::default() }));
        assert_eq!(drain(&mut kbc), []);
        kbc.write(COMMAND_PORT, CMD_AUX_ENABLE);
        assert_eq!(drain_aux(&mut kbc), [0x08, 1, 0, 0]);
    }

    #[test]
    fn a_key_waits_for_the_movement_the_status_announced() {
        let mut kbc = intellimouse();
        kbc.mouse(Motion { dx: 1, ..Motion::default() });
        assert_ne!(kbc.read(COMMAND_PORT) & STR_AUXDATA, 0);
        // A key arrives from the host before the guest reads the byte the status was about.
        kbc.key(KEY_A, true);
        assert_eq!(kbc.read(DATA_PORT), 0x08);
        assert_eq!(kbc.read(COMMAND_PORT) & (STR_OBF | STR_AUXDATA), STR_OBF);
        assert_eq!(kbc.read(DATA_PORT), 0x1e);
        assert_eq!(drain_aux(&mut kbc), [1, 0, 0]);
    }

    #[test]
    fn keys_and_movements_take_turns_by_interrupt() {
        let mut kbc = intellimouse();
        let ctr = command(&mut kbc, CMD_READ_CTR, &[], 1)[0];
        command(&mut kbc, CMD_WRITE_CTR, &[ctr | CTR_KBDINT | CTR_AUXINT], 0);
        kbc.mouse(Motion { dx: 1, ..Motion::default() });
        kbc.key(KEY_A, true);
        // The key first, on IRQ 1, then the packet on IRQ 12.
        assert_eq!(kbc.irq_levels(), (true, false));
        assert_eq!(kbc.read(DATA_PORT), 0x1e);
        assert_eq!(kbc.irq_levels(), (false, true));
        assert_eq!(drain_aux(&mut kbc), [0x08, 1, 0, 0]);
    }

    #[test]
    fn keys_cant_hold_movements_back() {
        let mut kbc = intellimouse();
        kbc.mouse(Motion { dx: 1, ..Motion::default() });
        for _ in 0..3 {
            kbc.key(KEY_A, true);
            kbc.key(KEY_A, false);
        }
        // A byte from each in turn while both have some, the keys' after the packet's last.
        let mut from = Vec::new();
        while kbc.read(COMMAND_PORT) & STR_OBF != 0 {
            let aux = kbc.read(COMMAND_PORT) & STR_AUXDATA != 0;
            from.push((aux, kbc.read(DATA_PORT)));
        }
        let (k, m) = (false, true);
        assert_eq!(
            from,
            [(k, 0x1e), (m, 0x08), (k, 0x9e), (m, 1), (k, 0x1e), (m, 0), (k, 0x9e), (m, 0)]
                .into_iter()
                .chain([(k, 0x1e), (k, 0x9e)])
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn drops_movements_the_guest_doesnt_read() {
        let mut kbc = intellimouse();
        let mut sent = 0;
        while kbc.mouse(Motion { dx: 1, ..Motion::default() }) {
            sent += 1;
        }
        assert_eq!(sent, MOUSE_BUFFER / 4);
        // A dropped press still counts: each movement carries all the buttons, so the next
        // packet the guest reads has it.
        assert!(!kbc.mouse(Motion { buttons: BUTTON_LEFT, ..Motion::default() }));
        assert_eq!(drain_aux(&mut kbc).len(), MOUSE_BUFFER);
        assert!(kbc.mouse(Motion { dx: 1, buttons: BUTTON_LEFT, ..Motion::default() }));
        assert_eq!(drain_aux(&mut kbc), [0x09, 1, 0, 0]);
    }

    #[test]
    fn the_keyboards_loopback_goes_to_the_keyboard() {
        let mut kbc = I8042::new();
        command(&mut kbc, CMD_KBD_LOOP, &[0x42], 0);
        assert_eq!(kbc.read(COMMAND_PORT) & STR_AUXDATA, 0);
        assert_eq!(drain(&mut kbc), [0x42]);
    }
}
