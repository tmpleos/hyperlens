//! A window on the host's desktop that shows the guest's framebuffer, through winit and
//! softbuffer, on Wayland or X11.
//!
//! The window has a thread of its own, which draws the guest's picture, scaled to fit. A virtio
//! GPU says when it has put a picture on the screen, and the window draws each as it comes;
//! with a plain framebuffer, which the guest draws in itself, it looks for changes as often as
//! the screen refreshes (`Mode::refresh`, 60 times a second unless `--screen` says). That costs
//! nothing in the guest: the framebuffer is ordinary memory, and reading it takes no VM exit.
//! Ctrl+Alt+F makes the window fullscreen and back. With `HYPERLENS_FPS` set, it says how many
//! pictures it drew each second.
//!
//! Keys pressed in the window go to the guest's keyboard as physical keys, by their Linux input
//! codes (`KEY_A` is 30, wherever the host's layout puts the letter A): what a real keyboard
//! sends. The guest's own keymap turns them into characters (see `--keymap`). A held key
//! repeats at the host's rate, as a keyboard's does, and keys still held when the window loses
//! focus are released, so none stays stuck down in the guest.
//!
//! A click in the window grabs the mouse for the guest: the pointer disappears and stays put
//! (locked, or on X11, which can't lock it, kept inside the window), and the mouse's own
//! movements, unaccelerated, go to the guest's PS/2 mouse, with its buttons and wheel, as a game
//! wants them. Ctrl+Alt lets go, and so does the window losing focus; the guest's buttons are
//! released then. The click that grabs stays on the host.
//!
//! The host's shapes (see `overlay`) go over the picture, on the window's pixels, and the window
//! redraws when they change too. While it has the mouse, the buttons held, the guest's three and
//! the side buttons it doesn't have, are in `Buttons` for programs on the host (see `lens`).

use std::num::NonZeroU32;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use softbuffer::{Context, Surface};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{
    DeviceEvent, DeviceId, ElementState, KeyEvent, MouseButton, MouseScrollDelta, WindowEvent,
};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::ModifiersState;
use winit::platform::scancode::PhysicalKeyExtScancode;
use winit::platform::x11::EventLoopBuilderExtX11;
use winit::window::{CursorGrabMode, Fullscreen, Window, WindowId};

use crate::framebuffer::{BYTES_PER_PIXEL, Framebuffer};
use crate::i8042::{BUTTON_LEFT, BUTTON_MIDDLE, BUTTON_RIGHT, Motion};
use crate::overlay::{Overlay, Placement};

const TITLE: &str = "hyperlens";
const GRABBED_TITLE: &str = "hyperlens (Ctrl+Alt releases the mouse)";
/// A touchpad's scrolling in pixels, as wheel notches.
const PIXELS_PER_NOTCH: f64 = 40.0;
/// `KEY_F`: with Ctrl and Alt, fullscreen.
const KEY_F: u16 = 33;
/// Frames up to this size open at twice their size, so 640x400 isn't tiny on today's screens.
const DOUBLE_UP_TO: (u16, u16) = (960, 600);

/// The mouse buttons held in the window while it has the mouse, as bits: `BUTTON_LEFT`,
/// `BUTTON_RIGHT` and `BUTTON_MIDDLE` as the guest has them, and `BUTTON_BACK` and
/// `BUTTON_FORWARD`, the side buttons ("mouse 4" and "mouse 5"), which only the host sees. Clones
/// share them.
#[derive(Clone, Default)]
pub struct Buttons(Arc<AtomicU8>);

pub const BUTTON_BACK: u8 = 1 << 3;
pub const BUTTON_FORWARD: u8 = 1 << 4;

impl Buttons {
    pub fn held(&self) -> u8 {
        self.0.load(Ordering::Relaxed)
    }

    fn set(&self, buttons: u8) {
        self.0.store(buttons, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn set_for_test(&self, buttons: u8) {
        self.set(buttons);
    }
}

/// Opens the window and keeps it showing `framebuffer`, with `overlay` over it, until it's
/// closed, keeping `buttons` up to date, then calls
/// `on_close` on the window's thread. Each key pressed, repeated or released in it calls
/// `on_key` with the key's Linux input code and whether it's down, and while it has the mouse,
/// each movement of it, turn of its wheel and change of its buttons calls `on_mouse`. Returns
/// once the window is open, or with the reason it couldn't be, such as no Wayland or X11
/// display.
pub fn show(
    framebuffer: Framebuffer,
    overlay: Overlay,
    buttons: Buttons,
    on_key: impl FnMut(u16, bool) + Send + 'static,
    on_mouse: impl FnMut(Motion) + Send + 'static,
    on_close: impl FnOnce() + Send + 'static,
) -> Result<(), String> {
    let (opened, result) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("display".into())
        .spawn(move || {
            // winit wants the main thread, which runs the VM here. Linux doesn't need it.
            let event_loop = match EventLoop::builder().with_any_thread(true).build() {
                Ok(event_loop) => event_loop,
                Err(e) => {
                    let _ = opened.send(Err(e.to_string()));
                    return;
                }
            };
            // Each picture the GPU puts on the screen wakes the window, once until it's drawn.
            let woken = Arc::new(AtomicBool::new(false));
            let (proxy, wake) = (event_loop.create_proxy(), woken.clone());
            framebuffer.on_shown(move || {
                if !wake.swap(true, Ordering::AcqRel) {
                    let _ = proxy.send_event(());
                }
            });
            let mut app = App::new(framebuffer, overlay, buttons, on_key, on_mouse, opened);
            app.woken = woken;
            let ended = event_loop.run_app(&mut app).map_err(|e| e.to_string());
            match app.opened.take() {
                // It never opened: say why instead of closing.
                Some(opened) => {
                    let why = app.error.take().map_or_else(|| ended.err(), Some);
                    let why = why.unwrap_or_else(|| "the window closed before it opened".into());
                    let _ = opened.send(Err(why));
                }
                None => {
                    if let Some(e) = app.error.or(ended.err()) {
                        eprint!("hyperlens: display: {e}\r\n");
                    }
                    on_close();
                }
            }
        })
        .map_err(|e| format!("display thread: {e}"))?;
    result.recv().unwrap_or_else(|_| Err("the display thread ended".into()))
}

struct Open {
    window: Rc<Window>,
    surface: Surface<Rc<Window>, Rc<Window>>,
}

struct App<F, M> {
    framebuffer: Framebuffer,
    overlay: Overlay,
    /// The overlay's version on the window.
    overlay_drawn: Option<u64>,
    on_key: F,
    on_mouse: M,
    mouse: Mouse,
    /// Told once the window is open; `None` after that.
    opened: Option<SyncSender<Result<(), String>>>,
    open: Option<Open>,
    error: Option<String>,
    /// The guest's picture, as the framebuffer's bytes.
    frame: Vec<u8>,
    /// With a plain framebuffer, the picture last drawn, to see whether it changed.
    previous: Vec<u8>,
    /// With a GPU, how many pictures it had put on the screen when the window was last drawn.
    drawn: Option<u64>,
    /// Set when the GPU has woken the window for a picture.
    woken: Arc<AtomicBool>,
    /// The window needs drawing even if the picture didn't change, as after a resize.
    stale: bool,
    /// How often the window looks for changes: as often as the screen refreshes.
    frame_time: Duration,
    next_frame: Instant,
    /// With `HYPERLENS_FPS`: since when, and how many pictures drawn since.
    fps: Option<(Instant, u32)>,
    modifiers: ModifiersState,
    /// Keys the guest has been told are down.
    held: Vec<u16>,
}

/// The mouse, while the window has it for the guest.
#[derive(Default)]
struct Mouse {
    grabbed: bool,
    /// The guest's buttons held.
    buttons: u8,
    /// Every button held, for the host.
    shared: Buttons,
    /// Movement and wheel turns not sent yet, with the fractions of counts and notches that
    /// haven't added up to a whole one.
    dx: f64,
    dy: f64,
    wheel: f64,
}

impl Mouse {
    /// Takes the whole counts and notches gathered so far, if any.
    fn take(&mut self) -> Option<Motion> {
        let (dx, dy, wheel) = (self.dx.trunc(), self.dy.trunc(), self.wheel.trunc());
        if (dx, dy, wheel) == (0.0, 0.0, 0.0) {
            return None;
        }
        self.dx -= dx;
        self.dy -= dy;
        self.wheel -= wheel;
        Some(Motion { dx: dx as i32, dy: dy as i32, wheel: wheel as i32, buttons: self.buttons })
    }
}

impl<F: FnMut(u16, bool), M: FnMut(Motion)> App<F, M> {
    fn new(
        framebuffer: Framebuffer,
        overlay: Overlay,
        buttons: Buttons,
        on_key: F,
        on_mouse: M,
        opened: SyncSender<Result<(), String>>,
    ) -> Self {
        let mode = framebuffer.mode();
        let len = usize::from(mode.width) * usize::from(mode.height);
        let fps = std::env::var_os("HYPERLENS_FPS").map(|_| (Instant::now(), 0));
        Self {
            framebuffer,
            overlay,
            overlay_drawn: None,
            on_key,
            on_mouse,
            mouse: Mouse { shared: buttons, ..Mouse::default() },
            opened: Some(opened),
            open: None,
            error: None,
            frame: vec![0; len * BYTES_PER_PIXEL],
            previous: Vec::new(),
            drawn: None,
            woken: Arc::default(),
            stale: true,
            frame_time: Duration::from_secs(1) / u32::from(mode.refresh),
            next_frame: Instant::now(),
            fps,
            modifiers: ModifiersState::empty(),
            held: Vec::new(),
        }
    }

    fn open(&self, event_loop: &ActiveEventLoop) -> Result<Open, String> {
        let mode = self.framebuffer.mode();
        let double = mode.width <= DOUBLE_UP_TO.0 && mode.height <= DOUBLE_UP_TO.1;
        let factor = if double { 2.0 } else { 1.0 };
        let size =
            LogicalSize::new(f64::from(mode.width) * factor, f64::from(mode.height) * factor);
        let attributes = Window::default_attributes().with_title(TITLE).with_inner_size(size);
        let window = Rc::new(event_loop.create_window(attributes).map_err(|e| e.to_string())?);
        let context = Context::new(window.clone()).map_err(|e| e.to_string())?;
        let surface = Surface::new(&context, window.clone()).map_err(|e| e.to_string())?;
        Ok(Open { window, surface })
    }

    fn fail(&mut self, event_loop: &ActiveEventLoop, error: String) {
        self.error = Some(error);
        event_loop.exit();
    }

    /// Draws the guest's picture if it changed since the last frame, or the window or the
    /// overlay did.
    fn redraw(&mut self) -> Result<(), String> {
        let Some(open) = &mut self.open else { return Ok(()) };
        let changed = match self.framebuffer.pictures() {
            Some(count) => {
                let new = self.drawn != Some(count);
                if new {
                    self.drawn = Some(count);
                    self.framebuffer.read(&mut self.frame);
                }
                new
            }
            None => {
                self.framebuffer.read(&mut self.frame);
                let new = self.frame != self.previous;
                if new {
                    self.previous.clone_from(&self.frame);
                }
                new
            }
        };
        let overlay = self.overlay.version();
        if !self.stale && !changed && self.overlay_drawn == Some(overlay) {
            return Ok(());
        }
        let size = open.window.inner_size();
        let (Some(width), Some(height)) =
            (NonZeroU32::new(size.width), NonZeroU32::new(size.height))
        else {
            return Ok(()); // Minimized.
        };
        open.surface.resize(width, height).map_err(|e| e.to_string())?;
        let mut buffer = open.surface.buffer_mut().map_err(|e| e.to_string())?;
        let mode = self.framebuffer.mode();
        let from = (usize::from(mode.width), usize::from(mode.height));
        let window = (width.get() as usize, height.get() as usize);
        let place = Placement::fit(from, window);
        scale(&self.frame, &place, &mut buffer, window.0);
        self.overlay.draw(&mut buffer, window, &place);
        buffer.present().map_err(|e| e.to_string())?;
        self.stale = false;
        self.overlay_drawn = Some(overlay);
        if let Some((since, drawn)) = &mut self.fps {
            *drawn += 1;
            if since.elapsed() >= Duration::from_secs(1) {
                eprint!("hyperlens: display: {drawn} pictures a second\r\n");
                (*since, *drawn) = (Instant::now(), 0);
            }
        }
        Ok(())
    }

    /// Makes the window fullscreen, on the monitor it's on, or gives it back its size.
    fn toggle_fullscreen(&mut self) {
        let Some(open) = &self.open else { return };
        let full = open.window.fullscreen().is_some();
        open.window.set_fullscreen((!full).then_some(Fullscreen::Borderless(None)));
    }

    fn key(&mut self, event: &KeyEvent) {
        let Some(code) = event.physical_key.to_scancode().and_then(|c| u16::try_from(c).ok())
        else {
            return;
        };
        let held = self.held.iter().position(|&c| c == code);
        let ctrl_alt = self.modifiers.control_key() && self.modifiers.alt_key();
        if code == KEY_F && ctrl_alt && held.is_none() {
            // The host's, not the guest's: its release isn't the guest's either, as it's not
            // held.
            if event.state == ElementState::Pressed && !event.repeat {
                self.toggle_fullscreen();
            }
            return;
        }
        match (event.state, held) {
            (ElementState::Pressed, held) => {
                if held.is_none() {
                    self.held.push(code);
                }
                (self.on_key)(code, true);
            }
            (ElementState::Released, Some(i)) => {
                self.held.swap_remove(i);
                (self.on_key)(code, false);
            }
            (ElementState::Released, None) => {}
        }
    }

    fn release_all(&mut self) {
        for code in std::mem::take(&mut self.held) {
            (self.on_key)(code, false);
        }
    }

    /// Hides the pointer and keeps it in place, so its movements go to the guest.
    fn grab(&mut self) {
        let Some(open) = &self.open else { return };
        let window = &open.window;
        let grabbed = window
            .set_cursor_grab(CursorGrabMode::Locked)
            .or_else(|_| window.set_cursor_grab(CursorGrabMode::Confined));
        if let Err(e) = grabbed {
            eprint!("hyperlens: display: can't grab the mouse: {e}\r\n");
            return;
        }
        window.set_cursor_visible(false);
        window.set_title(GRABBED_TITLE);
        self.mouse.shared.set(0);
        let shared = self.mouse.shared.clone();
        self.mouse = Mouse { grabbed: true, shared, ..Mouse::default() };
    }

    /// Gives the pointer back to the host, and releases the guest's buttons.
    fn release_mouse(&mut self) {
        if !self.mouse.grabbed {
            return;
        }
        self.send_motion();
        if self.mouse.buttons != 0 {
            (self.on_mouse)(Motion::default());
        }
        self.mouse.shared.set(0);
        self.mouse = Mouse { shared: self.mouse.shared.clone(), ..Mouse::default() };
        if let Some(open) = &self.open {
            let _ = open.window.set_cursor_grab(CursorGrabMode::None);
            open.window.set_cursor_visible(true);
            open.window.set_title(TITLE);
        }
    }

    /// Sends what the mouse did since the last time, if it adds up to anything.
    fn send_motion(&mut self) {
        if let Some(motion) = self.mouse.take() {
            (self.on_mouse)(motion);
        }
    }

    fn mouse_button(&mut self, state: ElementState, button: MouseButton) {
        if !self.mouse.grabbed {
            if state == ElementState::Pressed && button == MouseButton::Left {
                self.grab();
            }
            return;
        }
        let bit = match button {
            MouseButton::Left => BUTTON_LEFT,
            MouseButton::Right => BUTTON_RIGHT,
            MouseButton::Middle => BUTTON_MIDDLE,
            MouseButton::Back => BUTTON_BACK,
            MouseButton::Forward => BUTTON_FORWARD,
            _ => return,
        };
        let shared = self.mouse.shared.held();
        self.mouse.shared.set(match state {
            ElementState::Pressed => shared | bit,
            ElementState::Released => shared & !bit,
        });
        if bit & (BUTTON_BACK | BUTTON_FORWARD) != 0 {
            return; // The guest's mouse has three buttons.
        }
        let buttons = match state {
            ElementState::Pressed => self.mouse.buttons | bit,
            ElementState::Released => self.mouse.buttons & !bit,
        };
        if buttons != self.mouse.buttons {
            // The movement before the click goes first, so it lands where it should.
            self.send_motion();
            self.mouse.buttons = buttons;
            (self.on_mouse)(Motion { buttons, ..Motion::default() });
        }
    }
}

impl<F: FnMut(u16, bool), M: FnMut(Motion)> ApplicationHandler for App<F, M> {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.open.is_some() {
            return;
        }
        match self.open(event_loop) {
            Ok(open) => {
                self.open = Some(open);
                if let Some(opened) = self.opened.take() {
                    let _ = opened.send(Ok(()));
                }
            }
            Err(e) => self.fail(event_loop, e),
        }
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _: WindowId, event: WindowEvent) {
        match event {
            WindowEvent::CloseRequested => event_loop.exit(),
            WindowEvent::Resized(_) => self.stale = true,
            WindowEvent::RedrawRequested => {
                self.stale = true;
                if let Err(e) = self.redraw() {
                    self.fail(event_loop, e);
                }
            }
            WindowEvent::Focused(false) => {
                self.release_all();
                self.release_mouse();
            }
            WindowEvent::ModifiersChanged(modifiers) => {
                let state = modifiers.state();
                self.modifiers = state;
                if state.control_key() && state.alt_key() {
                    self.release_mouse();
                }
            }
            WindowEvent::MouseInput { state, button, .. } => self.mouse_button(state, button),
            WindowEvent::MouseWheel { delta, .. } if self.mouse.grabbed => {
                // Positive is away from the user, as for the guest.
                self.mouse.wheel += match delta {
                    MouseScrollDelta::LineDelta(_, lines) => f64::from(lines),
                    MouseScrollDelta::PixelDelta(pixels) => pixels.y / PIXELS_PER_NOTCH,
                };
            }
            // winit makes up presses for keys already down when the window gains focus, and
            // releases when it loses it (on X11); `release_all` covers the second.
            WindowEvent::KeyboardInput { event, is_synthetic: false, .. } => self.key(&event),
            _ => {}
        }
    }

    /// The GPU put a picture on the screen.
    fn user_event(&mut self, event_loop: &ActiveEventLoop, (): ()) {
        self.woken.store(false, Ordering::Release);
        if let Err(e) = self.redraw() {
            self.fail(event_loop, e);
        }
    }

    fn device_event(&mut self, _: &ActiveEventLoop, _: DeviceId, event: DeviceEvent) {
        // The mouse's own counts, before the host's pointer acceleration: what the guest's
        // mouse would have seen. They're gathered here and sent once per pass of the event
        // loop, in `about_to_wait`, so a fast mouse doesn't send the guest a packet per count.
        if let (DeviceEvent::MouseMotion { delta: (dx, dy) }, true) = (event, self.mouse.grabbed) {
            self.mouse.dx += dx;
            self.mouse.dy += dy;
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        self.send_motion();
        let now = Instant::now();
        if now >= self.next_frame {
            if let Err(e) = self.redraw() {
                self.fail(event_loop, e);
                return;
            }
            self.next_frame = (self.next_frame + self.frame_time).max(now);
        }
        event_loop.set_control_flow(ControlFlow::WaitUntil(self.next_frame));
    }
}

/// The framebuffer's XRGB pixel at `bytes` as softbuffer's: `0RGB` in a `u32`, which is the
/// same layout read as little-endian, but with the unused byte, which the guest may set,
/// cleared.
fn to_pixel(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("a pixel's 4 bytes")) & 0x00ff_ffff
}

/// Scales the picture in `frame`, the framebuffer's bytes, into `out`, the pixels of a window
/// `width` pixels across, to `place`, and fills the rest black, by repeating (or skipping)
/// pixels. Each window pixel is written once: at the screen's size, as fullscreen, that's a
/// copy.
fn scale(frame: &[u8], place: &Placement, out: &mut [u32], width: usize) {
    let ((fw, fh), (left, top), (w, h)) = (place.screen, place.at, place.size);
    let columns: Vec<usize> =
        if w == fw { Vec::new() } else { (0..w).map(|x| x * fw / w).collect() };
    out[..top * width].fill(0);
    out[(top + h) * width..].fill(0);
    for y in 0..h {
        let row = &mut out[(top + y) * width..][..width];
        row[..left].fill(0);
        row[left + w..].fill(0);
        let src = &frame[(y * fh / h) * fw * BYTES_PER_PIXEL..][..fw * BYTES_PER_PIXEL];
        let dst = &mut row[left..left + w];
        if columns.is_empty() {
            for (pixel, bytes) in dst.iter_mut().zip(src.chunks_exact(BYTES_PER_PIXEL)) {
                *pixel = to_pixel(bytes);
            }
        } else {
            for (pixel, &x) in dst.iter_mut().zip(&columns) {
                *pixel = to_pixel(&src[x * BYTES_PER_PIXEL..][..BYTES_PER_PIXEL]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gathers_mouse_movements_into_whole_counts() {
        let mut mouse = Mouse { grabbed: true, buttons: BUTTON_LEFT, ..Mouse::default() };
        assert_eq!(mouse.take(), None);
        mouse.dx += 0.5;
        mouse.dy -= 0.5;
        assert_eq!(mouse.take(), None);
        mouse.dx += 0.75;
        mouse.dy -= 2.75;
        mouse.wheel += 1.0;
        let motion = Motion { dx: 1, dy: -3, wheel: 1, buttons: BUTTON_LEFT };
        assert_eq!(mouse.take(), Some(motion));
        // The fractions stay for next time.
        mouse.dx += 0.75;
        assert_eq!(mouse.take(), Some(Motion { dx: 1, buttons: BUTTON_LEFT, ..Motion::default() }));
    }

    #[test]
    fn converts_xrgb_to_pixels() {
        // Blue, green, red, unused.
        let frame = [0x33, 0x22, 0x11, 0xff, 0xff, 0x00, 0x00, 0x00];
        let mut out = [9; 2];
        scale(&frame, &Placement::fit((2, 1), (2, 1)), &mut out, 2);
        assert_eq!(out, [0x11_2233, 0x00_00ff]);
    }

    #[test]
    fn scales_to_fit_and_keeps_the_shape() {
        let picture: Vec<u8> = [1u32, 2, 3, 4].iter().flat_map(|p| p.to_le_bytes()).collect(); // 2x2
        let mut out = [9; 4 * 2];
        scale(&picture, &Placement::fit((2, 2), (4, 2)), &mut out, 4);
        // 2x2 in the middle of 4x2, with black bars left and right.
        assert_eq!(out, [0, 1, 2, 0, 0, 3, 4, 0]);
        let mut out = [9; 4 * 4];
        scale(&picture, &Placement::fit((2, 2), (4, 4)), &mut out, 4);
        assert_eq!(out, [1, 1, 2, 2, 1, 1, 2, 2, 3, 3, 4, 4, 3, 3, 4, 4]);
        let mut out = [9; 1];
        scale(&picture, &Placement::fit((2, 2), (1, 1)), &mut out, 1);
        assert_eq!(out, [1]);
    }
}
