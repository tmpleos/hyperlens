//! Shapes the host draws over the guest's screen: lines, box outlines, filled boxes and text,
//! in any color and see-through.
//!
//! Shapes are in the guest's screen pixels, with (0, 0) the top left corner of its picture, and
//! sizes and line widths in its pixels too: they scale with the picture as the window shows it,
//! and stay where they were put on the guest's screen whatever the window's size. Nothing of
//! them is drawn outside the picture.
//!
//! The overlay is layers of shapes, each drawn over the ones before it, the oldest at the
//! bottom. Whoever draws keeps a `Layer` and replaces its shapes whenever it likes, a whole
//! picture at a time; dropping the layer takes its shapes off the screen. The guest sees none of
//! it: shapes go on the window's pixels, never into the framebuffer.

mod font;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

/// How much wider than its height's `size` a line of text is per character: cells are 6 of
/// the font's pixels across and 8 down.
pub const TEXT_ADVANCE: f32 = font::CELL.0 as f32 / font::CELL.1 as f32;

/// A color with its opacity, as `0xAARRGGBB`: alpha 0xff is opaque, 0 invisible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color(pub u32);

impl Color {
    fn alpha(self) -> u32 {
        self.0 >> 24
    }

    /// Draws this color over the `0RGB` pixel `under`.
    fn over(self, under: u32) -> u32 {
        let a = self.alpha();
        if a == 0xff {
            return self.0 & 0x00ff_ffff;
        }
        let mix = |shift: u32| {
            let (top, bottom) = ((self.0 >> shift) & 0xff, (under >> shift) & 0xff);
            // Rounded, so opaque-ish colors reach their value: (x * 255 + 127) / 255 == x.
            ((top * a + bottom * (0xff - a) + 0x7f) / 0xff) << shift
        };
        mix(16) | mix(8) | mix(0)
    }
}

/// One thing to draw, in the guest's screen pixels.
#[derive(Debug, Clone, PartialEq)]
pub enum Shape {
    /// A line from (x0, y0) to (x1, y1), `width` pixels thick.
    Line { x0: f32, y0: f32, x1: f32, y1: f32, width: f32, color: Color },
    /// The outline of the box with its top left corner at (x, y), its border `width` pixels
    /// thick, inside the box.
    Box { x: f32, y: f32, w: f32, h: f32, width: f32, color: Color },
    /// The whole box, filled.
    Fill { x: f32, y: f32, w: f32, h: f32, color: Color },
    /// One line of text with its top left corner at (x, y), `size` pixels high (a character
    /// is `size * TEXT_ADVANCE` across), in the overlay's own small font.
    Text { x: f32, y: f32, size: f32, color: Color, text: String },
}

/// Where the guest's picture is in the window: `size` pixels at `at`, scaled from a screen of
/// `screen` pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    pub screen: (usize, usize),
    pub at: (usize, usize),
    pub size: (usize, usize),
}

impl Placement {
    /// The largest size of the screen's shape that fits in a `window`-sized window, in whole
    /// pixels, in its middle.
    pub fn fit(screen: (usize, usize), window: (usize, usize)) -> Self {
        let ((sw, sh), (ww, wh)) = (screen, window);
        let (w, h) = if ww * sh <= wh * sw {
            (ww, (ww * sh / sw).max(1))
        } else {
            ((wh * sw / sh).max(1), wh)
        };
        Self { screen, at: ((ww - w) / 2, (wh - h) / 2), size: (w, h) }
    }

    /// How many window pixels one screen pixel takes, across and down.
    fn scale(&self) -> (f32, f32) {
        let ratio = |to: usize, from: usize| to as f32 / from as f32;
        (ratio(self.size.0, self.screen.0), ratio(self.size.1, self.screen.1))
    }

    /// The window position of the screen position (x, y).
    fn window_point(&self, x: f32, y: f32) -> (f32, f32) {
        let (sx, sy) = self.scale();
        (self.at.0 as f32 + x * sx, self.at.1 as f32 + y * sy)
    }
}

/// The window's pixels, `0RGB`, `width` to a row, and the part of them shapes may cover.
struct Canvas<'a> {
    pixels: &'a mut [u32],
    width: usize,
    /// The picture: left, top, right and bottom, the last two not included.
    clip: (i64, i64, i64, i64),
}

impl Canvas<'_> {
    /// Fills the window pixels from (x0, y0) up to (x1, y1), as far as they're in the picture.
    /// Pixels are filled when their centers are inside.
    fn fill(&mut self, (x0, y0): (f32, f32), (x1, y1): (f32, f32), color: Color) {
        if color.alpha() == 0 {
            return;
        }
        let edge = |v: f32| (v - 0.5).ceil() as i64;
        let (left, top, right, bottom) = self.clip;
        let (x0, x1) = (edge(x0.min(x1)).max(left), edge(x0.max(x1)).min(right));
        let (y0, y1) = (edge(y0.min(y1)).max(top), edge(y0.max(y1)).min(bottom));
        // Wholly outside the picture, on any side.
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for y in y0..y1 {
            let row = y as usize * self.width;
            for pixel in &mut self.pixels[row + x0 as usize..row + x1 as usize] {
                *pixel = color.over(*pixel);
            }
        }
    }

    /// Fills a square `thick` window pixels across, centered on (x, y).
    fn dot(&mut self, (x, y): (f32, f32), thick: f32, color: Color) {
        let r = thick / 2.0;
        self.fill((x - r, y - r), (x + r, y + r), color);
    }

    fn line(&mut self, from: (f32, f32), to: (f32, f32), thick: f32, color: Color) {
        // Only the part that can touch the picture, so a line running far off it costs no more
        // than one across it.
        let (left, top, right, bottom) = self.clip;
        let near =
            (left as f32 - thick, top as f32 - thick, right as f32 + thick, bottom as f32 + thick);
        let Some((from, to)) = clip_line(from, to, near) else { return };
        // A dot per window pixel along the longer direction. Dots more than 64 pixels across
        // overlap enough a little further apart, which keeps a line thicker than the window as
        // cheap as one across it; the edges move less than 1/128 of its width.
        let (dx, dy) = (to.0 - from.0, to.1 - from.1);
        let spacing = (thick / 64.0).max(1.0);
        let steps = (dx.abs().max(dy.abs()) / spacing).ceil().max(1.0) as usize;
        if color.alpha() == 0xff {
            for i in 0..=steps {
                let t = i as f32 / steps as f32;
                self.dot((from.0 + dx * t, from.1 + dy * t), thick, color);
            }
            return;
        }
        // See-through dots would overlap and darken, so the line is spans across its thickness,
        // each window pixel once: rows for a flat line, columns for a steep one.
        let flat = dx.abs() >= dy.abs();
        let (along0, along1) = if flat { (from.0, to.0) } else { (from.1, to.1) };
        let (start, end) = (along0.min(along1), along0.max(along1));
        let at = |v: f32| {
            let t = if along1 == along0 { 0.0 } else { (v - along0) / (along1 - along0) };
            if flat { from.1 + dy * t } else { from.0 + dx * t }
        };
        let r = thick / 2.0;
        // Spans beyond the picture's edges draw nothing, so they're not tried: a thick line
        // would have more of them than an f32 counts in ones.
        let (low, high) = if flat { (left, right) } else { (top, bottom) };
        let first = (start - r).max(low as f32 - 1.0);
        let (mut v, last) = (first.floor() + 0.5, (end + r).min(high as f32 + 1.0));
        while v < last {
            let across = at(v.clamp(start, end));
            if flat {
                self.fill((v - 0.5, across - r), (v + 0.5, across + r), color);
            } else {
                self.fill((across - r, v - 0.5), (across + r, v + 0.5), color);
            }
            v += 1.0;
        }
    }

    /// Each glyph's pixels as boxes `size / 8` screen pixels square, a row's neighbours as one.
    fn text(&mut self, (x, y): (f32, f32), size: f32, color: Color, text: &str, place: &Placement) {
        let (cell_w, cell_h) = font::CELL;
        let p = size / cell_h as f32;
        for (i, c) in text.chars().enumerate() {
            let left = x + (i as u32 * cell_w) as f32 * p;
            if place.window_point(left, y).0 > (place.at.0 + place.size.0) as f32 {
                break; // Off the picture's right, as is the rest.
            }
            for (r, &bits) in font::glyph(c).iter().enumerate() {
                let top = y + r as f32 * p;
                let mut col = 0;
                while col < 5 {
                    if bits & (0x10 >> col) == 0 {
                        col += 1;
                        continue;
                    }
                    let start = col;
                    while col < 5 && bits & (0x10 >> col) != 0 {
                        col += 1;
                    }
                    let (x0, x1) = (left + start as f32 * p, left + col as f32 * p);
                    self.fill(place.window_point(x0, top), place.window_point(x1, top + p), color);
                }
            }
        }
    }

    fn draw(&mut self, shape: &Shape, place: &Placement) {
        if !shape.is_finite() {
            return;
        }
        let (sx, sy) = place.scale();
        // A line at least one window pixel thick, however small the picture.
        let thick = |width: f32| (width * sx.min(sy)).max(1.0);
        match *shape {
            Shape::Text { x, y, size, color, ref text } => {
                self.text((x, y), size, color, text, place)
            }
            Shape::Line { x0, y0, x1, y1, width, color } => {
                self.line(
                    place.window_point(x0, y0),
                    place.window_point(x1, y1),
                    thick(width),
                    color,
                );
            }
            Shape::Fill { x, y, w, h, color } => {
                self.fill(place.window_point(x, y), place.window_point(x + w, y + h), color);
            }
            Shape::Box { x, y, w, h, width, color } => {
                let (left, top) = place.window_point(x, y);
                let (right, bottom) = place.window_point(x + w, y + h);
                let (left, right) = (left.min(right), left.max(right));
                let (top, bottom) = (top.min(bottom), top.max(bottom));
                // Edges inside the box, not overlapping where they meet, so a see-through
                // outline is even all round.
                let tx = (width * sx).max(1.0).min((right - left) / 2.0);
                let ty = (width * sy).max(1.0).min((bottom - top) / 2.0);
                self.fill((left, top), (right, top + ty), color);
                self.fill((left, bottom - ty), (right, bottom), color);
                self.fill((left, top + ty), (left + tx, bottom - ty), color);
                self.fill((right - tx, top + ty), (right, bottom - ty), color);
            }
        }
    }
}

/// The part of the line from `from` to `to` inside `rect` (left, top, right, bottom), if any
/// (Liang and Barsky's way).
fn clip_line(
    from: (f32, f32),
    to: (f32, f32),
    (left, top, right, bottom): (f32, f32, f32, f32),
) -> Option<((f32, f32), (f32, f32))> {
    // In f64: a line from a billion pixels away still lands on the right pixels.
    let (from, to) = ((f64::from(from.0), f64::from(from.1)), (f64::from(to.0), f64::from(to.1)));
    let (left, top, right, bottom) =
        (f64::from(left), f64::from(top), f64::from(right), f64::from(bottom));
    let (dx, dy) = (to.0 - from.0, to.1 - from.1);
    let (mut t0, mut t1) = (0.0f64, 1.0f64);
    // Each edge as (p, q): the line is inside it where p * t <= q.
    for (p, q) in
        [(-dx, from.0 - left), (dx, right - from.0), (-dy, from.1 - top), (dy, bottom - from.1)]
    {
        if p == 0.0 {
            if q < 0.0 {
                return None; // Parallel to the edge, and outside it.
            }
            continue;
        }
        let t = q / p;
        if p < 0.0 {
            t0 = t0.max(t);
        } else {
            t1 = t1.min(t);
        }
        if t0 > t1 {
            return None;
        }
    }
    let at = |t: f64| ((from.0 + dx * t) as f32, (from.1 + dy * t) as f32);
    Some((at(t0), at(t1)))
}

impl Shape {
    fn is_finite(&self) -> bool {
        let numbers: &[f32] = match self {
            Shape::Line { x0, y0, x1, y1, width, .. } => &[*x0, *y0, *x1, *y1, *width],
            Shape::Box { x, y, w, h, width, .. } => &[*x, *y, *w, *h, *width],
            Shape::Fill { x, y, w, h, .. } => &[*x, *y, *w, *h],
            Shape::Text { x, y, size, .. } => &[*x, *y, *size],
        };
        numbers.iter().all(|n| n.is_finite())
    }
}

#[derive(Default)]
struct Layers {
    /// By when they were made, so the oldest draws first.
    shapes: BTreeMap<u64, Vec<Shape>>,
    next: u64,
    /// Changes with every change of the shapes.
    version: u64,
}

/// Every layer of shapes over the guest's screen. Clones share them.
#[derive(Clone, Default)]
pub struct Overlay(Arc<Mutex<Layers>>);

impl Overlay {
    fn lock(&self) -> MutexGuard<'_, Layers> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new layer, over all the others, with nothing on it yet.
    pub fn layer(&self) -> Layer {
        let mut layers = self.lock();
        let id = layers.next;
        layers.next += 1;
        layers.shapes.insert(id, Vec::new());
        Layer { overlay: self.clone(), id }
    }

    /// A number that changes whenever the shapes do, so a window can tell it must redraw.
    pub fn version(&self) -> u64 {
        self.lock().version
    }

    /// Draws every shape over `pixels`, the `0RGB` pixels of a window `window` pixels in size,
    /// with the guest's picture at `place`.
    pub fn draw(&self, pixels: &mut [u32], window: (usize, usize), place: &Placement) {
        assert_eq!(pixels.len(), window.0 * window.1, "the pixels fill the window");
        let (left, top) = (place.at.0 as i64, place.at.1 as i64);
        let clip = (left, top, left + place.size.0 as i64, top + place.size.1 as i64);
        let mut canvas = Canvas { pixels, width: window.0, clip };
        for shape in self.lock().shapes.values().flatten() {
            canvas.draw(shape, place);
        }
    }
}

/// One layer of shapes. Dropping it takes them off the screen.
pub struct Layer {
    overlay: Overlay,
    id: u64,
}

impl Layer {
    /// Replaces the layer's shapes with `shapes`.
    pub fn set(&self, shapes: Vec<Shape>) {
        let mut layers = self.overlay.lock();
        let old = layers.shapes.insert(self.id, shapes);
        // Nothing on the screen changes when an empty layer stays empty, as it does over and
        // over while there's nothing to draw.
        if old.is_none_or(|old| !old.is_empty() || !layers.shapes[&self.id].is_empty()) {
            layers.version += 1;
        }
    }
}

impl Drop for Layer {
    fn drop(&mut self) {
        let mut layers = self.overlay.lock();
        if layers.shapes.remove(&self.id).is_some_and(|old| !old.is_empty()) {
            layers.version += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: Color = Color(0xffff_0000);
    const SCREEN: (usize, usize) = (8, 4);

    /// An 8x4 window showing an 8x4 screen, black, with `shapes` drawn on it, as rows of
    /// characters: `.` black, `r` red, `?` anything else.
    fn render(shapes: Vec<Shape>) -> Vec<String> {
        render_in(shapes, SCREEN, SCREEN)
    }

    fn render_in(
        shapes: Vec<Shape>,
        screen: (usize, usize),
        window: (usize, usize),
    ) -> Vec<String> {
        let overlay = Overlay::default();
        let layer = overlay.layer();
        layer.set(shapes);
        let mut pixels = vec![0; window.0 * window.1];
        overlay.draw(&mut pixels, window, &Placement::fit(screen, window));
        let show = |&p: &u32| match p {
            0 => '.',
            0xff_0000 => 'r',
            _ => '?',
        };
        pixels.chunks(window.0).map(|row| row.iter().map(show).collect()).collect()
    }

    #[test]
    fn draws_box_outlines_inside_the_box() {
        let outline = Shape::Box { x: 1.0, y: 0.0, w: 5.0, h: 4.0, width: 1.0, color: RED };
        assert_eq!(render(vec![outline]), [".rrrrr..", ".r...r..", ".r...r..", ".rrrrr.."]);
        let thick = Shape::Box { x: 0.0, y: 0.0, w: 8.0, h: 4.0, width: 2.0, color: RED };
        assert_eq!(render(vec![thick]), ["rrrrrrrr", "rrrrrrrr", "rrrrrrrr", "rrrrrrrr"]);
    }

    #[test]
    fn fills_and_clips_to_the_picture() {
        let fill = Shape::Fill { x: 6.0, y: -2.0, w: 10.0, h: 3.0, color: RED };
        assert_eq!(render(vec![fill]), ["......rr", "........", "........", "........"]);
        // Wholly off the screen, and with a negative size.
        let off = Shape::Fill { x: -5.0, y: 9.0, w: 2.0, h: 2.0, color: RED };
        let backwards = Shape::Fill { x: 2.0, y: 2.0, w: -2.0, h: -1.0, color: RED };
        assert_eq!(render(vec![off, backwards]), ["........", "rr......", "........", "........"]);
        // Off each side, and beyond the window too.
        let beyond = [(9.0, 1.0), (-9.0, 1.0), (1.0, 5.0), (1.0, -9.0), (20.0, 20.0)];
        let shapes = beyond.map(|(x, y)| Shape::Fill { x, y, w: 2.0, h: 2.0, color: RED });
        assert_eq!(render(shapes.to_vec()), ["........"; 4]);
        let outlines =
            beyond.map(|(x, y)| Shape::Box { x, y, w: 2.0, h: 2.0, width: 1.0, color: RED });
        assert_eq!(render(outlines.to_vec()), ["........"; 4]);
        // In a window with black bars, off the picture's right is still inside the window.
        let right = Shape::Fill { x: 8.5, y: 0.0, w: 3.0, h: 4.0, color: RED };
        assert!(render_in(vec![right], SCREEN, (20, 4)).iter().all(|r| !r.contains('r')));
    }

    #[test]
    fn draws_lines() {
        let across = Shape::Line { x0: 0.5, y0: 1.5, x1: 7.5, y1: 1.5, width: 1.0, color: RED };
        assert_eq!(render(vec![across]), ["........", "rrrrrrrr", "........", "........"]);
        let diagonal = Shape::Line { x0: 0.5, y0: 0.5, x1: 3.5, y1: 3.5, width: 1.0, color: RED };
        assert_eq!(render(vec![diagonal]), ["r.......", ".r......", "..r.....", "...r...."]);
        // Far off the screen it draws nothing, and across it only what's on it, quickly.
        let far = Shape::Line { x0: -1e9, y0: -1e9, x1: -1e9, y1: 1e9, width: 1.0, color: RED };
        assert_eq!(render(vec![far]), ["........"; 4]);
        let long = Shape::Line { x0: -1e9, y0: 2.5, x1: 1e9, y1: 2.5, width: 1.0, color: RED };
        assert_eq!(render(vec![long]), ["........", "........", "rrrrrrrr", "........"]);
        let nan = Shape::Line { x0: f32::NAN, y0: 0.0, x1: 4.0, y1: 4.0, width: 1.0, color: RED };
        assert_eq!(render(vec![nan]), ["........"; 4]);
    }

    #[test]
    fn clips_lines_to_a_rectangle() {
        let rect = (0.0, 0.0, 10.0, 10.0);
        assert_eq!(clip_line((-5.0, 5.0), (15.0, 5.0), rect), Some(((0.0, 5.0), (10.0, 5.0))));
        assert_eq!(clip_line((2.0, 2.0), (3.0, 4.0), rect), Some(((2.0, 2.0), (3.0, 4.0))));
        assert_eq!(clip_line((-5.0, -1.0), (15.0, -1.0), rect), None);
        assert_eq!(clip_line((-5.0, 4.0), (4.0, -5.0), rect), None);
    }

    #[test]
    fn see_through_lines_cover_each_pixel_once() {
        let color = Color(0x80ff_0000);
        let line = Shape::Line { x0: 0.5, y0: 0.5, x1: 7.5, y1: 2.5, width: 2.0, color };
        let overlay = Overlay::default();
        let layer = overlay.layer();
        layer.set(vec![line]);
        let mut pixels = vec![0; 8 * 4];
        overlay.draw(&mut pixels, SCREEN, &Placement::fit(SCREEN, SCREEN));
        let half = color.over(0);
        assert!(pixels.iter().all(|&p| p == 0 || p == half), "{pixels:x?}");
        assert!(pixels.iter().filter(|&&p| p == half).count() >= 8);
    }

    #[test]
    fn lines_wider_than_the_picture_cover_it_quickly() {
        let started = std::time::Instant::now();
        let wide = |width, color| Shape::Line { x0: 0.0, y0: 1.0, x1: 8.0, y1: 1.0, width, color };
        assert_eq!(render(vec![wide(1e8, RED)]), ["rrrrrrrr"; 4]);
        let mut pixels = vec![0; 8 * 4];
        let overlay = Overlay::default();
        let layer = overlay.layer();
        let see_through = Color(0x80ff_0000);
        layer.set(vec![wide(1e8, see_through), wide(1e30, see_through)]);
        overlay.draw(&mut pixels, SCREEN, &Placement::fit(SCREEN, SCREEN));
        let twice = see_through.over(see_through.over(0));
        assert!(pixels.iter().all(|&p| p == twice), "{pixels:x?}");
        // Beside the picture, a wide line reaches in as far as its width says, either way.
        for color in [RED, see_through] {
            let beside =
                Shape::Line { x0: -1e3, y0: -100.0, x1: 1e3, y1: -100.0, width: 204.0, color };
            let rows = render(vec![beside]);
            assert!(rows[..2].iter().all(|r| !r.contains('.')), "{rows:?}");
            assert_eq!(rows[2..], ["........"; 2]);
        }
        assert!(started.elapsed().as_secs() < 5, "took {:?}", started.elapsed());
    }

    #[test]
    fn scales_with_the_picture() {
        // The 8x4 screen doubled, in a 20x8 window: 16x8, two pixels in from each side.
        let outline = Shape::Box { x: 0.0, y: 0.0, w: 2.0, h: 2.0, width: 1.0, color: RED };
        let rows = render_in(vec![outline], SCREEN, (20, 8));
        assert_eq!(
            rows[..5],
            [
                "..rrrr..............",
                "..rrrr..............",
                "..rrrr..............",
                "..rrrr..............",
                "...................."
            ]
        );
    }

    #[test]
    fn writes_text() {
        // 8 pixels high: the font's own size, one pixel each.
        let text =
            |text: &str| Shape::Text { x: 0.0, y: 0.0, size: 8.0, color: RED, text: text.into() };
        let rows = render_in(vec![text("Hi")], (12, 8), (12, 8));
        let expected = [
            "r...r..###..",
            "r...r...r...",
            "r...r...r...",
            "rrrrr...r...",
            "r...r...r...",
            "r...r...r...",
            "r...r..###..",
            "............",
        ];
        assert_eq!(rows, expected.map(|r| r.replace('#', "r")));
        // Twice the size, from (1, 1): each pixel 2x2.
        let big = Shape::Text { x: 1.0, y: 1.0, size: 16.0, color: RED, text: "|".into() };
        let rows = render_in(vec![big], (12, 16), (12, 16));
        assert_eq!(rows[0], "............");
        assert!(rows[1..15].iter().all(|r| r == ".....rr....."), "{rows:?}");
    }

    #[test]
    fn blends_see_through_colors() {
        assert_eq!(Color(0xff12_3456).over(0xabcdef), 0x123456);
        assert_eq!(Color(0x0012_3456).over(0xabcdef), 0xabcdef);
        assert_eq!(Color(0x80ff_ffff).over(0x000000), 0x808080);
        assert_eq!(Color(0x8000_0000).over(0xffffff), 0x7f7f7f);
    }

    #[test]
    fn layers_stack_and_go_when_dropped() {
        let overlay = Overlay::default();
        let below = overlay.layer();
        let above = overlay.layer();
        let v0 = overlay.version();
        above.set(vec![Shape::Fill { x: 0.0, y: 0.0, w: 8.0, h: 4.0, color: RED }]);
        below.set(vec![Shape::Fill { x: 0.0, y: 0.0, w: 8.0, h: 4.0, color: Color(0xff00_ff00) }]);
        let v1 = overlay.version();
        assert_ne!(v0, v1);
        let place = Placement::fit(SCREEN, SCREEN);
        let mut pixels = vec![0; 32];
        overlay.draw(&mut pixels, SCREEN, &place);
        assert!(pixels.iter().all(|&p| p == 0xff_0000), "the newer layer is on top");
        drop(above);
        assert_ne!(overlay.version(), v1);
        overlay.draw(&mut pixels, SCREEN, &place);
        assert!(pixels.iter().all(|&p| p == 0x00_ff00));
        drop(below);
        pixels.fill(0);
        overlay.draw(&mut pixels, SCREEN, &place);
        assert!(pixels.iter().all(|&p| p == 0));
    }

    #[test]
    fn an_empty_layer_kept_empty_changes_nothing() {
        let overlay = Overlay::default();
        let layer = overlay.layer();
        let v = overlay.version();
        layer.set(Vec::new());
        layer.set(Vec::new());
        assert_eq!(overlay.version(), v);
        drop(layer);
        assert_eq!(overlay.version(), v);
    }

    #[test]
    fn fits_the_picture_in_the_window() {
        let place = Placement::fit((640, 400), (1280, 1000));
        assert_eq!(place, Placement { screen: (640, 400), at: (0, 100), size: (1280, 800) });
        let place = Placement::fit((2, 2), (4, 2));
        assert_eq!((place.at, place.size), ((1, 0), (2, 2)));
    }
}
