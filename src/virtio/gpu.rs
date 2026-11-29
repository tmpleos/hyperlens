//! A virtio GPU (device type 16) with one scanout: section 5.7 of the virtio spec.
//!
//! The driver keeps its pictures in resources: images the device holds, each with backing pages
//! in guest RAM that the driver draws in. A transfer copies part of the backing into the
//! resource, a scanout shows (part of) a resource on the screen, and a flush says which part of a
//! resource changed. The screen is a `Framebuffer`, the same memory the window and `hyperlens
//! view` read, so a flush of the resource on the scanout copies the changed part there.
//!
//! The cursor is a 64x64 resource the driver loads through the cursor queue, which the device
//! blends over the picture where the driver moves it, as a display controller's cursor plane
//! would: the guest never draws it into its own pictures.
//!
//! The scanout has an EDID (`VIRTIO_GPU_F_EDID`, see `edid`) whose preferred mode is the
//! screen's size at its refresh rate, which Linux paces page flips to. Linux also offers the
//! size from `GET_DISPLAY_INFO` at 60 Hz, and the usual modes up to 8K. A screen an EDID can't
//! describe has none.
//!
//! Where the resources live is up to a `Backend`. In 2D (`Software`) they're memory here, and
//! the device handles each command as the driver queues it, under its lock, so a fenced
//! command's fence has signalled by the time its response is in the used ring. In 3D
//! (`gpu3d::Virgl`) virglrenderer keeps them on the host's GPU and runs the guest's command
//! streams there; its GL context is current on one thread, so the device hands the commands to
//! that thread, which answers a fenced one once the host GPU has done the work before it.
//!
//! With Venus (the guest's Vulkan) the device also has blobs, resources whose memory the host
//! allocates (`RESOURCE_CREATE_BLOB`) and maps into a window the guest sees, a shared memory
//! region (`RESOURCE_MAP_BLOB`); contexts that say which API they're for (`F_CONTEXT_INIT`);
//! and fences on rings of a context, which complete in order on their ring only.

use std::collections::HashMap;
use std::io;

use super::edid;
use super::queue::Chain;
use super::virgl::{Blob, Box3, CreateArgs, Transfer};
use super::{Queues, VirtioDevice};
use crate::framebuffer::{BYTES_PER_PIXEL, Framebuffer};
use crate::memory::GuestMemory;

pub(super) use remote::{Remote, Work};

pub(super) const CONTROL: usize = 0;
pub(super) const CURSOR: usize = 1;

/// The response carries the request's fence: the work is done.
const FLAG_FENCE: u32 = 1 << 0;
/// The fence is on the ring the header's `ring_idx` names, of the request's context.
const FLAG_INFO_RING_IDX: u32 = 1 << 1;

/// The driver may use 3D (virgl) commands.
pub(super) const F_VIRGL: u64 = 1 << 0;
/// The scanout has an EDID, which `GET_EDID` reads.
const F_EDID: u64 = 1 << 1;
/// Blob resources, and the commands that map them.
pub(super) const F_RESOURCE_BLOB: u64 = 1 << 3;
/// Contexts for an API other than virgl's (a capset in `CTX_CREATE`), and fences on rings.
pub(super) const F_CONTEXT_INIT: u64 = 1 << 4;
/// The shared memory region's id for the host's memory that blobs are mapped from.
pub(super) const SHM_HOST_VISIBLE: u8 = 1;

const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const CMD_RESOURCE_UNREF: u32 = 0x0102;
const CMD_SET_SCANOUT: u32 = 0x0103;
const CMD_RESOURCE_FLUSH: u32 = 0x0104;
const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
const CMD_GET_CAPSET_INFO: u32 = 0x0108;
const CMD_GET_CAPSET: u32 = 0x0109;
const CMD_GET_EDID: u32 = 0x010a;
const CMD_RESOURCE_CREATE_BLOB: u32 = 0x010c;
const CMD_SET_SCANOUT_BLOB: u32 = 0x010d;
pub(super) const CMD_CTX_CREATE: u32 = 0x0200;
pub(super) const CMD_CTX_DESTROY: u32 = 0x0201;
pub(super) const CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
pub(super) const CMD_CTX_DETACH_RESOURCE: u32 = 0x0203;
const CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
const CMD_TRANSFER_TO_HOST_3D: u32 = 0x0205;
const CMD_TRANSFER_FROM_HOST_3D: u32 = 0x0206;
pub(super) const CMD_SUBMIT_3D: u32 = 0x0207;
const CMD_RESOURCE_MAP_BLOB: u32 = 0x0208;
const CMD_RESOURCE_UNMAP_BLOB: u32 = 0x0209;
const CMD_UPDATE_CURSOR: u32 = 0x0300;
const CMD_MOVE_CURSOR: u32 = 0x0301;

const RESP_OK_NODATA: u32 = 0x1100;
const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
const RESP_OK_CAPSET_INFO: u32 = 0x1102;
const RESP_OK_CAPSET: u32 = 0x1103;
const RESP_OK_EDID: u32 = 0x1104;
const RESP_OK_MAP_INFO: u32 = 0x1106;
pub(super) const RESP_ERR_UNSPEC: u32 = 0x1200;
const RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
const RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
const RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
pub(super) const RESP_ERR_INVALID_CONTEXT_ID: u32 = 0x1204;
pub(super) const RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

/// `struct virtio_gpu_ctrl_hdr`: type, flags, fence id, context id, ring index and padding.
const HEADER_LEN: usize = 24;
/// The scanouts `GET_DISPLAY_INFO` always describes, used or not.
const MAX_SCANOUTS: usize = 16;
/// Each attach-backing entry: address (u64), length (u32), padding (u32).
const ENTRY_LEN: usize = 16;
/// More than any picture needs, so a driver's mistake can't make hyperlens allocate wildly.
const MAX_ENTRIES: u32 = 1 << 20;
/// The memory the resources' pixels may take together here. Linux keeps two or three screens'
/// worth, plus cursors.
const MAX_RESOURCE_BYTES: usize = 512 << 20;
const CURSOR_SIZE: u32 = 64;
/// `PIPE_TEXTURE_2D`, the target of a 2D resource.
const TARGET_2D: u32 = 2;
/// `VIRGL_BIND_RENDER_TARGET`, how a 2D resource is used.
const BIND_RENDER_TARGET: u32 = 1 << 1;
/// `VIRTIO_GPU_RESOURCE_FLAG_Y_0_TOP`: row 0 is the top one, as in a 2D resource's memory.
const FLAG_Y_0_TOP: u32 = 1 << 0;

/// The pixel formats a resource can have on the screen, all 32 bits; the name lists the bytes
/// in memory order. The numbers are Gallium's (`VIRGL_FORMAT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Bgra,
    Bgrx,
    Argb,
    Xrgb,
    Rgba,
    Xbgr,
    Abgr,
    Rgbx,
}

impl Format {
    fn from_virtio(format: u32) -> Option<Self> {
        Some(match format {
            1 => Self::Bgra,
            2 => Self::Bgrx,
            3 => Self::Argb,
            4 => Self::Xrgb,
            67 => Self::Rgba,
            68 => Self::Xbgr,
            121 => Self::Abgr,
            134 => Self::Rgbx,
            _ => return None,
        })
    }

    /// A pixel as the screen's blue, green, red, then alpha (255 where the format has none).
    fn to_bgra(self, p: [u8; 4]) -> [u8; 4] {
        match self {
            Self::Bgra => p,
            Self::Bgrx => [p[0], p[1], p[2], 255],
            Self::Argb => [p[3], p[2], p[1], p[0]],
            Self::Xrgb => [p[3], p[2], p[1], 255],
            Self::Rgba => [p[2], p[1], p[0], p[3]],
            Self::Xbgr => [p[1], p[2], p[3], 255],
            Self::Abgr => [p[1], p[2], p[3], p[0]],
            Self::Rgbx => [p[2], p[1], p[0], 255],
        }
    }
}

/// A rectangle in pixels: `struct virtio_gpu_rect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    fn parse(b: &[u8]) -> Self {
        Self { x: u32_at(b, 0), y: u32_at(b, 4), width: u32_at(b, 8), height: u32_at(b, 12) }
    }

    /// Whether it lies inside a `width` by `height` image (an empty one anywhere on it).
    fn fits(&self, width: u32, height: u32) -> bool {
        u64::from(self.x) + u64::from(self.width) <= u64::from(width)
            && u64::from(self.y) + u64::from(self.height) <= u64::from(height)
    }

    fn intersect(&self, other: &Rect) -> Option<Rect> {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let right = (u64::from(self.x) + u64::from(self.width))
            .min(u64::from(other.x) + u64::from(other.width));
        let bottom = (u64::from(self.y) + u64::from(self.height))
            .min(u64::from(other.y) + u64::from(other.height));
        (right > u64::from(x) && bottom > u64::from(y)).then(|| Rect {
            x,
            y,
            width: (right - u64::from(x)) as u32,
            height: (bottom - u64::from(y)) as u32,
        })
    }

    /// The transfer of this rectangle of a resource `width` pixels wide, between it and memory
    /// that holds the whole picture, rows `width * 4` bytes apart, with the rectangle `offset`
    /// bytes in.
    pub fn transfer(&self, width: u32, offset: u64) -> Transfer {
        let region = Box3 { x: self.x, y: self.y, z: 0, w: self.width, h: self.height, d: 1 };
        Transfer { stride: width * BYTES_PER_PIXEL as u32, region, offset, ..Transfer::default() }
    }
}

/// What the device knows about a resource, whichever backend holds it.
pub(super) struct Resource {
    /// None for a format the screen can't show.
    format: Option<Format>,
    pub width: u32,
    pub height: u32,
    /// The picture, rows `width * 4` bytes apart, if the backend keeps it here (`HOLDS_PIXELS`);
    /// otherwise what was last fetched for the screen, or nothing yet.
    pub pixels: Vec<u8>,
}

impl Resource {
    fn stride(&self) -> usize {
        self.width as usize * BYTES_PER_PIXEL
    }

    fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        let at = y as usize * self.stride() + x as usize * BYTES_PER_PIXEL;
        self.pixels.get(at..at + 4).map_or([0; 4], |p| p.try_into().expect("four bytes"))
    }

    /// Bytes a picture of it takes here.
    fn size(&self) -> Option<usize> {
        (self.width as usize).checked_mul(self.height as usize)?.checked_mul(BYTES_PER_PIXEL)
    }
}

/// A capset the device offers: its id, highest version and size.
pub(super) type Capset = (u32, u32, u32);

/// Where the resources live, and what runs the commands about them that aren't the screen's.
pub(super) trait Backend {
    /// Whether `Resource::pixels` holds the picture, which transfers fill, rather than a copy
    /// `fetch` makes for the screen.
    const HOLDS_PIXELS: bool;

    fn features(&self) -> u64;
    fn capsets(&self) -> &[Capset];
    /// Capset `id`'s bytes at `version`.
    fn capset(&self, id: u32, version: u32) -> Option<Vec<u8>>;
    fn create(&mut self, args: &CreateArgs) -> Result<(), u32>;
    fn unref(&mut self, id: u32);
    /// Gives resource `id` the guest memory `entries` list as its backing.
    fn attach(&mut self, id: u32, entries: &[(u64, u32)]) -> Result<(), u32>;
    fn detach(&mut self, id: u32);
    /// Copies `transfer`'s region from resource `id`'s backing into the resource.
    fn transfer_to_host(
        &mut self,
        id: u32,
        resource: &mut Resource,
        transfer: &Transfer,
        mem: &GuestMemory,
    ) -> Result<(), u32>;
    /// The other way.
    fn transfer_from_host(&mut self, id: u32, transfer: &Transfer) -> Result<(), u32>;
    /// Brings `rect` of `resource.pixels` up to date with the resource, to show it.
    fn fetch(&mut self, id: u32, resource: &mut Resource, rect: Rect);
    /// Reads `rect` of resource `id`, which is as wide as `screen` and in its pixel format,
    /// straight onto the screen at the same place, sparing `fetch`'s copy and `present`'s;
    /// false if it can't.
    fn fetch_to_screen(&mut self, _id: u32, _rect: Rect, _screen: &Framebuffer) -> bool {
        false
    }
    /// Runs a context command (create, destroy, attach, detach, submit) for context `ctx`.
    fn context(&mut self, kind: u32, ctx: u32, body: &[u8]) -> Result<(), u32>;
    fn reset(&mut self);
    /// Creates `blob`, in the guest memory `entries` lists if its memory is the guest's.
    fn create_blob(&mut self, _blob: &Blob, _entries: &[(u64, u32)]) -> Result<(), u32> {
        Err(RESP_ERR_UNSPEC)
    }
    /// Maps blob `id` into the shared memory region, `offset` bytes in; returns how the guest
    /// should cache it (`MAP_CACHE_*`).
    fn map_blob(&mut self, _id: u32, _offset: u64) -> Result<u32, u32> {
        Err(RESP_ERR_UNSPEC)
    }
    fn unmap_blob(&mut self, _id: u32) -> Result<(), u32> {
        Err(RESP_ERR_UNSPEC)
    }
    /// Blob `id` goes on a scanout, `width` by `height` in `format` (`SET_SCANOUT_BLOB`).
    fn show_blob(&mut self, _id: u32, _width: u32, _height: u32, _format: u32) {}
}

/// 2D: the resources are memory here, and transfers copy straight from their backing.
#[derive(Default)]
pub struct Software {
    backings: HashMap<u32, Backing>,
}

impl Backend for Software {
    const HOLDS_PIXELS: bool = true;

    fn features(&self) -> u64 {
        0
    }

    fn capsets(&self) -> &[Capset] {
        &[]
    }

    fn capset(&self, _id: u32, _version: u32) -> Option<Vec<u8>> {
        None
    }

    fn create(&mut self, args: &CreateArgs) -> Result<(), u32> {
        // Only what RESOURCE_CREATE_2D makes.
        if args.target != TARGET_2D || args.depth != 1 || args.array_size != 1 {
            return Err(RESP_ERR_UNSPEC);
        }
        Ok(())
    }

    fn unref(&mut self, id: u32) {
        self.backings.remove(&id);
    }

    fn attach(&mut self, id: u32, entries: &[(u64, u32)]) -> Result<(), u32> {
        self.backings.insert(id, Backing::new(entries));
        Ok(())
    }

    fn detach(&mut self, id: u32) {
        self.backings.remove(&id);
    }

    fn transfer_to_host(
        &mut self,
        id: u32,
        resource: &mut Resource,
        transfer: &Transfer,
        mem: &GuestMemory,
    ) -> Result<(), u32> {
        let r = transfer.region;
        let rect = Rect { x: r.x, y: r.y, width: r.w, height: r.h };
        if r.z != 0 || r.d != 1 || !rect.fits(resource.width, resource.height) {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        let backing = self.backings.get(&id).ok_or(RESP_ERR_INVALID_PARAMETER)?;
        let stride = resource.stride();
        let len = r.w as usize * BYTES_PER_PIXEL;
        // Row by row: the backing holds the whole image, `stride` bytes a row, and the
        // rectangle starts `offset` bytes in.
        for row in 0..r.h as usize {
            let to = (r.y as usize + row) * stride + r.x as usize * BYTES_PER_PIXEL;
            let from = transfer.offset.checked_add((row * stride) as u64);
            let from = from.ok_or(RESP_ERR_INVALID_PARAMETER)?;
            let ok = backing.read(mem, from, &mut resource.pixels[to..to + len]);
            if !ok.map_err(|_| RESP_ERR_UNSPEC)? {
                return Err(RESP_ERR_INVALID_PARAMETER);
            }
        }
        Ok(())
    }

    fn transfer_from_host(&mut self, _id: u32, _transfer: &Transfer) -> Result<(), u32> {
        Err(RESP_ERR_UNSPEC)
    }

    fn fetch(&mut self, _id: u32, _resource: &mut Resource, _rect: Rect) {}

    fn context(&mut self, _kind: u32, _ctx: u32, _body: &[u8]) -> Result<(), u32> {
        Err(RESP_ERR_UNSPEC)
    }

    fn reset(&mut self) {
        self.backings.clear();
    }
}

/// Guest memory pieces that read as one buffer, in order.
#[derive(Default)]
struct Backing {
    /// Each piece's guest address and length, and where it starts in the buffer.
    pieces: Vec<(u64, u64, u64)>,
}

impl Backing {
    fn new(entries: &[(u64, u32)]) -> Self {
        let mut start = 0;
        let pieces = entries
            .iter()
            .map(|&(addr, len)| {
                let piece = (addr, u64::from(len), start);
                start += u64::from(len);
                piece
            })
            .collect();
        Self { pieces }
    }

    fn len(&self) -> u64 {
        self.pieces.last().map_or(0, |&(_, len, start)| start + len)
    }

    /// Copies the bytes at `offset` in the buffer into `buf`; false if the buffer is shorter.
    fn read(
        &self,
        mem: &GuestMemory,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<bool, crate::memory::MemoryError> {
        if offset.checked_add(buf.len() as u64).is_none_or(|end| end > self.len()) {
            return Ok(false);
        }
        // The first piece that ends after `offset`.
        let mut i = self.pieces.partition_point(|&(_, len, start)| start + len <= offset);
        let (mut at, mut done) = (offset, 0);
        while done < buf.len() {
            let (addr, len, start) = self.pieces[i];
            let n = ((start + len - at) as usize).min(buf.len() - done);
            mem.read(addr + (at - start), &mut buf[done..done + n])?;
            (at, done, i) = (at + n as u64, done + n, i + 1);
        }
        Ok(true)
    }
}

/// What the scanout shows: `rect` of resource `resource`, at the screen's top left.
#[derive(Debug, Clone, Copy)]
struct Scanout {
    resource: u32,
    rect: Rect,
}

/// The cursor image, as the screen's pixels with alpha, and where it is.
#[derive(Default)]
struct Cursor {
    image: Option<Vec<[u8; 4]>>,
    /// The point in the image that the pointer is at.
    hot: (i64, i64),
    /// Screen position of the image's top left: the pointer less the hot spot.
    x: i64,
    y: i64,
}

impl Cursor {
    /// The screen pixels it covers, clipped to the screen.
    fn rect(&self, screen: &Rect) -> Option<Rect> {
        self.image.as_ref()?;
        let size = i64::from(CURSOR_SIZE);
        let (left, top) = (self.x.max(0), self.y.max(0));
        let right = (self.x + size).min(i64::from(screen.width));
        let bottom = (self.y + size).min(i64::from(screen.height));
        (right > left && bottom > top).then(|| Rect {
            x: left as u32,
            y: top as u32,
            width: (right - left) as u32,
            height: (bottom - top) as u32,
        })
    }
}

/// A command's fence: its id, its context, and its ring of the context if it's on one (else
/// it's on the device's one timeline, after every fence before it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Fence {
    pub id: u64,
    pub ctx: u32,
    pub ring: Option<u8>,
}

/// What a command left to do once it ran: its response is written, `len` bytes, and a fenced
/// one names its fence, for a backend that works asynchronously to answer once the fence
/// completes. A failed command is fenced too: the guest takes a fence's answer as the end of
/// every fence before it on its timeline, which may still be running.
pub(super) struct Done {
    pub len: u32,
    pub fence: Option<Fence>,
    /// The command left work for `Engine::finish`, which can wait until the answer is out:
    /// a flush's read back. The answer goes now, fence or not.
    pub deferred: bool,
}

/// The commands, whichever backend runs them, and the screen.
pub(super) struct Engine<B> {
    screen: Framebuffer,
    resources: HashMap<u32, Resource>,
    /// Bytes the resources' pixels take here.
    used: usize,
    scanout: Option<Scanout>,
    cursor: Cursor,
    /// A flush of resource `id`'s `rect` whose picture `finish` reads back onto the screen.
    deferred: Option<(u32, Rect)>,
    pub backend: B,
}

impl<B: Backend> Engine<B> {
    pub fn new(screen: Framebuffer, backend: B) -> Self {
        screen.track();
        let mut engine = Self {
            screen,
            resources: HashMap::new(),
            used: 0,
            scanout: None,
            cursor: Cursor::default(),
            deferred: None,
            backend,
        };
        engine.blank();
        engine
    }

    fn screen_rect(&self) -> Rect {
        let mode = self.screen.mode();
        Rect { x: 0, y: 0, width: mode.width.into(), height: mode.height.into() }
    }

    fn blank(&mut self) {
        let mode = self.screen.mode();
        let row = vec![0u8; mode.stride()];
        for y in 0..usize::from(mode.height) {
            self.screen.write_at(y * mode.stride(), &row).expect("on the screen");
        }
        self.screen.shown();
    }

    pub fn reset(&mut self) {
        for id in self.resources.keys().copied().collect::<Vec<_>>() {
            self.backend.detach(id);
            self.backend.unref(id);
        }
        self.resources.clear();
        self.backend.reset();
        self.used = 0;
        self.scanout = None;
        self.cursor = Cursor::default();
        self.deferred = None;
        self.blank();
    }

    /// Runs the command in `chain` and writes its response.
    pub fn command(&mut self, chain: &Chain, mem: &mut GuestMemory) -> Done {
        let request = match chain.read_all(mem) {
            Ok(r) if r.len() >= HEADER_LEN => r,
            _ => {
                let len = respond(chain, mem, &[0; HEADER_LEN], RESP_ERR_UNSPEC, &[]);
                return Done { len, fence: None, deferred: false };
            }
        };
        let (kind, ctx, body) = (u32_at(&request, 0), u32_at(&request, 16), &request[HEADER_LEN..]);
        let (code, data) = match self.run(kind, ctx, body, mem) {
            Ok(reply) => reply,
            Err(code) => (code, Vec::new()),
        };
        let len = respond(chain, mem, &request, code, &data);
        Done { len, fence: fence_of(&request), deferred: self.deferred.is_some() }
    }

    /// Runs one command; returns the response type and what follows the header.
    fn run(
        &mut self,
        kind: u32,
        ctx: u32,
        body: &[u8],
        mem: &GuestMemory,
    ) -> Result<(u32, Vec<u8>), u32> {
        let need = |len: usize| if body.len() >= len { Ok(()) } else { Err(RESP_ERR_UNSPEC) };
        let ok = || Ok((RESP_OK_NODATA, Vec::new()));
        match kind {
            CMD_GET_DISPLAY_INFO => Ok((RESP_OK_DISPLAY_INFO, self.display_info())),
            CMD_GET_EDID => {
                need(4)?;
                if u32_at(body, 0) != 0 {
                    return Err(RESP_ERR_INVALID_SCANOUT_ID);
                }
                let edid = edid::edid(self.screen.mode()).ok_or(RESP_ERR_UNSPEC)?;
                // `struct virtio_gpu_resp_edid`: size, padding, then 1024 bytes.
                let mut reply = vec![0u8; 8 + 1024];
                reply[..4].copy_from_slice(&(edid::LEN as u32).to_le_bytes());
                reply[8..8 + edid::LEN].copy_from_slice(&edid);
                Ok((RESP_OK_EDID, reply))
            }
            CMD_RESOURCE_CREATE_2D => {
                need(16)?;
                let [handle, format, width, height] = words(body);
                self.create(CreateArgs {
                    handle,
                    format,
                    width,
                    height,
                    bind: BIND_RENDER_TARGET,
                    flags: FLAG_Y_0_TOP,
                    ..one_layer()
                })?;
                ok()
            }
            CMD_RESOURCE_CREATE_3D => {
                need(44)?;
                let [h, target, format, bind, width, height, depth, layers, levels, samples, flags] =
                    words(body);
                self.create(CreateArgs {
                    handle: h,
                    target,
                    format,
                    bind,
                    width,
                    height,
                    depth,
                    array_size: layers,
                    last_level: levels,
                    nr_samples: samples,
                    flags,
                })?;
                ok()
            }
            CMD_RESOURCE_UNREF => {
                need(4)?;
                self.unref(u32_at(body, 0))?;
                ok()
            }
            CMD_SET_SCANOUT => {
                need(24)?;
                let (rect, scanout, id) = (Rect::parse(body), u32_at(body, 16), u32_at(body, 20));
                self.set_scanout(scanout, id, rect)?;
                ok()
            }
            CMD_RESOURCE_FLUSH => {
                need(20)?;
                self.flush(u32_at(body, 16), Rect::parse(body))?;
                ok()
            }
            CMD_TRANSFER_TO_HOST_2D => {
                need(28)?;
                let (rect, offset, id) = (Rect::parse(body), u64_at(body, 16), u32_at(body, 24));
                let resource = self.resources.get_mut(&id).ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
                if !rect.fits(resource.width, resource.height) {
                    return Err(RESP_ERR_INVALID_PARAMETER);
                }
                let transfer = rect.transfer(resource.width, offset);
                self.backend.transfer_to_host(id, resource, &transfer, mem)?;
                ok()
            }
            CMD_TRANSFER_TO_HOST_3D | CMD_TRANSFER_FROM_HOST_3D => {
                need(48)?;
                let [x, y, z, w, h, d] = words(body);
                let (offset, id) = (u64_at(body, 24), u32_at(body, 32));
                let [level, stride, layer_stride] = words(&body[36..]);
                let region = Box3 { x, y, z, w, h, d };
                let transfer = Transfer { ctx, level, stride, layer_stride, region, offset };
                let resource = self.resources.get_mut(&id).ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
                if kind == CMD_TRANSFER_TO_HOST_3D {
                    self.backend.transfer_to_host(id, resource, &transfer, mem)?;
                } else {
                    self.backend.transfer_from_host(id, &transfer)?;
                }
                ok()
            }
            CMD_RESOURCE_ATTACH_BACKING => {
                need(8)?;
                let (id, count) = (u32_at(body, 0), u32_at(body, 4));
                let entries = entries(body, 8, count)?;
                if !self.resources.contains_key(&id) {
                    return Err(RESP_ERR_INVALID_RESOURCE_ID);
                }
                self.backend.attach(id, &entries)?;
                ok()
            }
            CMD_RESOURCE_DETACH_BACKING => {
                need(4)?;
                let id = u32_at(body, 0);
                if !self.resources.contains_key(&id) {
                    return Err(RESP_ERR_INVALID_RESOURCE_ID);
                }
                self.backend.detach(id);
                ok()
            }
            CMD_GET_CAPSET_INFO => {
                need(4)?;
                let index = u32_at(body, 0) as usize;
                let &(id, version, size) =
                    self.backend.capsets().get(index).ok_or(RESP_ERR_INVALID_PARAMETER)?;
                let data = [id, version, size, 0].iter().flat_map(|v| v.to_le_bytes()).collect();
                Ok((RESP_OK_CAPSET_INFO, data))
            }
            CMD_GET_CAPSET => {
                need(8)?;
                let (id, version) = (u32_at(body, 0), u32_at(body, 4));
                let data = self.backend.capset(id, version).ok_or(RESP_ERR_INVALID_PARAMETER)?;
                Ok((RESP_OK_CAPSET, data))
            }
            CMD_CTX_CREATE | CMD_CTX_DESTROY | CMD_SUBMIT_3D => {
                self.backend.context(kind, ctx, body)?;
                ok()
            }
            CMD_CTX_ATTACH_RESOURCE | CMD_CTX_DETACH_RESOURCE => {
                need(4)?;
                if !self.resources.contains_key(&u32_at(body, 0)) {
                    return Err(RESP_ERR_INVALID_RESOURCE_ID);
                }
                self.backend.context(kind, ctx, body)?;
                ok()
            }
            CMD_RESOURCE_CREATE_BLOB => {
                need(32)?;
                let [handle, memory, flags, count] = words(body);
                let (id, size) = (u64_at(body, 16), u64_at(body, 24));
                let entries = entries(body, 32, count)?;
                if handle == 0 || self.resources.contains_key(&handle) {
                    return Err(RESP_ERR_INVALID_RESOURCE_ID);
                }
                let blob = Blob { handle, ctx, memory, flags, id, size };
                self.backend.create_blob(&blob, &entries)?;
                // Its size and format, which the screen needs, come with `SET_SCANOUT_BLOB`.
                let resource = Resource { format: None, width: 0, height: 0, pixels: Vec::new() };
                self.resources.insert(handle, resource);
                ok()
            }
            CMD_RESOURCE_MAP_BLOB => {
                need(16)?;
                let (id, offset) = (u32_at(body, 0), u64_at(body, 8));
                if !self.resources.contains_key(&id) {
                    return Err(RESP_ERR_INVALID_RESOURCE_ID);
                }
                let info = self.backend.map_blob(id, offset)?;
                Ok((RESP_OK_MAP_INFO, [info, 0].iter().flat_map(|v| v.to_le_bytes()).collect()))
            }
            CMD_RESOURCE_UNMAP_BLOB => {
                need(8)?;
                let id = u32_at(body, 0);
                if !self.resources.contains_key(&id) {
                    return Err(RESP_ERR_INVALID_RESOURCE_ID);
                }
                self.backend.unmap_blob(id)?;
                ok()
            }
            CMD_SET_SCANOUT_BLOB => {
                // The rectangle, scanout, resource, width, height, format, padding, then four
                // planes' strides and offsets, which a read back through the backend doesn't
                // need: it knows the layout.
                need(72)?;
                let (rect, scanout, id) = (Rect::parse(body), u32_at(body, 16), u32_at(body, 20));
                let [width, height, format] = words(&body[24..]);
                if id != 0 {
                    self.describe(id, width, height, format)?;
                }
                self.set_scanout(scanout, id, rect)?;
                ok()
            }
            CMD_UPDATE_CURSOR | CMD_MOVE_CURSOR => {
                need(32)?;
                // Position: scanout, x, y, padding; then the resource and the hot spot.
                let (x, y) = (i64::from(u32_at(body, 4) as i32), i64::from(u32_at(body, 8) as i32));
                let (id, hot_x, hot_y) = (u32_at(body, 16), u32_at(body, 20), u32_at(body, 24));
                self.cursor_command(kind == CMD_UPDATE_CURSOR, x, y, id, hot_x, hot_y);
                ok()
            }
            _ => Err(RESP_ERR_UNSPEC),
        }
    }

    fn display_info(&self) -> Vec<u8> {
        let mut info = vec![0u8; MAX_SCANOUTS * 24];
        let screen = self.screen_rect();
        for (at, value) in [(8, screen.width), (12, screen.height), (16, 1)] {
            info[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        info
    }

    fn create(&mut self, args: CreateArgs) -> Result<(), u32> {
        let id = args.handle;
        if id == 0 || self.resources.contains_key(&id) {
            return Err(RESP_ERR_INVALID_RESOURCE_ID);
        }
        if args.width == 0 || args.height == 0 {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        let format = Format::from_virtio(args.format);
        let mut resource =
            Resource { format, width: args.width, height: args.height, pixels: Vec::new() };
        if B::HOLDS_PIXELS {
            // A picture the screen can show, all of it here.
            format.ok_or(RESP_ERR_INVALID_PARAMETER)?;
            let size = resource
                .size()
                .filter(|&n| n <= MAX_RESOURCE_BYTES - self.used)
                .ok_or(RESP_ERR_OUT_OF_MEMORY)?;
            self.backend.create(&args)?;
            resource.pixels = vec![0; size];
            self.used += size;
        } else {
            self.backend.create(&args)?;
        }
        self.resources.insert(id, resource);
        Ok(())
    }

    /// Gives blob `id` the size and format a scanout shows it at. What was read back of it at
    /// another size goes.
    fn describe(&mut self, id: u32, width: u32, height: u32, format: u32) -> Result<(), u32> {
        if width == 0 || height == 0 {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        let resource = self.resources.get_mut(&id).ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
        if (resource.width, resource.height) != (width, height) {
            self.used -= resource.pixels.len();
            resource.pixels = Vec::new();
        }
        (resource.width, resource.height) = (width, height);
        resource.format = Format::from_virtio(format);
        self.backend.show_blob(id, width, height, format);
        Ok(())
    }

    fn unref(&mut self, id: u32) -> Result<(), u32> {
        let resource = self.resources.remove(&id).ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
        self.backend.detach(id);
        self.backend.unref(id);
        self.used -= resource.pixels.len();
        if self.scanout.is_some_and(|s| s.resource == id) {
            self.scanout = None;
            self.blank();
        }
        Ok(())
    }

    fn set_scanout(&mut self, scanout: u32, id: u32, rect: Rect) -> Result<(), u32> {
        if scanout != 0 {
            return Err(RESP_ERR_INVALID_SCANOUT_ID);
        }
        if id == 0 {
            self.scanout = None;
            self.blank();
            return Ok(());
        }
        let resource = self.resources.get(&id).ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
        if !rect.fits(resource.width, resource.height) {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        let new = Scanout { resource: id, rect };
        let flip = self.scanout.is_some_and(|old| self.fills_screen(old)) && self.fills_screen(new);
        self.scanout = Some(new);
        // A page flip from one whole-screen picture to another: the flush that follows says
        // what changed, and the rest is the same picture as on the screen (Linux flushes the
        // damage). Reading it all back here as well would take as long again, every frame.
        if flip {
            return Ok(());
        }
        self.fetch(id, rect);
        let screen = self.screen_rect();
        self.present(screen);
        Ok(())
    }

    fn flush(&mut self, id: u32, rect: Rect) -> Result<(), u32> {
        let resource = self.resources.get(&id).ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
        if !rect.fits(resource.width, resource.height) {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        let Some(scanout) = self.scanout.filter(|s| s.resource == id) else { return Ok(()) };
        // From the resource's coordinates to the screen's.
        if let Some(shown) = rect.intersect(&scanout.rect) {
            // A game's whole screen, 165 times a second, say: `finish` reads it back onto the
            // screen as it is, once the guest has its answer and goes on to the next.
            if self.fills_screen(scanout) {
                self.deferred = Some((id, shown));
                return Ok(());
            }
            self.fetch(id, shown);
            let on_screen =
                Rect { x: shown.x - scanout.rect.x, y: shown.y - scanout.rect.y, ..shown };
            self.present(on_screen);
        }
        Ok(())
    }

    /// Does what the last command left for after its answer: reads a flushed picture back onto
    /// the screen, then puts the cursor back over it. The commands after it come after it, so
    /// the guest can't draw in the picture before it's read.
    pub fn finish(&mut self) {
        let Some((id, shown)) = self.deferred.take() else { return };
        // The scanout fills the screen, so the resource's coordinates are the screen's.
        if !self.backend.fetch_to_screen(id, shown, &self.screen) {
            self.fetch(id, shown);
            self.present(shown);
            return;
        }
        match self.cursor.rect(&self.screen_rect()).and_then(|c| c.intersect(&shown)) {
            Some(under) => {
                self.fetch(id, under);
                self.present(under);
            }
            None => self.screen.shown(),
        }
    }

    /// Whether `scanout` shows a resource the size of the screen, in the screen's own pixel
    /// format, that the backend holds: one it can read back straight onto the screen. The
    /// fourth byte of each pixel there is then the resource's, not 0: it's unused in XRGB.
    fn fills_screen(&self, scanout: Scanout) -> bool {
        let screen = self.screen_rect();
        let Some(resource) = self.resources.get(&scanout.resource) else { return false };
        !B::HOLDS_PIXELS
            && scanout.rect == screen
            && resource.width == screen.width
            && matches!(resource.format, Some(Format::Bgrx | Format::Bgra))
    }

    /// Has the backend bring `rect` of resource `id`'s pixels here up to date, making room
    /// for them first if there's none yet.
    fn fetch(&mut self, id: u32, rect: Rect) {
        if B::HOLDS_PIXELS {
            return;
        }
        let Some(resource) = self.resources.get_mut(&id) else { return };
        if resource.format.is_none() {
            return;
        }
        if resource.pixels.is_empty() {
            match resource.size().filter(|&n| n <= MAX_RESOURCE_BYTES - self.used) {
                Some(size) => {
                    resource.pixels = vec![0; size];
                    self.used += size;
                }
                None => return, // It shows as black.
            }
        }
        self.backend.fetch(id, resource, rect);
    }

    fn cursor_command(&mut self, update: bool, x: i64, y: i64, id: u32, hot_x: u32, hot_y: u32) {
        let screen = self.screen_rect();
        let old = self.cursor.rect(&screen);
        if update {
            let size = self.resources.get(&id).map(|r| (r.width, r.height));
            if let Some((width, height)) = size {
                let (width, height) = (width.min(CURSOR_SIZE), height.min(CURSOR_SIZE));
                self.fetch(id, Rect { x: 0, y: 0, width, height });
            }
            // A resource that isn't there, such as 0, hides the cursor.
            self.cursor.image = self.resources.get(&id).map(cursor_image);
            self.cursor.hot =
                (i64::from(hot_x.min(CURSOR_SIZE)), i64::from(hot_y.min(CURSOR_SIZE)));
        }
        // A move keeps the image and its hot spot.
        self.cursor.x = x - self.cursor.hot.0;
        self.cursor.y = y - self.cursor.hot.1;
        for rect in [old, self.cursor.rect(&screen)].into_iter().flatten() {
            // What's under the cursor, which a read back onto the screen didn't bring here.
            if let Some(s) = self.scanout {
                let on_resource = Rect { x: rect.x + s.rect.x, y: rect.y + s.rect.y, ..rect };
                if let Some(under) = on_resource.intersect(&s.rect) {
                    self.fetch(s.resource, under);
                }
            }
            self.present(rect);
        }
    }

    /// Redraws `rect` of the screen from the scanout's resource, with the cursor over it.
    fn present(&mut self, rect: Rect) {
        let Some(rect) = rect.intersect(&self.screen_rect()) else { return };
        let stride = self.screen.mode().stride();
        let mut row = vec![0u8; rect.width as usize * BYTES_PER_PIXEL];
        let shown = self.scanout.and_then(|s| Some((s, self.resources.get(&s.resource)?)));
        let cursor = self.cursor.rect(&self.screen_rect()).and_then(|c| c.intersect(&rect));
        for y in rect.y..rect.y + rect.height {
            // Outside the scanout's rectangle, and where there's no picture, the screen is
            // black.
            row.fill(0);
            if let Some((s, r)) = shown
                && let Some(format) = r.format
                && !r.pixels.is_empty()
                && y < s.rect.height
            {
                let width = s.rect.width.saturating_sub(rect.x).min(rect.width) as usize;
                let at = (s.rect.y + y) as usize * r.stride()
                    + (s.rect.x + rect.x) as usize * BYTES_PER_PIXEL;
                let from = &r.pixels[at..at + width * BYTES_PER_PIXEL];
                let to = &mut row[..width * BYTES_PER_PIXEL];
                if matches!(format, Format::Bgrx | Format::Bgra) {
                    to.copy_from_slice(from); // The screen's own order: no conversion.
                } else {
                    for (to, from) in to.chunks_exact_mut(4).zip(from.chunks_exact(4)) {
                        to.copy_from_slice(&format.to_bgra(from.try_into().expect("a pixel")));
                    }
                }
            }
            if let (Some(c), Some(image)) = (cursor, &self.cursor.image)
                && (c.y..c.y + c.height).contains(&y)
            {
                let cy = i64::from(y) - self.cursor.y;
                for x in c.x..c.x + c.width {
                    let px = &mut row[(x - rect.x) as usize * BYTES_PER_PIXEL..][..4];
                    let cx = i64::from(x) - self.cursor.x;
                    let over = image[(cy * i64::from(CURSOR_SIZE) + cx) as usize];
                    let under = [px[0], px[1], px[2], 255];
                    px.copy_from_slice(&blend(under, over));
                }
            }
            // The fourth byte, unused in XRGB, is 0 on the screen.
            row.chunks_exact_mut(4).for_each(|px| px[3] = 0);
            let at = y as usize * stride + rect.x as usize * BYTES_PER_PIXEL;
            self.screen.write_at(at, &row).expect("the rectangle is on the screen");
        }
        self.screen.shown();
    }
}

/// What a resource is unless its command says otherwise: a 2D texture, one layer, no mipmaps.
const fn one_layer() -> CreateArgs {
    CreateArgs {
        handle: 0,
        target: TARGET_2D,
        format: 0,
        bind: 0,
        width: 0,
        height: 0,
        depth: 1,
        array_size: 1,
        last_level: 0,
        nr_samples: 0,
        flags: 0,
    }
}

/// The fence a request's header asks for, if any.
fn fence_of(header: &[u8]) -> Option<Fence> {
    let flags = u32_at(header, 4);
    let ring = (flags & FLAG_INFO_RING_IDX != 0).then_some(header[20]);
    let (id, ctx) = (u64_at(header, 8), u32_at(header, 16));
    (flags & FLAG_FENCE != 0).then_some(Fence { id, ctx, ring })
}

/// The `count` memory entries (address, length) at `at` in `body`.
fn entries(body: &[u8], at: usize, count: u32) -> Result<Vec<(u64, u32)>, u32> {
    if count > MAX_ENTRIES || body.len() < at + count as usize * ENTRY_LEN {
        return Err(RESP_ERR_INVALID_PARAMETER);
    }
    let entries = body[at..at + count as usize * ENTRY_LEN].chunks(ENTRY_LEN);
    Ok(entries.map(|e| (u64_at(e, 0), u32_at(e, 8))).collect())
}

/// The first `N` little-endian u32s of `b`, which is at least that long.
fn words<const N: usize>(b: &[u8]) -> [u32; N] {
    std::array::from_fn(|i| u32_at(b, 4 * i))
}

/// The top left `CURSOR_SIZE` pixels square of `r`, as the screen's pixels with alpha.
fn cursor_image(r: &Resource) -> Vec<[u8; 4]> {
    (0..CURSOR_SIZE * CURSOR_SIZE)
        .map(|i| {
            let (x, y) = (i % CURSOR_SIZE, i / CURSOR_SIZE);
            match r.format {
                Some(format) if x < r.width && y < r.height => format.to_bgra(r.pixel(x, y)),
                _ => [0; 4],
            }
        })
        .collect()
}

/// `over` on `under`, by `over`'s alpha: the cursor's pixels are premultiplied, as Linux's
/// ARGB cursors are.
fn blend(under: [u8; 4], over: [u8; 4]) -> [u8; 4] {
    let a = u16::from(over[3]);
    let mix = |u: u8, o: u8| (u16::from(o) + u16::from(u) * (255 - a) / 255).min(255) as u8;
    [mix(under[0], over[0]), mix(under[1], over[1]), mix(under[2], over[2]), 255]
}

/// Writes the response header (echoing the request's fence) and `data` into `chain`.
fn respond(chain: &Chain, mem: &mut GuestMemory, request: &[u8], code: u32, data: &[u8]) -> u32 {
    let mut response = request[..HEADER_LEN].to_vec();
    response[0..4].copy_from_slice(&code.to_le_bytes());
    let flags = u32_at(request, 4) & (FLAG_FENCE | FLAG_INFO_RING_IDX);
    response[4..8].copy_from_slice(&flags.to_le_bytes());
    response.extend_from_slice(data);
    chain.write_all(mem, &response).map_or(0, |n| n as u32)
}

pub(super) fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

/// `F_EDID` if the screen has an EDID.
pub(super) fn edid_feature(mode: crate::framebuffer::Mode) -> u64 {
    if edid::edid(mode).is_some() { F_EDID } else { 0 }
}

/// The device: the engine runs here (2D), or on the renderer's thread (3D).
pub struct Gpu {
    inner: Inner,
}

enum Inner {
    Local(Box<Engine<Software>>),
    Remote(Remote),
}

impl Gpu {
    /// A 2D GPU whose one scanout is `screen`, at the screen's size.
    pub fn new(screen: Framebuffer) -> Self {
        Self { inner: Inner::Local(Box::new(Engine::new(screen, Software::default()))) }
    }

    /// A 3D GPU whose commands `remote`'s thread runs.
    pub(super) fn remote(remote: Remote) -> Self {
        Self { inner: Inner::Remote(remote) }
    }

    /// For the renderer's thread: how many resets the driver made, so it can tell that work it
    /// finished is still for this device.
    pub(super) fn generation(&self) -> u64 {
        match &self.inner {
            Inner::Local(_) => 0,
            Inner::Remote(remote) => remote.generation,
        }
    }
}

impl VirtioDevice for Gpu {
    const TYPE: u16 = 16;
    /// A display controller, not VGA: there's no legacy VGA behind it.
    const CLASS: u32 = 0x03_80_00;
    const QUEUES: usize = 2;

    fn features(&self) -> u64 {
        match &self.inner {
            Inner::Local(engine) => engine.backend.features() | edid_feature(engine.screen.mode()),
            Inner::Remote(remote) => remote.features,
        }
    }

    /// `struct virtio_gpu_config`: events_read, events_clear, num_scanouts, num_capsets.
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let capsets = match &self.inner {
            Inner::Local(engine) => engine.backend.capsets().len() as u32,
            Inner::Remote(remote) => remote.capsets,
        };
        let config: [u32; 4] = [0, 0, 1, capsets];
        let bytes: Vec<u8> = config.iter().flat_map(|v| v.to_le_bytes()).collect();
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = bytes.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn notify(&mut self, index: usize, queues: &mut Queues) -> io::Result<()> {
        if index != CONTROL && index != CURSOR {
            return Ok(());
        }
        match &mut self.inner {
            Inner::Local(engine) => {
                let mut any = false;
                while let Some(chain) = queues.pop(index) {
                    let done = engine.command(&chain, queues.memory());
                    queues.push(index, chain.head, done.len);
                    any = true;
                }
                if any { queues.interrupt(index) } else { Ok(()) }
            }
            Inner::Remote(remote) => {
                let chains: Vec<Chain> = std::iter::from_fn(|| queues.pop(index)).collect();
                remote.send(index, chains)
            }
        }
    }

    fn reset(&mut self) {
        match &mut self.inner {
            Inner::Local(engine) => engine.reset(),
            Inner::Remote(remote) => remote.reset(),
        }
    }

    fn shared_memory(&self) -> Option<(u8, u64)> {
        match &self.inner {
            Inner::Local(_) => None,
            Inner::Remote(remote) => remote.shared_memory.map(|size| (SHM_HOST_VISIBLE, size)),
        }
    }
}

mod remote {
    //! The device's end of the line to the renderer's thread.

    use std::io;
    use std::sync::mpsc::Sender;

    use vmm_sys_util::eventfd::EventFd;

    use super::super::queue::Chain;

    /// Work for the renderer's thread, from the device as it was after `generation` resets.
    pub(in super::super) enum Work {
        Chains { queue: usize, chains: Vec<Chain>, generation: u64 },
        Reset { generation: u64 },
    }

    pub(in super::super) struct Remote {
        pub work: Sender<Work>,
        /// Wakes the thread when there's work.
        pub wake: EventFd,
        pub features: u64,
        pub capsets: u32,
        /// The size of the window blobs are mapped into, if the device has one.
        pub shared_memory: Option<u64>,
        /// How many resets the driver made: work from before the latest is dropped.
        pub generation: u64,
    }

    impl Remote {
        pub fn send(&mut self, queue: usize, chains: Vec<Chain>) -> io::Result<()> {
            if chains.is_empty() {
                return Ok(());
            }
            let generation = self.generation;
            // The thread is gone only if the VM is going, and then nothing waits for answers.
            if self.work.send(Work::Chains { queue, chains, generation }).is_ok() {
                self.wake.write(1)?;
            }
            Ok(())
        }

        pub fn reset(&mut self) {
            self.generation += 1;
            let generation = self.generation;
            if self.work.send(Work::Reset { generation }).is_ok() {
                let _ = self.wake.write(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::queue::tests::Driver;
    use super::super::tests::{bring_up, recorder, write};
    use super::super::{NOTIFY, VirtioPci};
    use super::*;
    use crate::framebuffer::Mode;

    const REQUEST: u64 = 0x40000;
    const RESPONSE: u64 = 0x48000;
    /// Where the tests' pictures sit in guest memory.
    const PICTURE: u64 = 0x50000;

    struct Rig {
        dev: VirtioPci<Gpu>,
        control: Driver,
        cursor: Driver,
        screen: Framebuffer,
    }

    impl Rig {
        /// A GPU with an 8x4 screen.
        fn new() -> Self {
            let screen = Framebuffer::new(Mode::new(8, 4).unwrap()).unwrap();
            let (send, _) = recorder();
            let mem = GuestMemory::new(0x100000).unwrap();
            let mut dev = VirtioPci::new(Gpu::new(screen.clone()), mem, send);
            bring_up(&mut dev);
            // `bring_up` put queue 1's rings 64 KiB above queue 0's.
            Self { dev, control: Driver::new(4), cursor: Driver::at(4, 0x10000), screen }
        }

        /// Sends a command with `body` after the header; returns the response's type, flags,
        /// fence and what follows its header.
        fn send(&mut self, kind: u32, flags: u32, body: &[u8]) -> (u32, u32, u64, Vec<u8>) {
            let mut request = vec![0u8; HEADER_LEN];
            request[0..4].copy_from_slice(&kind.to_le_bytes());
            request[4..8].copy_from_slice(&flags.to_le_bytes());
            request[8..16].copy_from_slice(&0x1234_5678_9abc_u64.to_le_bytes());
            request.extend_from_slice(body);
            let cursor = kind >= CMD_UPDATE_CURSOR;
            let mem = self.dev.queues.memory();
            mem.write(REQUEST, &request).unwrap();
            mem.write(RESPONSE, &[0xee; 512]).unwrap();
            let chain = [(REQUEST, request.len() as u32, false), (RESPONSE, 512, true)];
            let (driver, queue) =
                if cursor { (&mut self.cursor, 1) } else { (&mut self.control, 0) };
            driver.offer(mem, &chain);
            write(&mut self.dev, NOTIFY + 4 * queue, queue, 2);
            let (_, used) = driver.used(&self.dev.queues.mem);
            let len = used.last().unwrap().1 as usize;
            let mut response = vec![0u8; len];
            self.dev.queues.mem.read(RESPONSE, &mut response).unwrap();
            (
                u32_at(&response, 0),
                u32_at(&response, 4),
                u64_at(&response, 8),
                response[24..].to_vec(),
            )
        }

        fn ok(&mut self, kind: u32, words: &[u64]) {
            let body: Vec<u8> = words
                .iter()
                .flat_map(|&w| {
                    // Offsets are the one u64 field the tests pass; they're marked by being big.
                    if w >= 1 << 32 {
                        (w - (1 << 32)).to_le_bytes().to_vec()
                    } else {
                        (w as u32).to_le_bytes().to_vec()
                    }
                })
                .collect();
            let (code, ..) = self.send(kind, 0, &body);
            assert_eq!(code, RESP_OK_NODATA, "command {kind:#x}");
        }

        fn code(&mut self, kind: u32, words: &[u32]) -> u32 {
            let body: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            self.send(kind, 0, &body).0
        }

        fn engine(&self) -> &Engine<Software> {
            match &self.dev.device().inner {
                Inner::Local(engine) => engine,
                Inner::Remote(_) => unreachable!("a 2D GPU"),
            }
        }

        /// Pixel (x, y) of the screen.
        fn shown(&self, x: usize, y: usize) -> [u8; 4] {
            let mut px = [0; 4];
            self.screen.read_at((y * 8 + x) * 4, &mut px).unwrap();
            px
        }

        /// Makes resource `id`, `width` by `height` XRGB, backed by `PICTURE` in two pieces,
        /// with each pixel's blue, green and red its x, its y and `red`.
        fn picture(&mut self, id: u32, width: u32, height: u32, red: u8) {
            let mut pixels = Vec::new();
            for y in 0..height {
                for x in 0..width {
                    pixels.extend_from_slice(&[x as u8, y as u8, red, 0x99]);
                }
            }
            let mem = self.dev.queues.memory();
            let half = pixels.len() / 2;
            mem.write(PICTURE, &pixels[..half]).unwrap();
            mem.write(PICTURE + 0x8000, &pixels[half..]).unwrap();
            self.ok(CMD_RESOURCE_CREATE_2D, &[id.into(), 2, width.into(), height.into()]);
            let half = half as u64;
            self.ok(
                CMD_RESOURCE_ATTACH_BACKING,
                &[
                    id.into(),
                    2,
                    PICTURE & 0xffff_ffff,
                    0,
                    half,
                    0,
                    (PICTURE + 0x8000) & 0xffff_ffff,
                    0,
                    half,
                    0,
                ],
            );
        }
    }

    #[test]
    fn describes_one_screen() {
        let mut rig = Rig::new();
        let (code, _, _, info) = rig.send(CMD_GET_DISPLAY_INFO, 0, &[]);
        assert_eq!(code, RESP_OK_DISPLAY_INFO);
        assert_eq!(info.len(), MAX_SCANOUTS * 24);
        // x, y, width, height, enabled, flags.
        let words: Vec<u32> = (0..6).map(|i| u32_at(&info, 4 * i)).collect();
        assert_eq!(words, [0, 0, 8, 4, 1, 0]);
        assert!(info[24..].iter().all(|&b| b == 0), "the other scanouts are off");
        let mut config = [0u8; 16];
        rig.dev.device().read_config(0, &mut config);
        assert_eq!(u32_at(&config, 8), 1, "num_scanouts");
    }

    #[test]
    fn shows_what_was_transferred_and_flushed() {
        let mut rig = Rig::new();
        rig.picture(5, 10, 6, 0x77);
        // The scanout shows the resource from (1, 1): resource pixel (x+1, y+1) at (x, y).
        rig.ok(CMD_SET_SCANOUT, &[1, 1, 8, 4, 0, 5]);
        assert_eq!(rig.shown(0, 0), [0, 0, 0, 0], "nothing transferred yet");
        // A transfer of rows 1 to 2, columns 2 to 4, then a flush of all of it.
        let offset = (1 << 32) + 10 * 4 + 2 * 4;
        rig.ok(CMD_TRANSFER_TO_HOST_2D, &[2, 1, 3, 2, offset, 5, 0]);
        assert_eq!(rig.shown(1, 0), [0, 0, 0, 0], "not flushed yet");
        rig.ok(CMD_RESOURCE_FLUSH, &[0, 0, 10, 6, 5, 0]);
        assert_eq!(rig.shown(1, 0), [2, 1, 0x77, 0]);
        assert_eq!(rig.shown(3, 1), [4, 2, 0x77, 0]);
        assert_eq!(rig.shown(0, 0), [0, 0, 0, 0], "outside the transfer");
        assert_eq!(rig.shown(4, 1), [0, 0, 0, 0], "outside the transfer");
        // The rest, which crosses into the backing's second piece.
        rig.ok(CMD_TRANSFER_TO_HOST_2D, &[0, 0, 10, 6, 1 << 32, 5, 0]);
        rig.ok(CMD_RESOURCE_FLUSH, &[0, 4, 10, 2, 5, 0]);
        assert_eq!(rig.shown(7, 3), [8, 4, 0x77, 0]);
        assert_eq!(rig.shown(7, 2), [0, 0, 0, 0], "row 3 wasn't flushed");
    }

    #[test]
    fn answers_fenced_commands_with_their_fence() {
        let mut rig = Rig::new();
        let body = [0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0];
        let (code, flags, fence, _) = rig.send(CMD_RESOURCE_CREATE_2D, FLAG_FENCE, &body);
        // Resource 0 is never valid, and the fence comes back on errors too.
        assert_eq!(
            (code, flags, fence),
            (RESP_ERR_INVALID_RESOURCE_ID, FLAG_FENCE, 0x1234_5678_9abc)
        );
        let (_, flags, ..) = rig.send(CMD_GET_DISPLAY_INFO, 0, &[]);
        assert_eq!(flags, 0);
    }

    #[test]
    fn refuses_what_does_not_fit() {
        let mut rig = Rig::new();
        rig.picture(1, 4, 4, 0);
        assert_eq!(rig.code(CMD_RESOURCE_CREATE_2D, &[1, 2, 4, 4]), RESP_ERR_INVALID_RESOURCE_ID);
        assert_eq!(rig.code(CMD_RESOURCE_CREATE_2D, &[2, 99, 4, 4]), RESP_ERR_INVALID_PARAMETER);
        assert_eq!(
            rig.code(CMD_RESOURCE_CREATE_2D, &[2, 2, 1 << 16, 1 << 16]),
            RESP_ERR_OUT_OF_MEMORY
        );
        assert_eq!(rig.code(CMD_SET_SCANOUT, &[0, 0, 5, 4, 0, 1]), RESP_ERR_INVALID_PARAMETER);
        assert_eq!(rig.code(CMD_SET_SCANOUT, &[0, 0, 4, 4, 1, 1]), RESP_ERR_INVALID_SCANOUT_ID);
        assert_eq!(rig.code(CMD_SET_SCANOUT, &[0, 0, 4, 4, 0, 9]), RESP_ERR_INVALID_RESOURCE_ID);
        assert_eq!(rig.code(CMD_RESOURCE_FLUSH, &[0, 0, 4, 4, 9, 0]), RESP_ERR_INVALID_RESOURCE_ID);
        // Past the end of the backing, which holds just the 4x4 picture.
        assert_eq!(
            rig.code(CMD_TRANSFER_TO_HOST_2D, &[0, 0, 4, 4, 4, 0, 1, 0]),
            RESP_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            rig.code(CMD_TRANSFER_TO_HOST_2D, &[0, 0, 4, 5, 0, 0, 1, 0]),
            RESP_ERR_INVALID_PARAMETER
        );
        // An offset so large that adding to it wraps.
        let mut body: Vec<u8> = [0u32, 0, 1, 2].iter().flat_map(|w| w.to_le_bytes()).collect();
        body.extend_from_slice(&(u64::MAX - 8).to_le_bytes());
        body.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(rig.send(CMD_TRANSFER_TO_HOST_2D, 0, &body).0, RESP_ERR_INVALID_PARAMETER);
        rig.ok(CMD_RESOURCE_DETACH_BACKING, &[1, 0]);
        assert_eq!(
            rig.code(CMD_TRANSFER_TO_HOST_2D, &[0, 0, 1, 1, 0, 0, 1, 0]),
            RESP_ERR_INVALID_PARAMETER
        );
        assert_eq!(rig.code(0x0200, &[]), RESP_ERR_UNSPEC, "no 3D");
        assert_eq!(rig.code(CMD_RESOURCE_UNREF, &[]), RESP_ERR_UNSPEC, "too short");
    }

    #[test]
    fn unref_and_reset_blank_the_screen() {
        let mut rig = Rig::new();
        rig.picture(1, 8, 4, 0x55);
        rig.ok(CMD_TRANSFER_TO_HOST_2D, &[0, 0, 8, 4, 1 << 32, 1, 0]);
        rig.ok(CMD_SET_SCANOUT, &[0, 0, 8, 4, 0, 1]);
        assert_eq!(rig.shown(3, 2), [3, 2, 0x55, 0], "setting the scanout shows it");
        rig.ok(CMD_RESOURCE_UNREF, &[1, 0]);
        assert_eq!(rig.shown(3, 2), [0, 0, 0, 0]);
        assert_eq!(rig.engine().used, 0);

        rig.picture(2, 8, 4, 0x55);
        rig.ok(CMD_TRANSFER_TO_HOST_2D, &[0, 0, 8, 4, 1 << 32, 2, 0]);
        rig.ok(CMD_SET_SCANOUT, &[0, 0, 8, 4, 0, 2]);
        write(&mut rig.dev, super::super::COMMON + 0x14, 0, 1);
        assert_eq!(rig.shown(3, 2), [0, 0, 0, 0]);
        assert!(rig.engine().resources.is_empty());
    }

    #[test]
    fn draws_the_cursor_over_the_picture() {
        let mut rig = Rig::new();
        rig.picture(1, 8, 4, 0x40);
        rig.ok(CMD_TRANSFER_TO_HOST_2D, &[0, 0, 8, 4, 1 << 32, 1, 0]);
        rig.ok(CMD_SET_SCANOUT, &[0, 0, 8, 4, 0, 1]);
        // A 64x64 ARGB cursor, opaque white at its (1, 1), half-transparent grey at (2, 1),
        // clear elsewhere.
        let mut image = vec![0u8; 64 * 64 * 4];
        image[(64 + 1) * 4..(64 + 1) * 4 + 4].copy_from_slice(&[255, 255, 255, 255]);
        image[(64 + 2) * 4..(64 + 2) * 4 + 4].copy_from_slice(&[0x40, 0x40, 0x40, 0x80]);
        rig.dev.queues.memory().write(0x60000, &image).unwrap();
        rig.ok(CMD_RESOURCE_CREATE_2D, &[7, 1, 64, 64]);
        rig.ok(CMD_RESOURCE_ATTACH_BACKING, &[7, 1, 0x60000, 0, 64 * 64 * 4, 0]);
        rig.ok(CMD_TRANSFER_TO_HOST_2D, &[0, 0, 64, 64, 1 << 32, 7, 0]);
        // Pointer at (4, 2), hot spot (1, 1): the white pixel lands there.
        rig.ok(CMD_UPDATE_CURSOR, &[0, 4, 2, 0, 7, 1, 1, 0]);
        assert_eq!(rig.shown(4, 2), [255, 255, 255, 0]);
        let under = [5u16, 2, 0x40];
        let mixed: Vec<u8> = under.iter().map(|&u| (0x40 + u * 0x7f / 255) as u8).collect();
        assert_eq!(rig.shown(5, 2), [mixed[0], mixed[1], mixed[2], 0]);
        assert_eq!(rig.shown(3, 2), [3, 2, 0x40, 0], "clear there");
        // A move takes the cursor away from where it was.
        rig.ok(CMD_MOVE_CURSOR, &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(rig.shown(4, 2), [4, 2, 0x40, 0]);
        assert_eq!(rig.shown(1, 0), [255, 255, 255, 0]);
        // Partly off the screen's top left is fine.
        rig.ok(CMD_MOVE_CURSOR, &[0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(rig.shown(0, 0), [255, 255, 255, 0]);
        rig.ok(CMD_MOVE_CURSOR, &[0, u32::MAX.into(), 0, 0, 0, 0, 0, 0]);
        // The white pixel is off the screen, and the grey one right of it at (0, 0).
        assert_eq!(rig.shown(0, 0), [0x40, 0x40, 0x40 + 0x1f, 0]);
        // Resource 0 hides it.
        rig.ok(CMD_UPDATE_CURSOR, &[0, 4, 2, 0, 0, 0, 0, 0]);
        assert_eq!(rig.shown(4, 2), [4, 2, 0x40, 0]);
    }

    #[test]
    fn has_an_edid_with_the_screens_mode() {
        let mut rig = Rig::new();
        assert_ne!(rig.dev.device().features() & F_EDID, 0);
        let (code, _, _, edid) = rig.send(CMD_GET_EDID, 0, &[0; 8]);
        assert_eq!(code, RESP_OK_EDID);
        assert_eq!(u32_at(&edid, 0), 128);
        assert_eq!(&edid[8..16], &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]);
        // The detailed timing's size: 8 across (byte 2), 4 down (byte 5).
        assert_eq!((edid[8 + 54 + 2], edid[8 + 54 + 5]), (8, 4));
        assert_eq!(rig.code(CMD_GET_EDID, &[1, 0]), RESP_ERR_INVALID_SCANOUT_ID);
    }

    /// A backend that holds the pictures away from `Resource::pixels`, as a GPU does, and reads
    /// whole-screen ones straight onto the screen: what `gpu3d::Virgl` does with virglrenderer.
    #[derive(Default)]
    struct Held {
        /// Each resource's width and pixels.
        pictures: HashMap<u32, (u32, Vec<u8>)>,
        /// How many times it read a picture onto the screen.
        reads: usize,
        blobs: HashMap<u32, Blob>,
        /// Each mapped blob's offset in the window.
        mapped: HashMap<u32, u64>,
    }

    impl Held {
        fn rows(&self, id: u32, rect: Rect, mut row: impl FnMut(usize, &[u8])) {
            let (width, picture) = &self.pictures[&id];
            for y in rect.y..rect.y + rect.height {
                let at = ((y * width + rect.x) as usize) * BYTES_PER_PIXEL;
                row(at, &picture[at..at + rect.width as usize * BYTES_PER_PIXEL]);
            }
        }
    }

    impl Backend for Held {
        const HOLDS_PIXELS: bool = false;

        fn features(&self) -> u64 {
            0
        }
        fn capsets(&self) -> &[Capset] {
            &[]
        }
        fn capset(&self, _: u32, _: u32) -> Option<Vec<u8>> {
            None
        }
        fn create(&mut self, args: &CreateArgs) -> Result<(), u32> {
            let len = (args.width * args.height) as usize * BYTES_PER_PIXEL;
            self.pictures.insert(args.handle, (args.width, vec![0; len]));
            Ok(())
        }
        fn unref(&mut self, id: u32) {
            self.pictures.remove(&id);
        }
        fn attach(&mut self, _: u32, _: &[(u64, u32)]) -> Result<(), u32> {
            Ok(())
        }
        fn detach(&mut self, _: u32) {}
        fn transfer_to_host(
            &mut self,
            _: u32,
            _: &mut Resource,
            _: &Transfer,
            _: &GuestMemory,
        ) -> Result<(), u32> {
            Ok(())
        }
        fn transfer_from_host(&mut self, _: u32, _: &Transfer) -> Result<(), u32> {
            Ok(())
        }
        fn fetch(&mut self, id: u32, resource: &mut Resource, rect: Rect) {
            self.rows(id, rect, |at, row| resource.pixels[at..at + row.len()].copy_from_slice(row));
        }
        fn fetch_to_screen(&mut self, id: u32, rect: Rect, screen: &Framebuffer) -> bool {
            self.reads += 1;
            self.rows(id, rect, |at, row| screen.write_at(at, row).unwrap());
            true
        }
        fn context(&mut self, _: u32, _: u32, _: &[u8]) -> Result<(), u32> {
            Err(RESP_ERR_UNSPEC)
        }
        fn reset(&mut self) {}
        fn create_blob(&mut self, blob: &Blob, _: &[(u64, u32)]) -> Result<(), u32> {
            // As big as the screen, for a scanout to show.
            self.pictures.insert(blob.handle, (8, vec![0; 8 * 4 * BYTES_PER_PIXEL]));
            self.blobs.insert(blob.handle, *blob);
            Ok(())
        }
        fn map_blob(&mut self, id: u32, offset: u64) -> Result<u32, u32> {
            self.mapped.insert(id, offset);
            Ok(3) // Write-combined.
        }
        fn unmap_blob(&mut self, id: u32) -> Result<(), u32> {
            self.mapped.remove(&id).map(drop).ok_or(RESP_ERR_INVALID_PARAMETER)
        }
    }

    /// An 8x4 screen on `Held`, with resources 1 and 2 the screen's size and format, and 7 a
    /// cursor, opaque white at its (1, 1).
    fn held() -> (Engine<Held>, Framebuffer) {
        let screen = Framebuffer::new(Mode::new(8, 4).unwrap()).unwrap();
        let mut engine = Engine::new(screen.clone(), Held::default());
        for (id, format, size) in [(1, 2, (8, 4)), (2, 2, (8, 4)), (7, 1, (64, 64))] {
            let (width, height) = size;
            engine.create(CreateArgs { handle: id, format, width, height, ..one_layer() }).unwrap();
        }
        engine.backend.pictures.get_mut(&7).unwrap().1[(64 + 1) * 4..][..4].fill(255);
        (engine, screen)
    }

    /// Draws in resource `id` on the "GPU": each pixel's blue, green and red its x, its y and
    /// `red`, and its fourth byte 0x99.
    fn paint(engine: &mut Engine<Held>, id: u32, red: u8) {
        let picture = &mut engine.backend.pictures.get_mut(&id).unwrap().1;
        for (i, px) in picture.chunks_exact_mut(4).enumerate() {
            px.copy_from_slice(&[(i % 8) as u8, (i / 8) as u8, red, 0x99]);
        }
    }

    fn pixel(screen: &Framebuffer, x: usize, y: usize) -> [u8; 4] {
        let mut px = [0; 4];
        screen.read_at((y * 8 + x) * 4, &mut px).unwrap();
        px
    }

    #[test]
    fn reads_whole_screen_flushes_onto_the_screen_after_answering() {
        let (mut engine, screen) = held();
        let full = Rect { x: 0, y: 0, width: 8, height: 4 };
        paint(&mut engine, 1, 0x11);
        engine.set_scanout(0, 1, full).unwrap();
        // The first picture comes the usual way.
        assert_eq!(pixel(&screen, 3, 2), [3, 2, 0x11, 0]);
        assert_eq!(engine.backend.reads, 0);
        paint(&mut engine, 1, 0x33);
        let pictures = screen.pictures().unwrap();
        engine.flush(1, full).unwrap();
        assert_eq!(pixel(&screen, 3, 2), [3, 2, 0x11, 0], "not until `finish`");
        engine.finish();
        // As the GPU has it, the fourth byte too.
        assert_eq!(pixel(&screen, 3, 2), [3, 2, 0x33, 0x99]);
        assert_eq!(screen.pictures(), Some(pictures + 1));
        // A page flip to 2 reads nothing; its flush reads only what changed.
        paint(&mut engine, 2, 0x22);
        engine.set_scanout(0, 2, full).unwrap();
        assert_eq!(pixel(&screen, 3, 2), [3, 2, 0x33, 0x99]);
        engine.flush(2, Rect { x: 2, y: 1, width: 3, height: 2 }).unwrap();
        engine.finish();
        assert_eq!(pixel(&screen, 3, 2), [3, 2, 0x22, 0x99]);
        assert_eq!(pixel(&screen, 6, 2), [6, 2, 0x33, 0x99], "outside the damage");
        assert_eq!(engine.backend.reads, 2);
        // The first picture of a smaller scanout isn't a flip.
        engine.set_scanout(0, 1, Rect { x: 0, y: 0, width: 4, height: 4 }).unwrap();
        assert_eq!(pixel(&screen, 6, 2), [0, 0, 0, 0], "black beyond the scanout");
    }

    #[test]
    fn keeps_the_cursor_over_pictures_read_onto_the_screen() {
        let (mut engine, screen) = held();
        let full = Rect { x: 0, y: 0, width: 8, height: 4 };
        paint(&mut engine, 1, 0x11);
        engine.set_scanout(0, 1, full).unwrap();
        // Pointer at (4, 2), hot spot (1, 1): the white pixel lands there.
        engine.cursor_command(true, 4, 2, 7, 1, 1);
        paint(&mut engine, 1, 0x33);
        engine.flush(1, full).unwrap();
        engine.finish();
        assert_eq!(pixel(&screen, 4, 2), [255, 255, 255, 0]);
        // The cursor's clear pixels show the new picture under them, and outside its 64x64
        // the picture is as the GPU has it.
        assert_eq!(pixel(&screen, 3, 2), [3, 2, 0x33, 0]);
        assert_eq!(pixel(&screen, 2, 2), [2, 2, 0x33, 0x99]);
        // Moved away, the cursor leaves the picture that was read onto the screen, not the
        // one from before.
        engine.cursor_command(false, 1, 0, 0, 0, 0);
        assert_eq!(pixel(&screen, 4, 2), [4, 2, 0x33, 0]);
        assert_eq!(pixel(&screen, 1, 0), [255, 255, 255, 0]);
    }

    /// A command's body from its fields: u32s, and u64s marked as such.
    enum Field {
        W(u32),
        D(u64),
    }

    fn body(fields: &[Field]) -> Vec<u8> {
        fields
            .iter()
            .flat_map(|f| match *f {
                Field::W(w) => w.to_le_bytes().to_vec(),
                Field::D(d) => d.to_le_bytes().to_vec(),
            })
            .collect()
    }

    #[test]
    fn creates_maps_and_unmaps_blobs() {
        use Field::{D, W};
        let (mut engine, _) = held();
        let mem = GuestMemory::new(0x10000).unwrap();
        // Resource 5: host memory (HOST3D), mappable, the context's memory 9, 64 KiB.
        let create = body(&[W(5), W(2), W(1), W(0), D(9), D(0x10000)]);
        let reply = engine.run(CMD_RESOURCE_CREATE_BLOB, 3, &create, &mem);
        assert_eq!(reply, Ok((RESP_OK_NODATA, vec![])));
        let blob = Blob { handle: 5, ctx: 3, memory: 2, flags: 1, id: 9, size: 0x10000 };
        assert_eq!(engine.backend.blobs[&5], blob);
        let again = engine.run(CMD_RESOURCE_CREATE_BLOB, 3, &create, &mem);
        assert_eq!(again, Err(RESP_ERR_INVALID_RESOURCE_ID));
        let map = body(&[W(5), W(0), D(0x2000)]);
        let reply = engine.run(CMD_RESOURCE_MAP_BLOB, 3, &map, &mem);
        assert_eq!(reply, Ok((RESP_OK_MAP_INFO, vec![3, 0, 0, 0, 0, 0, 0, 0])));
        assert_eq!(engine.backend.mapped[&5], 0x2000);
        let unknown = engine.run(CMD_RESOURCE_UNMAP_BLOB, 3, &body(&[W(6), W(0)]), &mem);
        assert_eq!(unknown, Err(RESP_ERR_INVALID_RESOURCE_ID));
        let reply = engine.run(CMD_RESOURCE_UNMAP_BLOB, 3, &body(&[W(5), W(0)]), &mem);
        assert_eq!(reply, Ok((RESP_OK_NODATA, vec![])));
        assert!(engine.backend.mapped.is_empty());
        // Too short: no size.
        let short = engine.run(CMD_RESOURCE_CREATE_BLOB, 3, &create[..24], &mem);
        assert_eq!(short, Err(RESP_ERR_UNSPEC));
    }

    #[test]
    fn a_2d_gpu_has_no_blobs() {
        let mut rig = Rig::new();
        let create = body(&[Field::W(5), Field::W(1), Field::W(0), Field::W(0)]);
        let create = [create, vec![0; 16]].concat();
        assert_eq!(rig.send(CMD_RESOURCE_CREATE_BLOB, 0, &create).0, RESP_ERR_UNSPEC);
        assert_eq!(rig.code(CMD_RESOURCE_MAP_BLOB, &[1, 0, 0, 0]), RESP_ERR_INVALID_RESOURCE_ID);
    }

    #[test]
    fn shows_a_blob_set_as_the_scanout() {
        use Field::W;
        let (mut engine, screen) = held();
        let mem = GuestMemory::new(0x10000).unwrap();
        let create = body(&[W(5), W(2), W(1), W(0), Field::D(1), Field::D(0x10000)]);
        engine.run(CMD_RESOURCE_CREATE_BLOB, 3, &create, &mem).unwrap();
        paint(&mut engine, 5, 0x44);
        // The whole 8x4 screen, scanout 0, resource 5, 8x4 BGRX, stride 32, offset 0.
        let mut set = body(&[W(0), W(0), W(8), W(4), W(0), W(5), W(8), W(4), W(2), W(0)]);
        set.extend(body(&[W(32), W(0), W(0), W(0), W(0), W(0), W(0), W(0)]));
        assert_eq!(engine.run(CMD_SET_SCANOUT_BLOB, 3, &set, &mem), Ok((RESP_OK_NODATA, vec![])));
        assert_eq!(pixel(&screen, 3, 2), [3, 2, 0x44, 0]);
        let resource = &engine.resources[&5];
        assert_eq!((resource.width, resource.height), (8, 4));
        assert_eq!(resource.format, Some(Format::Bgrx));
        // A size of nothing isn't a picture.
        set[24..28].fill(0);
        let empty = engine.run(CMD_SET_SCANOUT_BLOB, 3, &set, &mem);
        assert_eq!(empty, Err(RESP_ERR_INVALID_PARAMETER));
    }

    #[test]
    fn fences_name_their_ring_when_they_have_one() {
        let mut header = [0u8; HEADER_LEN];
        header[8..16].copy_from_slice(&77u64.to_le_bytes());
        header[16..20].copy_from_slice(&3u32.to_le_bytes());
        header[20] = 5;
        assert_eq!(fence_of(&header), None, "not fenced");
        header[4] = FLAG_FENCE as u8;
        assert_eq!(fence_of(&header), Some(Fence { id: 77, ctx: 3, ring: None }));
        header[4] = (FLAG_FENCE | FLAG_INFO_RING_IDX) as u8;
        assert_eq!(fence_of(&header), Some(Fence { id: 77, ctx: 3, ring: Some(5) }));
        // The answer says so too.
        let mut rig = Rig::new();
        let (_, flags, fence, _) =
            rig.send(CMD_GET_DISPLAY_INFO, FLAG_FENCE | FLAG_INFO_RING_IDX, &[]);
        assert_eq!((flags, fence), (FLAG_FENCE | FLAG_INFO_RING_IDX, 0x1234_5678_9abc));
    }

    #[test]
    fn converts_formats() {
        let p = [1, 2, 3, 4];
        assert_eq!(Format::Bgrx.to_bgra(p), [1, 2, 3, 255]);
        assert_eq!(Format::Xrgb.to_bgra(p), [4, 3, 2, 255]);
        assert_eq!(Format::Argb.to_bgra(p), [4, 3, 2, 1]);
        assert_eq!(Format::Rgba.to_bgra(p), [3, 2, 1, 4]);
        assert_eq!(Format::Abgr.to_bgra(p), [2, 3, 4, 1]);
    }

    #[test]
    fn reads_backing_across_pieces() {
        let mut mem = GuestMemory::new(0x10000).unwrap();
        mem.write(0x1000, b"abc").unwrap();
        mem.write(0x2000, b"defg").unwrap();
        mem.write(0x3000, b"h").unwrap();
        let backing = Backing::new(&[(0x1000, 3), (0x2000, 4), (0x3000, 1)]);
        assert_eq!(backing.len(), 8);
        let mut buf = [0u8; 6];
        assert!(backing.read(&mem, 2, &mut buf).unwrap());
        assert_eq!(&buf, b"cdefgh");
        assert!(!backing.read(&mem, 3, &mut buf).unwrap(), "one byte short");
        let mut one = [0u8; 1];
        assert!(backing.read(&mem, 7, &mut one).unwrap());
        assert_eq!(&one, b"h");
    }
}
