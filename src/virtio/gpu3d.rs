//! The virtio GPU in 3D: virglrenderer (`virgl::Renderer`) holds the resources on the host's
//! GPU and runs the guest's command streams, on a thread of its own, where its GL context is
//! current.
//!
//! The device's `notify` hands that thread the chains the driver queued, through a channel and
//! an eventfd. The thread runs each command as `Engine` does in 2D and writes its response; it
//! puts an unfenced one in the used ring at once, and a fenced one once virglrenderer says the
//! fence completed, which it does in order, when the host GPU has done the work submitted
//! before it; the thread asks it every millisecond while fences are pending. Answering takes
//! the device's lock, for the used ring and the interrupt, which nothing holds while it waits
//! for the thread.
//!
//! A scanout shows a resource that lives on the host's GPU, so a flush reads the changed part
//! back (a transfer from the resource into memory here) before it goes on the screen. The
//! cursor's image comes back the same way.
//!
//! With Venus, the guest's Vulkan, the device has a window (`Window`): a shared memory region
//! the guest sees, into which a mapped blob's host memory goes as a KVM memory slot of its own,
//! from a range of slots the VM keeps for it, until it's unmapped. A fence on a ring of a
//! context completes when virglrenderer says so for that ring; such fences are answered in
//! their ring's order, independently of other rings and of the device's own timeline.
//!
//! A Vulkan window's image can be on the screen itself: sway puts a fullscreen one there
//! (`SET_SCANOUT_BLOB`) rather than drawing it into its own picture. Reading such an image
//! back the way an OpenGL picture is read (a transfer) left NVIDIA's driver (620) crashing in
//! `eglDestroyImageKHR` when the image was freed later. So the device copies it on the GPU
//! first, as sway's OpenGL would draw it, in a context of its own (`COPY_CTX`), into an
//! OpenGL picture of its own (`COPY_TARGET`), and reads that back.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, Weak};
use std::thread::JoinHandle;

use vmm_sys_util::eventfd::{EFD_NONBLOCK, EventFd};

use super::gpu::{
    Backend, CMD_CTX_ATTACH_RESOURCE, CMD_CTX_CREATE, CMD_CTX_DESTROY, CMD_CTX_DETACH_RESOURCE,
    CMD_SUBMIT_3D, CONTROL, CURSOR, Capset, Engine, F_CONTEXT_INIT, F_RESOURCE_BLOB, F_VIRGL,
    Fence, Gpu, RESP_ERR_INVALID_CONTEXT_ID, RESP_ERR_INVALID_PARAMETER, RESP_ERR_UNSPEC, Rect,
    Remote, Resource, Work, u32_at,
};
use super::virgl::{BLOB_MEM_GUEST, Blob, CAPSET_VENUS, CAPSETS, CreateArgs, Renderer, Transfer};
use super::{VirtioPci, gpu};
use crate::framebuffer::{BYTES_PER_PIXEL, Framebuffer};
use crate::memory::GuestMemory;

/// How often the thread looks for completed fences while some are pending, in microseconds.
/// A fence the guest waits for takes about 0.1 ms on its own, as the thread looks right after it
/// runs the commands too; the cursor's, which Linux waits for in the cursor ioctl, about 1 ms.
const FENCE_POLL_US: i64 = 1000;
/// The same for fences on rings, which a Venus context's present waits for, every frame: at
/// 165 Hz a millisecond more cost a frame in three. Looking is cheap, a read of the seqnos the
/// render server keeps in shared memory.
const RING_FENCE_POLL_US: i64 = 100;

/// A context's name is at most this long (`debug_name` in `struct virtio_gpu_ctx_create`).
const MAX_NAME: usize = 64;

/// How big the window blobs are mapped into is: as much as a game maps of the host GPU's memory
/// at once, Vulkan's host-visible heaps. The guest's address space has room for it far above
/// RAM, and it takes no memory until something is mapped.
pub const WINDOW_SIZE: u64 = 8 << 30;
/// How many blobs can be mapped at once, each a memory slot: Mesa's Venus driver suballocates,
/// so a game maps dozens, not thousands.
pub const WINDOW_SLOTS: u32 = 1024;
/// `VIRTIO_GPU_MAP_CACHE_MASK`: the bits of a map info that say how to cache the mapping.
const MAP_CACHE_MASK: u32 = 0x0f;
/// The device's own context and picture for copying Vulkan images to read them back: ids far
/// above those Linux gives contexts and resources, which count up from 1.
const COPY_CTX: u32 = 0xffff_ff00;
const COPY_TARGET: u32 = 0xffff_ff00;
/// `VIRGL_CCMD_BLIT`, its length in dwords after the header, and its first field: all of
/// red, green, blue and alpha (`PIPE_MASK_RGBA`), nearest filtering, no scissor.
const CCMD_BLIT: u32 = 16;
const BLIT_LEN: u32 = 21;
const BLIT_RGBA: u32 = 0xf;
/// `VIRGL_FORMAT_B8G8R8A8_UNORM` and `VIRGL_FORMAT_B8G8R8X8_UNORM`: what the screen shows.
const FORMAT_BGRA: u32 = 1;
const FORMAT_BGRX: u32 = 2;
/// `PIPE_TEXTURE_2D` and `VIRGL_BIND_RENDER_TARGET`: what the copy goes into.
const TARGET_2D: u32 = 2;
const BIND_RENDER_TARGET: u32 = 1 << 1;
const PAGE_SIZE: u64 = crate::memory::PAGE_SIZE as u64;

/// Puts host memory in the guest's physical memory, as KVM memory slot `slot`: `size` bytes at
/// `gpa` from `host` (an address in this process). A size of 0 takes the slot away. The device
/// keeps the host memory mapped for as long as the slot has it.
pub type SlotSetter = Box<dyn FnMut(u32, u64, u64, u64) -> io::Result<()> + Send>;

/// Where a Venus GPU maps blobs for the guest: the slots it may use, and how to set them.
pub struct Window {
    pub set: SlotSetter,
    pub slots: Range<u32>,
}

/// The window, with what's mapped in it.
struct Mapped {
    set: SlotSetter,
    free: Vec<u32>,
    /// Each mapped blob's slot and guest address.
    blobs: HashMap<u32, (u32, u64)>,
}

impl Mapped {
    /// Takes blob `id`'s slot away, if it's mapped; true if it was.
    fn remove(&mut self, id: u32) -> bool {
        let Some((slot, gpa)) = self.blobs.remove(&id) else { return false };
        if let Err(e) = (self.set)(slot, gpa, 0, 0) {
            // KVM keeps a mapping of memory about to go: the guest could reach freed pages.
            panic!("hyperlens: can't take blob {id} out of the guest: {e}");
        }
        self.free.push(slot);
        true
    }
}

/// The resources on the host's GPU.
pub struct Virgl {
    renderer: Renderer,
    mem: GuestMemory,
    capsets: Vec<Capset>,
    /// Each resource's backing, which virglrenderer keeps pointers into until it's detached.
    backings: HashMap<u32, Vec<libc::iovec>>,
    /// With Venus: the window, and the device, which knows where the guest put it.
    window: Option<(Mapped, Weak<Device>)>,
    /// Each context's capset (0 for virgl's default).
    contexts: HashMap<u32, u32>,
    /// The blobs a Venus context made, with the size and format a scanout shows them at once
    /// one does; None also for one that couldn't be copied.
    vulkan_images: HashMap<u32, Option<Shown>>,
    /// The copy context, once there's been something to copy.
    copier: Option<Copier>,
}

/// A size and format: width, height, `VIRGL_FORMAT_*`.
type Shown = (u32, u32, u32);

/// The device's context for copying Vulkan images (`COPY_CTX`): the size and format of its
/// picture (`COPY_TARGET`) if it has one, and the images attached to it.
#[derive(Default)]
struct Copier {
    target: Option<Shown>,
    attached: HashSet<u32>,
}

impl Backend for Virgl {
    const HOLDS_PIXELS: bool = false;

    fn features(&self) -> u64 {
        if self.window.is_some() { F_VIRGL | F_RESOURCE_BLOB | F_CONTEXT_INIT } else { F_VIRGL }
    }

    fn capsets(&self) -> &[Capset] {
        &self.capsets
    }

    fn capset(&self, id: u32, version: u32) -> Option<Vec<u8>> {
        let &(_, max, _) = self.capsets.iter().find(|c| c.0 == id)?;
        (version <= max).then(|| self.renderer.capset_data(id, version)).flatten()
    }

    fn create(&mut self, args: &CreateArgs) -> Result<(), u32> {
        self.renderer.create_resource(*args).map_err(|_| RESP_ERR_INVALID_PARAMETER)
    }

    fn unref(&mut self, id: u32) {
        // An image the copy context used: the context goes first, with what it holds of it.
        if self.vulkan_images.remove(&id).is_some()
            && self.copier.as_ref().is_some_and(|c| c.attached.contains(&id))
        {
            self.drop_copier();
        }
        let _ = self.unmap_blob(id);
        self.renderer.unref_resource(id);
        // A blob in guest memory keeps its pages to the end.
        self.backings.remove(&id);
    }

    fn attach(&mut self, id: u32, entries: &[(u64, u32)]) -> Result<(), u32> {
        let mut iovs = self.iovecs(entries)?;
        self.detach(id);
        // SAFETY: the iovecs point into guest RAM, which `self.mem` keeps mapped for as long as
        // the renderer lives; the array stays in `backings` (its heap buffer doesn't move with
        // the Vec) until `detach` takes it back from the renderer first.
        unsafe { self.renderer.attach_backing(id, &mut iovs) }
            .map_err(|_| RESP_ERR_INVALID_PARAMETER)?;
        self.backings.insert(id, iovs);
        Ok(())
    }

    fn detach(&mut self, id: u32) {
        if self.backings.contains_key(&id) {
            self.renderer.detach_backing(id);
            self.backings.remove(&id);
        }
    }

    fn transfer_to_host(
        &mut self,
        id: u32,
        _resource: &mut Resource,
        transfer: &Transfer,
        _mem: &GuestMemory,
    ) -> Result<(), u32> {
        self.renderer.write(id, transfer, None).map_err(|_| RESP_ERR_INVALID_PARAMETER)
    }

    fn transfer_from_host(&mut self, id: u32, transfer: &Transfer) -> Result<(), u32> {
        self.renderer.read(id, transfer, None).map_err(|_| RESP_ERR_INVALID_PARAMETER)
    }

    fn fetch(&mut self, id: u32, resource: &mut Resource, rect: Rect) {
        let Some(id) = self.readable(id, rect) else { return };
        let stride = resource.width as usize * BYTES_PER_PIXEL;
        let offset = rect.y as usize * stride + rect.x as usize * BYTES_PER_PIXEL;
        let transfer = rect.transfer(resource.width, offset as u64);
        let mut iov = [libc::iovec {
            iov_base: resource.pixels.as_mut_ptr().cast(),
            iov_len: resource.pixels.len(),
        }];
        // A resource that can't be read back (a format virglrenderer won't read, say) keeps
        // what it showed before.
        let _ = self.renderer.read(id, &transfer, Some(&mut iov));
    }

    fn fetch_to_screen(&mut self, id: u32, rect: Rect, screen: &Framebuffer) -> bool {
        let Some(id) = self.readable(id, rect) else { return false };
        let mode = screen.mode();
        let offset = rect.y as usize * mode.stride() + rect.x as usize * BYTES_PER_PIXEL;
        let transfer = rect.transfer(mode.width.into(), offset as u64);
        let mut iov = [libc::iovec {
            iov_base: screen.host_addr() as *mut libc::c_void,
            iov_len: mode.stride() * usize::from(mode.height),
        }];
        // virglrenderer writes within the iovec, which is the screen's mapping, writable here.
        self.renderer.read(id, &transfer, Some(&mut iov)).is_ok()
    }

    fn context(&mut self, kind: u32, ctx: u32, body: &[u8]) -> Result<(), u32> {
        if ctx == 0 {
            return Err(RESP_ERR_INVALID_CONTEXT_ID);
        }
        match kind {
            CMD_CTX_CREATE => {
                // nlen, context_init (its low byte a capset id: 0 for virgl, or Venus), name.
                if body.len() < 8 {
                    return Err(RESP_ERR_UNSPEC);
                }
                let len = (u32_at(body, 0) as usize).min(MAX_NAME).min(body.len() - 8);
                let (capset, name) = (u32_at(body, 4) & 0xff, &body[8..8 + len]);
                if capset != 0 && !self.capsets.iter().any(|c| c.0 == capset) {
                    return Err(RESP_ERR_INVALID_PARAMETER);
                }
                self.renderer.create_context(ctx, capset, name).map_err(|_| RESP_ERR_UNSPEC)?;
                self.contexts.insert(ctx, capset);
                Ok(())
            }
            CMD_CTX_DESTROY => {
                self.contexts.remove(&ctx);
                self.renderer.destroy_context(ctx);
                Ok(())
            }
            CMD_CTX_ATTACH_RESOURCE => {
                self.renderer.attach_to_context(ctx, u32_at(body, 0));
                Ok(())
            }
            CMD_CTX_DETACH_RESOURCE => {
                self.renderer.detach_from_context(ctx, u32_at(body, 0));
                Ok(())
            }
            CMD_SUBMIT_3D => {
                // size, then the number of in-fences, which only Venus and DRM contexts use.
                if body.len() < 8 {
                    return Err(RESP_ERR_UNSPEC);
                }
                let size = u32_at(body, 0) as usize;
                let stream = body.get(8..8 + size).ok_or(RESP_ERR_INVALID_PARAMETER)?;
                if !size.is_multiple_of(4) {
                    return Err(RESP_ERR_INVALID_PARAMETER);
                }
                let dwords: Vec<u32> = stream.chunks_exact(4).map(|d| u32_at(d, 0)).collect();
                self.renderer.submit(ctx, &dwords).map_err(|_| RESP_ERR_INVALID_PARAMETER)
            }
            _ => Err(RESP_ERR_UNSPEC),
        }
    }

    fn reset(&mut self) {
        // The engine detached and unreferenced every resource, which unmapped the blobs;
        // contexts go too.
        if let Some((mapped, _)) = &mut self.window {
            for id in mapped.blobs.keys().copied().collect::<Vec<_>>() {
                mapped.remove(id);
                self.renderer.unmap(id);
            }
        }
        self.contexts.clear();
        self.vulkan_images.clear();
        self.copier = None; // The reset destroys its context and picture too.
        self.renderer.reset();
        self.backings.clear();
    }

    fn create_blob(&mut self, blob: &Blob, entries: &[(u64, u32)]) -> Result<(), u32> {
        if self.window.is_none() {
            return Err(RESP_ERR_UNSPEC);
        }
        // Guest memory, for a blob that has some (`BLOB_MEM_GUEST`, `BLOB_MEM_HOST3D_GUEST`).
        let iovs = if blob.memory & BLOB_MEM_GUEST != 0 { self.iovecs(entries)? } else { vec![] };
        // SAFETY: the iovecs point into guest RAM, mapped for as long as the renderer lives; the
        // array stays in `backings` until the resource is unreferenced.
        unsafe { self.renderer.create_blob(blob, &iovs) }
            .map_err(|_| RESP_ERR_INVALID_PARAMETER)?;
        if !iovs.is_empty() {
            self.backings.insert(blob.handle, iovs);
        }
        if self.contexts.get(&blob.ctx) == Some(&CAPSET_VENUS) {
            self.vulkan_images.insert(blob.handle, None);
        }
        Ok(())
    }

    fn map_blob(&mut self, id: u32, offset: u64) -> Result<u32, u32> {
        let Some((mapped, device)) = &mut self.window else { return Err(RESP_ERR_UNSPEC) };
        if mapped.blobs.contains_key(&id) || !offset.is_multiple_of(PAGE_SIZE) {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        let device = device.upgrade().ok_or(RESP_ERR_UNSPEC)?;
        let base = device.lock().unwrap_or_else(|e| e.into_inner()).shared_memory_address();
        let base = base.ok_or(RESP_ERR_UNSPEC)?;
        let (host, size, info) = self.renderer.map(id).map_err(|_| RESP_ERR_INVALID_PARAMETER)?;
        // What KVM maps is whole pages; the host's mapping is too.
        let size = size.next_multiple_of(PAGE_SIZE);
        let fits = offset.checked_add(size).is_some_and(|end| end <= WINDOW_SIZE);
        let slot = mapped.free.pop();
        let (Some(slot), true, true) = (slot, fits, (host as u64).is_multiple_of(PAGE_SIZE)) else {
            mapped.free.extend(slot);
            self.renderer.unmap(id);
            return Err(RESP_ERR_INVALID_PARAMETER);
        };
        if (mapped.set)(slot, base + offset, size, host as u64).is_err() {
            mapped.free.push(slot);
            self.renderer.unmap(id);
            return Err(RESP_ERR_UNSPEC);
        }
        mapped.blobs.insert(id, (slot, base + offset));
        Ok(info & MAP_CACHE_MASK)
    }

    fn show_blob(&mut self, id: u32, width: u32, height: u32, format: u32) {
        if let Some(shown) = self.vulkan_images.get_mut(&id) {
            *shown = Some((width, height, format));
        }
    }

    fn unmap_blob(&mut self, id: u32) -> Result<(), u32> {
        let Some((mapped, _)) = &mut self.window else { return Err(RESP_ERR_UNSPEC) };
        // The guest's view goes before the memory behind it.
        if !mapped.remove(id) {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        self.renderer.unmap(id);
        Ok(())
    }
}

impl Virgl {
    /// The resource to read `rect` of resource `id` back from: `id` itself, or for a Vulkan
    /// image the device's picture, with `rect` of the image copied into it on the GPU; None
    /// if there's nothing that can be read.
    fn readable(&mut self, id: u32, rect: Rect) -> Option<u32> {
        let Some(&shown) = self.vulkan_images.get(&id) else { return Some(id) };
        let (width, height, format) = shown?;
        if self.copy(id, (width, height, format), rect).is_some() {
            return Some(COPY_TARGET);
        }
        // Not again: it shows as black, or as what was there.
        eprint!("hyperlens: --vulkan: can't copy Vulkan image {id} to show it\r\n");
        self.vulkan_images.insert(id, None);
        self.drop_copier();
        None
    }

    /// Destroys the copy context and its picture, if they're there.
    fn drop_copier(&mut self) {
        if let Some(copier) = self.copier.take() {
            self.renderer.destroy_context(COPY_CTX);
            if copier.target.is_some() {
                self.renderer.unref_resource(COPY_TARGET);
            }
        }
    }

    /// Copies `rect` of Vulkan image `id`, `shown` as it is, into `COPY_TARGET`, making the
    /// copy context and its picture first if they aren't there or the picture's size or
    /// format differ.
    fn copy(&mut self, id: u32, shown: Shown, rect: Rect) -> Option<()> {
        // The other of the two: the blit then swaps alpha for one, or one for alpha, which
        // vrend does by drawing with a shader that samples the image, as sway's OpenGL does
        // when it draws a window. A straight copy, or a blit vrend does between framebuffers,
        // led to the crash in `eglDestroyImageKHR` (see above).
        let (width, height, format) = shown;
        let target = match format {
            FORMAT_BGRX => FORMAT_BGRA,
            FORMAT_BGRA => FORMAT_BGRX,
            _ => return None,
        };
        let shown = (width, height, target);
        let renderer = &mut self.renderer;
        if self.copier.is_none() {
            renderer.create_context(COPY_CTX, 0, b"hyperlens").ok()?;
            self.copier = Some(Copier::default());
        }
        let copier = self.copier.as_mut().expect("made");
        if copier.target != Some(shown) {
            if copier.target.take().is_some() {
                renderer.detach_from_context(COPY_CTX, COPY_TARGET);
                renderer.unref_resource(COPY_TARGET);
            }
            let (width, height, format) = shown;
            renderer
                .create_resource(CreateArgs {
                    handle: COPY_TARGET,
                    target: TARGET_2D,
                    format,
                    bind: BIND_RENDER_TARGET,
                    width,
                    height,
                    depth: 1,
                    array_size: 1,
                    ..CreateArgs::default()
                })
                .ok()?;
            renderer.attach_to_context(COPY_CTX, COPY_TARGET);
            copier.target = Some(shown);
        }
        if copier.attached.insert(id) {
            renderer.attach_to_context(COPY_CTX, id);
        }
        let Rect { x, y, width: w, height: h } = rect;
        // What, the scissor's corners, then the destination and the source: resource, level,
        // format, x, y, z, width, height, depth.
        let blit = [
            CCMD_BLIT | BLIT_LEN << 16,
            BLIT_RGBA,
            0,
            0,
            COPY_TARGET,
            0,
            target,
            x,
            y,
            0,
            w,
            h,
            1,
            id,
            0,
            format,
            x,
            y,
            0,
            w,
            h,
            1,
        ];
        renderer.submit(COPY_CTX, &blit).ok()
    }

    /// Where the guest memory `entries` lists is here, as iovecs.
    fn iovecs(&self, entries: &[(u64, u32)]) -> Result<Vec<libc::iovec>, u32> {
        entries
            .iter()
            .map(|&(gpa, len)| {
                let base = self.mem.host_ptr(gpa, len as usize, true)?;
                Ok(libc::iovec { iov_base: base.cast(), iov_len: len as usize })
            })
            .collect::<Result<Vec<_>, crate::memory::MemoryError>>()
            .map_err(|_| RESP_ERR_INVALID_PARAMETER)
    }
}

type Device = Mutex<VirtioPci<Gpu>>;

/// The thread running a 3D GPU's commands. It ends when this drops.
pub struct RendererThread {
    wake: EventFd,
    quit: Arc<AtomicBool>,
    attach: Option<mpsc::Sender<Weak<Device>>>,
    thread: Option<JoinHandle<()>>,
}

impl RendererThread {
    /// Starts virglrenderer on a thread of its own, for a GPU whose screen is `screen` and
    /// which reads and writes `mem`, with Venus too if it has a `window` to map blobs into;
    /// returns the device, which goes to `attach` once it's on the bus.
    pub fn start(
        screen: Framebuffer,
        mem: GuestMemory,
        window: Option<Window>,
    ) -> Result<(Gpu, Self), String> {
        let venus = window.is_some();
        let mut features = F_VIRGL | gpu::edid_feature(screen.mode());
        if venus {
            features |= F_RESOURCE_BLOB | F_CONTEXT_INIT;
        }
        let (work, queued) = mpsc::channel();
        let wake = EventFd::new(EFD_NONBLOCK).map_err(|e| format!("eventfd: {e}"))?;
        let (ready, started) = mpsc::sync_channel(1);
        let (attach, attached) = mpsc::channel::<Weak<Device>>();
        let quit = Arc::new(AtomicBool::new(false));
        let (thread_wake, thread_quit) =
            (wake.try_clone().map_err(|e| format!("eventfd: {e}"))?, quit.clone());
        let thread = std::thread::Builder::new()
            .name("virgl".into())
            .spawn(move || {
                let renderer = match Renderer::start(venus) {
                    Ok(renderer) => renderer,
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                let ids = CAPSETS.iter().chain(venus.then_some(&CAPSET_VENUS));
                let capsets: Vec<Capset> = ids
                    .filter_map(|&id| {
                        renderer.capset(id).map(|(version, size)| (id, version, size))
                    })
                    .collect();
                if venus && !capsets.iter().any(|c| c.0 == CAPSET_VENUS) {
                    let _ = ready.send(Err("virglrenderer has no Venus capset: it was built \
                        without Venus, or its render server couldn't start Vulkan"
                        .into()));
                    return;
                }
                let _ = ready.send(Ok(capsets.len() as u32));
                let Ok(device) = attached.recv() else { return };
                let window = window.map(|w| {
                    let mapped =
                        Mapped { set: w.set, free: w.slots.rev().collect(), blobs: HashMap::new() };
                    (mapped, device.clone())
                });
                let backend = Virgl {
                    renderer,
                    mem: mem.clone(),
                    capsets,
                    backings: HashMap::new(),
                    window,
                    contexts: HashMap::new(),
                    vulkan_images: HashMap::new(),
                    copier: None,
                };
                let mut serving = Serving {
                    engine: Engine::new(screen, backend),
                    mem,
                    queued,
                    wake: thread_wake,
                    quit: thread_quit,
                    device,
                    generation: 0,
                    pending: VecDeque::new(),
                    rings: HashMap::new(),
                };
                if let Err(e) = serving.run() {
                    eprint!("hyperlens: virgl: {e}\r\n");
                }
            })
            .map_err(|e| format!("virgl thread: {e}"))?;
        let capsets = match started.recv() {
            Ok(Ok(capsets)) => capsets,
            Ok(Err(e)) => {
                let _ = thread.join();
                return Err(e);
            }
            Err(_) => {
                let _ = thread.join();
                return Err("the virgl thread ended before it started".into());
            }
        };
        let remote = Remote {
            work,
            wake: wake.try_clone().map_err(|e| format!("eventfd: {e}"))?,
            features,
            capsets,
            shared_memory: venus.then_some(WINDOW_SIZE),
            generation: 0,
        };
        let me = Self { wake, quit, attach: Some(attach), thread: Some(thread) };
        Ok((Gpu::remote(remote), me))
    }

    /// Gives the thread the device, on the bus, to put its answers in the used rings.
    pub fn attach(&mut self, device: Weak<Device>) {
        if let Some(attach) = self.attach.take() {
            let _ = attach.send(device);
        }
    }
}

impl Drop for RendererThread {
    fn drop(&mut self) {
        self.quit.store(true, Ordering::SeqCst);
        // Not attached yet: dropping the sender lets the thread go.
        self.attach = None;
        let _ = self.wake.write(1);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A fenced command waiting for its fence: the fence (as virglrenderer has it), and where its
/// answer goes.
struct Pending<F> {
    fence: F,
    queue: usize,
    head: u16,
    len: u32,
}

impl<F> Pending<F> {
    fn answer(&self) -> Answer {
        (self.queue, self.head, self.len)
    }
}

/// The thread's state while it serves the device.
struct Serving {
    engine: Engine<Virgl>,
    mem: GuestMemory,
    queued: Receiver<Work>,
    wake: EventFd,
    quit: Arc<AtomicBool>,
    device: Weak<Device>,
    /// The device's resets the work being done belongs to.
    generation: u64,
    /// Fenced commands on the device's timeline, in the order their fences were made, which is
    /// the order they complete.
    pending: VecDeque<Pending<u32>>,
    /// Fenced commands on each ring of a context (context, ring), likewise.
    rings: Rings,
}

impl Serving {
    fn run(&mut self) -> io::Result<()> {
        while !self.quit.load(Ordering::SeqCst) {
            let wake = std::os::fd::AsRawFd::as_raw_fd(&self.wake);
            let mut fd = libc::pollfd { fd: wake, events: libc::POLLIN, revents: 0 };
            // While fences are pending, look for them every so often as well: virglrenderer has
            // no way to wake this thread for them (see `virgl::FLAGS`).
            let every = if !self.rings.is_empty() {
                Some(RING_FENCE_POLL_US)
            } else {
                (!self.pending.is_empty()).then_some(FENCE_POLL_US)
            };
            let timeout = every.map(|us| libc::timespec { tv_sec: 0, tv_nsec: us * 1000 });
            let timeout = timeout.as_ref().map_or(std::ptr::null(), |t| t as *const _);
            // SAFETY: one valid pollfd; the timeout, if any, lives through the call.
            if unsafe { libc::ppoll(&mut fd, 1, timeout, std::ptr::null()) } < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let _ = self.wake.read(); // Nonblocking: nothing to read is fine.
            let mut done = Vec::new();
            while let Ok(work) = self.queued.try_recv() {
                self.take(work, &mut done)?;
            }
            for fence in self.engine.backend.renderer.fences() {
                while self.pending.front().is_some_and(|p| reached(p.fence, fence)) {
                    done.push(self.pending.pop_front().expect("checked").answer());
                }
            }
            self.ring_fences(&mut done);
            self.answer(&done)?;
        }
        Ok(())
    }

    /// Does `work`, adding the commands whose answers can go now to `done`.
    fn take(&mut self, work: Work, done: &mut Vec<(usize, u16, u32)>) -> io::Result<()> {
        match work {
            Work::Reset { generation } => {
                self.generation = generation;
                self.engine.reset();
                self.pending.clear();
                self.rings.clear();
                done.clear();
            }
            Work::Chains { generation, .. } if generation != self.generation => {}
            Work::Chains { queue, chains, .. } => {
                for chain in chains {
                    let finished = self.engine.command(&chain, &mut self.mem);
                    let answer = (queue, chain.head, finished.len);
                    if finished.deferred {
                        // A flush: the guest's page flip completes now, and it goes on to the
                        // next picture while this one comes back from the GPU, before any
                        // command after it. Its fence, and those before it, the guest takes as
                        // done: what it sees of the GPU's work, it sees through those commands.
                        done.push(answer);
                        self.answer(done)?;
                        done.clear();
                        self.engine.finish();
                        continue;
                    }
                    let (queue, head, len) = answer;
                    let renderer = &mut self.engine.backend.renderer;
                    match finished.fence {
                        // On a ring of its context: it completes once the work submitted there
                        // before it has.
                        Some(Fence { id, ctx, ring: Some(ring) }) => {
                            let ring = u32::from(ring);
                            if renderer.create_context_fence(ctx, ring, id).is_ok() {
                                let pending = Pending { fence: id, queue, head, len };
                                self.rings.entry((ctx, ring)).or_default().push_back(pending);
                            } else {
                                done.push(answer);
                            }
                        }
                        // ctx0 fences: each completes once all the work submitted before it has.
                        Some(Fence { id, .. }) => {
                            let fence = id as u32;
                            if renderer.create_fence(fence, 0).is_ok() {
                                self.pending.push_back(Pending { fence, queue, head, len });
                            } else {
                                done.push(answer);
                            }
                        }
                        None => done.push(answer),
                    }
                }
            }
        }
        Ok(())
    }

    /// Adds the commands whose fences on a ring completed to `done`: a ring's fence completes
    /// the ring's fences before it too. `Renderer::fences` ran the callbacks.
    fn ring_fences(&mut self, done: &mut Vec<(usize, u16, u32)>) {
        let completed = self.engine.backend.renderer.context_fences();
        complete_rings(&mut self.rings, &completed, done);
    }

    /// Puts the answers in the used rings and interrupts the driver, unless it reset the device
    /// since.
    fn answer(&self, done: &[(usize, u16, u32)]) -> io::Result<()> {
        if done.is_empty() {
            return Ok(());
        }
        let Some(device) = self.device.upgrade() else { return Ok(()) };
        let mut device = device.lock().unwrap_or_else(|e| e.into_inner());
        let generation = self.generation;
        device.with_queues(|gpu, queues, ready| {
            if !ready || gpu.generation() != generation {
                return Ok(());
            }
            let mut used = [false; 2];
            for &(queue, head, len) in done {
                queues.push(queue, head, len);
                used[queue] = true;
            }
            for queue in [CONTROL, CURSOR] {
                if used[queue] {
                    queues.interrupt(queue)?;
                }
            }
            Ok(())
        })
    }
}

/// The fenced commands on rings waiting for their fences, by (context, ring).
type Rings = HashMap<(u32, u32), VecDeque<Pending<u64>>>;

/// Moves the commands whose fences `completed` (context, ring, fence) says are done from
/// `rings` to `done`: on each ring, the fence and the ones before it.
fn complete_rings(rings: &mut Rings, completed: &[(u32, u32, u64)], done: &mut Vec<Answer>) {
    for &(ctx, ring, fence) in completed {
        let Some(pending) = rings.get_mut(&(ctx, ring)) else { continue };
        // Fence ids count up across the device, so they do on each ring.
        while pending.front().is_some_and(|p| p.fence <= fence) {
            done.push(pending.pop_front().expect("checked").answer());
        }
    }
    rings.retain(|_, pending| !pending.is_empty());
}

/// Where an answer goes, and how long it is: queue, head, length.
type Answer = (usize, u16, u32);

/// Whether fence `wanted` has completed once `completed` has: fences count up, and wrap.
fn reached(wanted: u32, completed: u32) -> bool {
    completed.wrapping_sub(wanted) as i32 >= 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_fences_complete_their_own_ring_only() {
        let at = |fence, head| Pending { fence, queue: CONTROL, head, len: 24 };
        let mut rings = Rings::new();
        rings.insert((3, 0), VecDeque::from([at(10, 1), at(12, 2), at(15, 3)]));
        rings.insert((3, 1), VecDeque::from([at(11, 4)]));
        rings.insert((4, 0), VecDeque::from([at(13, 5)]));
        let mut done = Vec::new();
        // Ring 0 of context 3 got to 12: 10 and 12 are done, not 15, nor the other rings'.
        complete_rings(&mut rings, &[(3, 0, 12)], &mut done);
        assert_eq!(done, [(CONTROL, 1, 24), (CONTROL, 2, 24)]);
        assert_eq!(rings[&(3, 0)].len(), 1);
        // A fence for a ring with nothing waiting, and one finishing a ring, which goes.
        done.clear();
        complete_rings(&mut rings, &[(9, 9, 99), (4, 0, 13)], &mut done);
        assert_eq!(done, [(CONTROL, 5, 24)]);
        assert!(!rings.contains_key(&(4, 0)));
        assert_eq!(rings.len(), 2);
    }

    #[test]
    fn fences_complete_in_order_across_the_wrap() {
        assert!(reached(5, 5));
        assert!(reached(5, 9));
        assert!(!reached(9, 5));
        assert!(reached(u32::MAX, 2), "2 comes after the wrap");
        assert!(!reached(2, u32::MAX));
    }
}
