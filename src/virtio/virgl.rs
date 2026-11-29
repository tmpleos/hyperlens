//! virglrenderer, the library that runs a virtio GPU's 3D commands on the host's OpenGL: the
//! guest's Mesa (its virgl driver) encodes Gallium state and draws, and virglrenderer turns them
//! into GL calls, here on the host's GPU through EGL and GBM on its render node.
//!
//! The library is loaded when the first `Renderer` starts, with `dlopen`, so hyperlens needs it
//! only for `--virgl`. It has one global state per process, and its GL context is current on the
//! thread that started it, so a `Renderer` stays on that thread (it isn't `Send`) and there's at
//! most one.
//!
//! Fences complete through a callback, which the library calls from `poll` on this thread; the
//! renderer collects them for `fences` to hand out. The caller polls: the library's own fence
//! thread (`VIRGL_RENDERER_THREAD_SYNC`) didn't signal its fd for every fence on an NVIDIA host,
//! and a guest waiting in the cursor ioctl then waited for good.
//!
//! With Venus the library also runs the guest's Vulkan (Mesa's venus driver), in a render
//! server it starts, a process of its own (`virgl_render_server`) that holds the Vulkan device
//! on the host. A Venus context fences per ring, and the library says when such a fence
//! completed through a second callback, from `poll` too. Its memory is blobs: resources the
//! host allocates, which the device maps into the guest. On NVIDIA the render server's fences
//! complete about 10 ms late unless it loads hyperlens's Vulkan layer (`vklayer/`), which
//! `add_fence_layer` sees to.

use std::cell::RefCell;
use std::ffi::{CStr, OsString, c_char, c_int, c_void};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, Ordering};

/// The library's own GL context through EGL (`VIRGL_RENDERER_USE_EGL`); fences are checked on
/// this thread when `fences` asks.
const FLAGS: c_int = 1;
/// Venus too (`VIRGL_RENDERER_VENUS`), in the render server (`VIRGL_RENDERER_RENDER_SERVER`).
const VENUS_FLAGS: c_int = 1 << 6 | 1 << 9;
const CALLBACKS_VERSION: c_int = 4;
const LIBRARY: &CStr = c"libvirglrenderer.so.1";

/// hyperlens's Vulkan layer, built from `vklayer/` next to the executable, and its name.
const FENCE_LAYER_LIBRARY: &str = "libhyperlens_vklayer.so";
const FENCE_LAYER: &str = "VK_LAYER_HYPERLENS_fence_wait";

/// Has the render server, which inherits hyperlens's environment, load hyperlens's Vulkan layer:
/// on NVIDIA each fence the render server waits for otherwise completes about 10 ms late (the
/// layer, `vklayer/`, says why). It writes the layer's manifest, which names the library, into
/// the user's own directory, and adds the manifest to `VK_ADD_LAYER_PATH` and the layer to
/// `VK_INSTANCE_LAYERS`. The guest's programs get an environment of their own, without them.
///
/// # Safety
/// It sets environment variables, which no other thread may read meanwhile: call it before
/// hyperlens starts any.
pub unsafe fn add_fence_layer() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("hyperlens's own path: {e}"))?;
    let library = exe.with_file_name(FENCE_LAYER_LIBRARY);
    if !library.is_file() {
        return Err(format!("{} is missing", library.display()));
    }
    let path = library.to_str().ok_or_else(|| format!("{} isn't UTF-8", library.display()))?;
    let manifest = format!(
        "{{\"file_format_version\": \"1.2.0\", \"layer\": {{\"name\": \"{FENCE_LAYER}\", \
         \"type\": \"GLOBAL\", \"library_path\": \"{}\", \"api_version\": \"1.4.0\", \
         \"implementation_version\": \"1\", \"description\": \"hyperlens: fence waits that \
         wake on time on NVIDIA\"}}}}\n",
        json_string(path)
    );
    // One manifest for all of the user's runs, replaced whole: it names this hyperlens's library.
    let dir = crate::virtiofsd::runtime_dir().map_err(|e| format!("a directory for it: {e}"))?;
    let file = dir.join("hyperlens-vklayer.json");
    let partial = dir.join(format!("hyperlens-vklayer.json.{}", std::process::id()));
    std::fs::write(&partial, manifest)
        .and_then(|()| std::fs::rename(&partial, &file))
        .map_err(|e| format!("{}: {e}", file.display()))?;
    let joined = |name: &str, ours: OsString, first: bool| match std::env::var_os(name) {
        Some(theirs) if !theirs.is_empty() => {
            let (mut a, b) = if first { (ours, theirs) } else { (theirs, ours) };
            a.push(":");
            a.push(b);
            a
        }
        _ => ours,
    };
    let path = joined("VK_ADD_LAYER_PATH", file.into_os_string(), true);
    let layers = joined("VK_INSTANCE_LAYERS", FENCE_LAYER.into(), false);
    // SAFETY: the caller's: no other thread reads the environment.
    unsafe {
        std::env::set_var("VK_ADD_LAYER_PATH", path);
        std::env::set_var("VK_INSTANCE_LAYERS", layers);
    }
    Ok(())
}

/// `s` inside a JSON string's quotes.
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// Capsets the virtio GPU can offer: VIRGL and VIRGL2.
pub const CAPSETS: [u32; 2] = [1, 2];
/// The Venus capset, which a context for the guest's Vulkan is created with.
pub const CAPSET_VENUS: u32 = 4;
/// `VIRGL_RENDERER_CONTEXT_FLAG_CAPSET_ID_MASK`: a context's flags carry its capset here.
const CONTEXT_CAPSET_MASK: u32 = 0xff;

/// A blob's memory: in the guest (`BLOB_MEM_GUEST`), or on the host (`BLOB_MEM_HOST3D`), or
/// both (`BLOB_MEM_HOST3D_GUEST`). The numbers are virtio's and the library's alike.
pub const BLOB_MEM_GUEST: u32 = 1;
/// The guest may map the blob (`BLOB_FLAG_USE_MAPPABLE`).
pub const BLOB_FLAG_MAPPABLE: u32 = 1;

#[repr(C)]
struct Callbacks {
    version: c_int,
    write_fence: Option<extern "C" fn(*mut c_void, u32)>,
    create_gl_context: *const c_void,
    destroy_gl_context: *const c_void,
    make_current: *const c_void,
    get_drm_fd: *const c_void,
    write_context_fence: Option<extern "C" fn(*mut c_void, u32, u32, u64)>,
    get_server_fd: *const c_void,
    get_egl_display: *const c_void,
}

/// `struct virgl_renderer_resource_create_args`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CreateArgs {
    pub handle: u32,
    pub target: u32,
    pub format: u32,
    pub bind: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub array_size: u32,
    pub last_level: u32,
    pub nr_samples: u32,
    pub flags: u32,
}

/// `struct virgl_box`: a region of a resource, in pixels (bytes for buffers), layers deep.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Box3 {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

/// `struct virgl_renderer_resource_create_blob_args`: the backing pages are for a blob in guest
/// memory only.
#[repr(C)]
struct CreateBlobArgs {
    handle: u32,
    ctx: u32,
    memory: u32,
    flags: u32,
    id: u64,
    size: u64,
    iovecs: *const libc::iovec,
    iovec_count: u32,
}

/// A blob resource, as `RESOURCE_CREATE_BLOB` asks for it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Blob {
    pub handle: u32,
    pub ctx: u32,
    pub memory: u32,
    pub flags: u32,
    /// What the context calls the memory it made for it; 0 for guest memory.
    pub id: u64,
    pub size: u64,
}

/// What a transfer between a resource and memory covers, as `TRANSFER_*_HOST_3D` gives it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Transfer {
    pub ctx: u32,
    pub level: u32,
    pub stride: u32,
    pub layer_stride: u32,
    pub region: Box3,
    pub offset: u64,
}

/// The library's entry points.
struct Library {
    init: unsafe extern "C" fn(*mut c_void, c_int, *mut Callbacks) -> c_int,
    poll: unsafe extern "C" fn(),
    get_cap_set: unsafe extern "C" fn(u32, *mut u32, *mut u32),
    fill_caps: unsafe extern "C" fn(u32, u32, *mut c_void),
    context_create: unsafe extern "C" fn(u32, u32, *const c_char) -> c_int,
    context_destroy: unsafe extern "C" fn(u32),
    ctx_attach_resource: unsafe extern "C" fn(c_int, c_int),
    ctx_detach_resource: unsafe extern "C" fn(c_int, c_int),
    resource_create: unsafe extern "C" fn(*mut CreateArgs, *mut libc::iovec, u32) -> c_int,
    resource_unref: unsafe extern "C" fn(u32),
    resource_attach_iov: unsafe extern "C" fn(c_int, *mut libc::iovec, c_int) -> c_int,
    resource_detach_iov: unsafe extern "C" fn(c_int, *mut *mut libc::iovec, *mut c_int),
    submit_cmd: unsafe extern "C" fn(*mut c_void, c_int, c_int) -> c_int,
    #[allow(clippy::type_complexity)]
    transfer_read_iov: unsafe extern "C" fn(
        u32,
        u32,
        u32,
        u32,
        u32,
        *mut Box3,
        u64,
        *mut libc::iovec,
        c_int,
    ) -> c_int,
    #[allow(clippy::type_complexity)]
    transfer_write_iov: unsafe extern "C" fn(
        u32,
        u32,
        c_int,
        u32,
        u32,
        *mut Box3,
        u64,
        *mut libc::iovec,
        u32,
    ) -> c_int,
    create_fence: unsafe extern "C" fn(c_int, u32) -> c_int,
    context_create_with_flags: unsafe extern "C" fn(u32, u32, u32, *const c_char) -> c_int,
    context_create_fence: unsafe extern "C" fn(u32, u32, u32, u64) -> c_int,
    resource_create_blob: unsafe extern "C" fn(*const CreateBlobArgs) -> c_int,
    resource_map: unsafe extern "C" fn(u32, *mut *mut c_void, *mut u64) -> c_int,
    resource_unmap: unsafe extern "C" fn(u32) -> c_int,
    resource_get_map_info: unsafe extern "C" fn(u32, *mut u32) -> c_int,
    reset: unsafe extern "C" fn(),
    cleanup: unsafe extern "C" fn(*mut c_void),
}

impl Library {
    fn open() -> Result<Self, String> {
        // SAFETY: dlopen with a valid C string; the handle is never closed, so the symbols
        // stay valid for the process.
        let handle = unsafe { libc::dlopen(LIBRARY.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            // SAFETY: dlerror returns a C string or null right after a failed dlopen.
            let why = unsafe { libc::dlerror() };
            let why = if why.is_null() {
                "unknown error".into()
            } else {
                // SAFETY: as above, a valid C string.
                unsafe { CStr::from_ptr(why) }.to_string_lossy().into_owned()
            };
            return Err(format!("can't load {}: {why}", LIBRARY.to_string_lossy()));
        }
        let symbol = |name: &CStr| {
            // SAFETY: a valid handle and C string.
            let f = unsafe { libc::dlsym(handle, name.as_ptr()) };
            if f.is_null() {
                Err(format!("{} has no {}", LIBRARY.to_string_lossy(), name.to_string_lossy()))
            } else {
                Ok(f)
            }
        };
        // SAFETY: each symbol is the library's function of that name, with the signature its
        // header (virglrenderer.h, 1.x) gives it, which the field's type spells out.
        unsafe {
            Ok(Self {
                init: cast(symbol(c"virgl_renderer_init")?),
                poll: cast(symbol(c"virgl_renderer_poll")?),
                get_cap_set: cast(symbol(c"virgl_renderer_get_cap_set")?),
                fill_caps: cast(symbol(c"virgl_renderer_fill_caps")?),
                context_create: cast(symbol(c"virgl_renderer_context_create")?),
                context_destroy: cast(symbol(c"virgl_renderer_context_destroy")?),
                ctx_attach_resource: cast(symbol(c"virgl_renderer_ctx_attach_resource")?),
                ctx_detach_resource: cast(symbol(c"virgl_renderer_ctx_detach_resource")?),
                resource_create: cast(symbol(c"virgl_renderer_resource_create")?),
                resource_unref: cast(symbol(c"virgl_renderer_resource_unref")?),
                resource_attach_iov: cast(symbol(c"virgl_renderer_resource_attach_iov")?),
                resource_detach_iov: cast(symbol(c"virgl_renderer_resource_detach_iov")?),
                submit_cmd: cast(symbol(c"virgl_renderer_submit_cmd")?),
                transfer_read_iov: cast(symbol(c"virgl_renderer_transfer_read_iov")?),
                transfer_write_iov: cast(symbol(c"virgl_renderer_transfer_write_iov")?),
                create_fence: cast(symbol(c"virgl_renderer_create_fence")?),
                context_create_with_flags: cast(symbol(
                    c"virgl_renderer_context_create_with_flags",
                )?),
                context_create_fence: cast(symbol(c"virgl_renderer_context_create_fence")?),
                resource_create_blob: cast(symbol(c"virgl_renderer_resource_create_blob")?),
                resource_map: cast(symbol(c"virgl_renderer_resource_map")?),
                resource_unmap: cast(symbol(c"virgl_renderer_resource_unmap")?),
                resource_get_map_info: cast(symbol(c"virgl_renderer_resource_get_map_info")?),
                reset: cast(symbol(c"virgl_renderer_reset")?),
                cleanup: cast(symbol(c"virgl_renderer_cleanup")?),
            })
        }
    }
}

/// A function pointer from `dlsym`'s address.
///
/// # Safety
///
/// `F` must be the function pointer type of the function at `address`.
unsafe fn cast<F: Copy>(address: *mut c_void) -> F {
    assert_eq!(std::mem::size_of::<F>(), std::mem::size_of::<*mut c_void>());
    // SAFETY: the caller promises `F` is the function's type, and the sizes match.
    unsafe { std::mem::transmute_copy(&address) }
}

/// How the guest should cache a mapping (`VIRGL_RENDERER_MAP_CACHE_*`, which virtio's
/// `VIRTIO_GPU_MAP_CACHE_*` are too): cached, the default when the library can't say.
pub const MAP_CACHE_CACHED: u32 = 1;

/// Whether a `Renderer` exists: the library has one state per process.
static STARTED: AtomicBool = AtomicBool::new(false);

/// Where the fence callbacks put the fences that completed. The cookie the library passes back
/// points at it.
#[derive(Default)]
struct Fences {
    done: RefCell<Vec<u32>>,
    /// Per-context fences: context, ring, fence.
    context_done: RefCell<Vec<(u32, u32, u64)>>,
}

extern "C" fn write_fence(cookie: *mut c_void, fence: u32) {
    // SAFETY: the cookie is the renderer's boxed `Fences`, alive until `cleanup` returns, and
    // the library calls this only from `poll` and the other calls on the renderer's thread.
    let fences = unsafe { &*(cookie as *const Fences) };
    fences.done.borrow_mut().push(fence);
}

extern "C" fn write_context_fence(cookie: *mut c_void, ctx: u32, ring: u32, fence: u64) {
    // SAFETY: as in `write_fence`; without `VIRGL_RENDERER_ASYNC_FENCE_CB`, the library calls
    // this from `poll` on the renderer's thread.
    let fences = unsafe { &*(cookie as *const Fences) };
    fences.context_done.borrow_mut().push((ctx, ring, fence));
}

/// The started library, on the thread that started it.
pub struct Renderer {
    lib: Library,
    fences: Box<Fences>,
    /// The callbacks the library keeps a pointer to.
    _callbacks: Box<Callbacks>,
    /// Not `Send`: the GL context is current on this thread only.
    _thread: PhantomData<*const ()>,
}

/// A virglrenderer call failed with this (negative errno, mostly) result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failed(pub c_int);

fn check(rc: c_int) -> Result<(), Failed> {
    if rc == 0 { Ok(()) } else { Err(Failed(rc)) }
}

impl Renderer {
    /// Loads the library and starts it, with a GL context on the host's GPU current on this
    /// thread, and with `venus` a render server for the guest's Vulkan.
    pub fn start(venus: bool) -> Result<Self, String> {
        let lib = Library::open()?;
        if STARTED.swap(true, Ordering::SeqCst) {
            return Err("virglrenderer is already running for another GPU".into());
        }
        let fences = Box::<Fences>::default();
        let mut callbacks = Box::new(Callbacks {
            version: CALLBACKS_VERSION,
            write_fence: Some(write_fence),
            create_gl_context: std::ptr::null(),
            destroy_gl_context: std::ptr::null(),
            make_current: std::ptr::null(),
            get_drm_fd: std::ptr::null(),
            write_context_fence: Some(write_context_fence),
            get_server_fd: std::ptr::null(),
            get_egl_display: std::ptr::null(),
        });
        let cookie = &*fences as *const Fences as *mut c_void;
        let flags = if venus { FLAGS | VENUS_FLAGS } else { FLAGS };
        // SAFETY: the cookie and callbacks are boxed and outlive the library's use of them,
        // which ends with `cleanup` in `drop`.
        let rc = unsafe { (lib.init)(cookie, flags, &mut *callbacks) };
        if rc != 0 {
            STARTED.store(false, Ordering::SeqCst);
            let needs = if venus {
                "EGL and GBM on a render node, and for Venus its render server and Vulkan"
            } else {
                "EGL and GBM on a render node"
            };
            return Err(format!("virglrenderer couldn't start ({rc}): it needs {needs}"));
        }
        Ok(Self { lib, fences, _callbacks: callbacks, _thread: PhantomData })
    }

    /// Runs the fence callbacks that are due; returns the fences that completed since the last
    /// call, in order.
    pub fn fences(&mut self) -> Vec<u32> {
        // SAFETY: no arguments; the callbacks it makes land in `self.fences`.
        unsafe { (self.lib.poll)() };
        std::mem::take(&mut self.fences.done.borrow_mut())
    }

    /// The per-context fences that completed since the last call (context, ring, fence), each
    /// ring's in order. Call `fences` first, which runs the callbacks.
    pub fn context_fences(&mut self) -> Vec<(u32, u32, u64)> {
        std::mem::take(&mut self.fences.context_done.borrow_mut())
    }

    /// The highest version of capset `id` and its size, or None if the host has no such capset.
    pub fn capset(&self, id: u32) -> Option<(u32, u32)> {
        let (mut version, mut size) = (0, 0);
        // SAFETY: plain out-parameters.
        unsafe { (self.lib.get_cap_set)(id, &mut version, &mut size) };
        (size > 0).then_some((version, size))
    }

    /// The bytes of capset `id` at `version`.
    pub fn capset_data(&self, id: u32, version: u32) -> Option<Vec<u8>> {
        let (_, size) = self.capset(id)?;
        let mut data = vec![0u8; size as usize];
        // SAFETY: the buffer has the size the library gave for this capset.
        unsafe { (self.lib.fill_caps)(id, version, data.as_mut_ptr().cast()) };
        Some(data)
    }

    /// Creates context `ctx`, for the API capset `capset` says (0: the library's default,
    /// virgl's OpenGL).
    pub fn create_context(&mut self, ctx: u32, capset: u32, name: &[u8]) -> Result<(), Failed> {
        let (len, name) = (name.len() as u32, name.as_ptr().cast());
        if capset == 0 {
            // SAFETY: the name is passed with its length; the library copies it.
            return check(unsafe { (self.lib.context_create)(ctx, len, name) });
        }
        let flags = capset & CONTEXT_CAPSET_MASK;
        // SAFETY: as above.
        check(unsafe { (self.lib.context_create_with_flags)(ctx, flags, len, name) })
    }

    pub fn destroy_context(&mut self, ctx: u32) {
        // SAFETY: an unknown context is ignored.
        unsafe { (self.lib.context_destroy)(ctx) }
    }

    pub fn attach_to_context(&mut self, ctx: u32, resource: u32) {
        // SAFETY: unknown ids are ignored.
        unsafe { (self.lib.ctx_attach_resource)(ctx as c_int, resource as c_int) }
    }

    pub fn detach_from_context(&mut self, ctx: u32, resource: u32) {
        // SAFETY: unknown ids are ignored.
        unsafe { (self.lib.ctx_detach_resource)(ctx as c_int, resource as c_int) }
    }

    pub fn create_resource(&mut self, mut args: CreateArgs) -> Result<(), Failed> {
        // SAFETY: no backing yet; the library copies the arguments.
        check(unsafe { (self.lib.resource_create)(&mut args, std::ptr::null_mut(), 0) })
    }

    pub fn unref_resource(&mut self, resource: u32) {
        // SAFETY: an unknown resource is ignored; its iovecs are detached first by the caller.
        unsafe { (self.lib.resource_unref)(resource) }
    }

    /// Gives `resource` the backing `iovs` describe. The library keeps the pointer to the array
    /// until `detach_backing`, and reads and writes the memory it points at in transfers.
    ///
    /// # Safety
    ///
    /// `iovs` and the memory it describes must stay valid until the backing is detached or
    /// the resource unreferenced.
    pub unsafe fn attach_backing(
        &mut self,
        resource: u32,
        iovs: &mut [libc::iovec],
    ) -> Result<(), Failed> {
        // SAFETY: the caller keeps the array and the memory alive.
        check(unsafe {
            (self.lib.resource_attach_iov)(
                resource as c_int,
                iovs.as_mut_ptr(),
                iovs.len() as c_int,
            )
        })
    }

    pub fn detach_backing(&mut self, resource: u32) {
        let (mut iovs, mut count) = (std::ptr::null_mut(), 0);
        // SAFETY: the library hands back the array it had, which the caller owns.
        unsafe { (self.lib.resource_detach_iov)(resource as c_int, &mut iovs, &mut count) }
    }

    /// Runs `commands`, a virgl command stream, in context `ctx`.
    pub fn submit(&mut self, ctx: u32, commands: &[u32]) -> Result<(), Failed> {
        // SAFETY: the library reads `commands.len()` dwords and doesn't keep the pointer.
        check(unsafe {
            (self.lib.submit_cmd)(
                commands.as_ptr() as *mut c_void,
                ctx as c_int,
                commands.len() as c_int,
            )
        })
    }

    /// Copies `transfer`'s region of `resource` from its backing (`iovs` none) or `iovs` into the
    /// resource.
    pub fn write(
        &mut self,
        resource: u32,
        transfer: &Transfer,
        iovs: Option<&mut [libc::iovec]>,
    ) -> Result<(), Failed> {
        let mut region = transfer.region;
        let (ptr, count) = iovs.map_or((std::ptr::null_mut(), 0), |v| (v.as_mut_ptr(), v.len()));
        // SAFETY: with no iovecs the library uses the attached backing, which is valid; given
        // iovecs are borrowed for the call.
        check(unsafe {
            (self.lib.transfer_write_iov)(
                resource,
                transfer.ctx,
                transfer.level as c_int,
                transfer.stride,
                transfer.layer_stride,
                &mut region,
                transfer.offset,
                ptr,
                count as u32,
            )
        })
    }

    /// Copies `transfer`'s region of `resource` into its backing (`iovs` none) or `iovs`.
    pub fn read(
        &mut self,
        resource: u32,
        transfer: &Transfer,
        iovs: Option<&mut [libc::iovec]>,
    ) -> Result<(), Failed> {
        let mut region = transfer.region;
        let (ptr, count) = iovs.map_or((std::ptr::null_mut(), 0), |v| (v.as_mut_ptr(), v.len()));
        // SAFETY: as in `write`.
        check(unsafe {
            (self.lib.transfer_read_iov)(
                resource,
                transfer.ctx,
                transfer.level,
                transfer.stride,
                transfer.layer_stride,
                &mut region,
                transfer.offset,
                ptr,
                count as c_int,
            )
        })
    }

    /// Creates blob resource `blob`, in guest memory `iovs` describes if its memory is the
    /// guest's (empty otherwise). The library keeps the pointer to the array, as with
    /// `attach_backing`.
    ///
    /// # Safety
    ///
    /// `iovs` and the memory it describes must stay valid until the resource is unreferenced.
    pub unsafe fn create_blob(&mut self, blob: &Blob, iovs: &[libc::iovec]) -> Result<(), Failed> {
        let args = CreateBlobArgs {
            handle: blob.handle,
            ctx: blob.ctx,
            memory: blob.memory,
            flags: blob.flags,
            id: blob.id,
            size: blob.size,
            iovecs: if iovs.is_empty() { std::ptr::null() } else { iovs.as_ptr() },
            iovec_count: iovs.len() as u32,
        };
        // SAFETY: the caller keeps the array and the memory alive; the library copies `args`.
        check(unsafe { (self.lib.resource_create_blob)(&args) })
    }

    /// Maps blob `resource` here; returns where and how big the mapping is, which lasts until
    /// `unmap` or the resource goes, and how the guest should cache it (`MAP_CACHE_*`).
    pub fn map(&mut self, resource: u32) -> Result<(*mut u8, u64, u32), Failed> {
        let (mut at, mut size, mut info) = (std::ptr::null_mut(), 0, 0);
        // SAFETY: plain out-parameters.
        check(unsafe { (self.lib.resource_map)(resource, &mut at, &mut size) })?;
        // SAFETY: as above.
        if unsafe { (self.lib.resource_get_map_info)(resource, &mut info) } != 0 {
            info = MAP_CACHE_CACHED;
        }
        Ok((at.cast(), size, info))
    }

    pub fn unmap(&mut self, resource: u32) {
        // SAFETY: a resource that isn't mapped is refused, which is fine.
        unsafe { (self.lib.resource_unmap)(resource) };
    }

    /// Asks for `fence` to complete on `ring` of context `ctx` once the work submitted there
    /// so far has; `context_fences` then has it.
    pub fn create_context_fence(&mut self, ctx: u32, ring: u32, fence: u64) -> Result<(), Failed> {
        // SAFETY: plain values. Not mergeable: every fence gets its callback.
        check(unsafe { (self.lib.context_create_fence)(ctx, 0, ring, fence) })
    }

    /// Asks for `fence` to complete once the work submitted so far in context `ctx` (0 for all
    /// of it) has.
    pub fn create_fence(&mut self, fence: u32, ctx: u32) -> Result<(), Failed> {
        // SAFETY: plain values.
        check(unsafe { (self.lib.create_fence)(fence as c_int, ctx) })
    }

    /// Destroys every context and resource, for a reset of the device.
    pub fn reset(&mut self) {
        // SAFETY: no arguments.
        unsafe { (self.lib.reset)() }
    }
}

impl Drop for Renderer {
    fn drop(&mut self) {
        let cookie = &*self.fences as *const Fences as *mut c_void;
        // SAFETY: the cookie `start` passed; after this the library calls nothing back.
        unsafe { (self.lib.cleanup)(cookie) };
        STARTED.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_strings_escape_quotes_backslashes_and_controls() {
        assert_eq!(json_string("/usr/lib/libx.so"), "/usr/lib/libx.so");
        assert_eq!(json_string("a\"b\\c\nd"), "a\\\"b\\\\c\\u000ad");
    }
}
