//! A Vulkan layer that hyperlens loads into virglrenderer's render server, the process that runs
//! the guest's Vulkan (Venus) on the host's driver. On an NVIDIA device it breaks long
//! `vkWaitForFences` calls into short ones.
//!
//! The render server makes a fence for each fence the guest puts on a ring. It creates that fence
//! exportable as a sync file, and a thread of its own waits on it with `vkWaitForFences` and a 3 s
//! timeout. NVIDIA's driver (620) doesn't wake such a wait when the fence signals. It sleeps until
//! about a millisecond before the deadline, at most 10 ms, and notices the fence only after that.
//! So each fence completed about 10 ms late, and a Vulkan program in the guest ran at about
//! 100 frames a second whatever it drew. A wait of a millisecond or less does notice the fence at
//! once. It polls for the whole wait, which costs about a tenth of a CPU while waiting. Waits are
//! made of those, so the fence's wait ends when the fence signals, and the timeout still holds.
//!
//! The layer follows the loader's interface, version 2: `vkNegotiateLoaderLayerInterfaceVersion`
//! hands the loader the layer's `vkGetInstanceProcAddr` and `vkGetDeviceProcAddr`, and each
//! create call finds the next layer's functions in the chain the loader passes in its create
//! info. Other drivers' devices get the next layer's functions directly, so on them the layer does
//! nothing.

#![allow(non_snake_case)] // Vulkan's names for the entry point and the structures' fields.

use std::ffi::{CStr, c_char, c_void};
use std::sync::Mutex;
use std::time::Instant;

type VkResult = i32;
const VK_TIMEOUT: VkResult = 2;
const VK_ERROR_INITIALIZATION_FAILED: VkResult = -3;
const VK_ERROR_DEVICE_LOST: VkResult = -4;

/// `VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO` and `..._DEVICE_CREATE_INFO`.
const LOADER_INSTANCE_CREATE_INFO: i32 = 47;
const LOADER_DEVICE_CREATE_INFO: i32 = 48;
/// `VK_LAYER_LINK_INFO`: the loader's create info points at the next layer.
const LAYER_LINK_INFO: i32 = 0;
const LOADER_LAYER_INTERFACE_VERSION: u32 = 2;

/// The PCI vendor ID of NVIDIA, as `VkPhysicalDeviceProperties::vendorID` gives it.
const VENDOR_NVIDIA: u32 = 0x10de;
/// The longest wait NVIDIA notices a signalled fence in at once, in nanoseconds.
const SLICE_NS: u64 = 1_000_000;

/// `VkInstance`, `VkPhysicalDevice`, `VkDevice`: pointers whose first word is the loader's
/// dispatch table, which is the same for an instance and its physical devices.
type Handle = *mut c_void;
type VoidFunction = Option<unsafe extern "system" fn()>;
type GetInstanceProcAddr = unsafe extern "system" fn(Handle, *const c_char) -> VoidFunction;
type GetDeviceProcAddr = unsafe extern "system" fn(Handle, *const c_char) -> VoidFunction;
type CreateInstance =
    unsafe extern "system" fn(*const Base, *const c_void, *mut Handle) -> VkResult;
type CreateDevice =
    unsafe extern "system" fn(Handle, *const Base, *const c_void, *mut Handle) -> VkResult;
type GetPhysicalDeviceProperties = unsafe extern "system" fn(Handle, *mut c_void);
type WaitForFences = unsafe extern "system" fn(Handle, u32, *const u64, u32, u64) -> VkResult;

/// The start of every Vulkan structure that has a `pNext` chain.
#[repr(C)]
struct Base {
    sType: i32,
    pNext: *const Base,
}

/// `VkLayerInstanceCreateInfo`, its `VK_LAYER_LINK_INFO` member of the union.
#[repr(C)]
struct LayerInstanceCreateInfo {
    sType: i32,
    pNext: *const Base,
    function: i32,
    pLayerInfo: *mut LayerInstanceLink,
}

#[repr(C)]
struct LayerInstanceLink {
    pNext: *mut LayerInstanceLink,
    pfnNextGetInstanceProcAddr: GetInstanceProcAddr,
    pfnNextGetPhysicalDeviceProcAddr: *const c_void,
}

/// `VkLayerDeviceCreateInfo`, its `VK_LAYER_LINK_INFO` member of the union.
#[repr(C)]
struct LayerDeviceCreateInfo {
    sType: i32,
    pNext: *const Base,
    function: i32,
    pLayerInfo: *mut LayerDeviceLink,
}

#[repr(C)]
struct LayerDeviceLink {
    pNext: *mut LayerDeviceLink,
    pfnNextGetInstanceProcAddr: GetInstanceProcAddr,
    pfnNextGetDeviceProcAddr: GetDeviceProcAddr,
}

/// `VkNegotiateLayerInterface`.
#[repr(C)]
pub struct NegotiateLayerInterface {
    sType: i32,
    pNext: *mut c_void,
    loaderLayerInterfaceVersion: u32,
    pfnGetInstanceProcAddr: Option<GetInstanceProcAddr>,
    pfnGetDeviceProcAddr: Option<GetDeviceProcAddr>,
    pfnGetPhysicalDeviceProcAddr: *const c_void,
}

/// An instance: its next `vkGetInstanceProcAddr`.
#[derive(Clone, Copy)]
struct Instance {
    handle: usize,
    next: GetInstanceProcAddr,
}

/// A device: its next `vkGetDeviceProcAddr`, and on NVIDIA its next `vkWaitForFences`.
#[derive(Clone, Copy)]
struct Device {
    next: GetDeviceProcAddr,
    wait: Option<WaitForFences>,
}

/// Instances and devices by dispatch key. A render server process has one of each, so a list
/// does. A handle's key comes back when the loader reuses its memory, and then replaces the entry.
static INSTANCES: Mutex<Vec<(usize, Instance)>> = Mutex::new(Vec::new());
static DEVICES: Mutex<Vec<(usize, Device)>> = Mutex::new(Vec::new());

/// The dispatch key of a dispatchable handle: the loader's table, its first word.
///
/// # Safety
/// `handle` is a valid dispatchable Vulkan handle.
unsafe fn key(handle: Handle) -> usize {
    // SAFETY: the caller's; a dispatchable handle points at its dispatch table pointer.
    unsafe { *(handle as *const usize) }
}

fn insert<T>(list: &Mutex<Vec<(usize, T)>>, key: usize, value: T) {
    let mut list = list.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|(k, _)| *k != key);
    list.push((key, value));
}

fn find<T: Copy>(list: &Mutex<Vec<(usize, T)>>, key: usize) -> Option<T> {
    let list = list.lock().unwrap_or_else(|e| e.into_inner());
    list.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

/// Turns a function the loader handed out into one of a known type.
///
/// # Safety
/// `f` is the function `name` names, whose type is `T`.
unsafe fn cast<T: Copy>(f: VoidFunction) -> Option<T> {
    // SAFETY: function pointers are all the same size; the caller says what this one is.
    f.map(|f| unsafe { std::mem::transmute_copy::<unsafe extern "system" fn(), T>(&f) })
}

/// The entry in a create info's `pNext` chain where the loader links the next layer.
///
/// # Safety
/// `chain` is a valid `pNext` chain.
unsafe fn link_info(mut chain: *const Base, kind: i32) -> *mut Base {
    while !chain.is_null() {
        // SAFETY: the caller's: each entry is a valid structure that starts like `Base`, and
        // the loader's entries are `Layer*CreateInfo`.
        unsafe {
            let info = chain as *const LayerInstanceCreateInfo;
            if (*chain).sType == kind && (*info).function == LAYER_LINK_INFO {
                return chain as *mut Base;
            }
            chain = (*chain).pNext;
        }
    }
    std::ptr::null_mut()
}

/// Waits through `wait`, a millisecond or less at a time, until it ends with anything but a
/// timeout or `timeout` nanoseconds have gone by.
fn sliced(timeout: u64, mut wait: impl FnMut(u64) -> VkResult) -> VkResult {
    let start = Instant::now();
    let mut left = timeout;
    loop {
        let result = wait(left.min(SLICE_NS));
        if result != VK_TIMEOUT || left <= SLICE_NS {
            return result;
        }
        if timeout != u64::MAX {
            let gone = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            left = timeout.saturating_sub(gone);
        }
    }
}

unsafe extern "system" fn wait_for_fences(
    device: Handle,
    count: u32,
    fences: *const u64,
    wait_all: u32,
    timeout: u64,
) -> VkResult {
    // SAFETY: the application's handle is valid; the layer handed this function out only for
    // devices it has the next one for.
    let Some(next) = find(&DEVICES, unsafe { key(device) }).and_then(|d| d.wait) else {
        return VK_ERROR_DEVICE_LOST;
    };
    // SAFETY: the application's arguments, passed on as they came but for the timeout.
    sliced(timeout, |slice| unsafe { next(device, count, fences, wait_all, slice) })
}

unsafe extern "system" fn create_instance(
    info: *const Base,
    allocator: *const c_void,
    instance: *mut Handle,
) -> VkResult {
    // SAFETY: the loader's create info, which links this layer to the next.
    unsafe {
        let link = link_info((*info).pNext, LOADER_INSTANCE_CREATE_INFO);
        if link.is_null() {
            return VK_ERROR_INITIALIZATION_FAILED;
        }
        let link = link as *mut LayerInstanceCreateInfo;
        let layer = (*link).pLayerInfo;
        let next = (*layer).pfnNextGetInstanceProcAddr;
        // The next layer finds its own link in the same entry.
        (*link).pLayerInfo = (*layer).pNext;
        let Some(create) =
            cast::<CreateInstance>(next(std::ptr::null_mut(), c"vkCreateInstance".as_ptr()))
        else {
            return VK_ERROR_INITIALIZATION_FAILED;
        };
        let result = create(info, allocator, instance);
        if result == 0 {
            let handle = *instance;
            insert(&INSTANCES, key(handle), Instance { handle: handle as usize, next });
        }
        result
    }
}

unsafe extern "system" fn create_device(
    physical: Handle,
    info: *const Base,
    allocator: *const c_void,
    device: *mut Handle,
) -> VkResult {
    // SAFETY: the loader's create info, which links this layer to the next, and the
    // application's physical device, which shares its instance's dispatch key.
    unsafe {
        let link = link_info((*info).pNext, LOADER_DEVICE_CREATE_INFO);
        if link.is_null() {
            return VK_ERROR_INITIALIZATION_FAILED;
        }
        let link = link as *mut LayerDeviceCreateInfo;
        let layer = (*link).pLayerInfo;
        let (next_instance, next) =
            ((*layer).pfnNextGetInstanceProcAddr, (*layer).pfnNextGetDeviceProcAddr);
        (*link).pLayerInfo = (*layer).pNext;
        let Some(create) =
            cast::<CreateDevice>(next_instance(std::ptr::null_mut(), c"vkCreateDevice".as_ptr()))
        else {
            return VK_ERROR_INITIALIZATION_FAILED;
        };
        let result = create(physical, info, allocator, device);
        if result == 0 {
            let wait = if vendor(physical) == Some(VENDOR_NVIDIA) {
                cast::<WaitForFences>(next(*device, c"vkWaitForFences".as_ptr()))
            } else {
                None
            };
            insert(&DEVICES, key(*device), Device { next, wait });
        }
        result
    }
}

/// The vendor ID of a physical device, through its instance's next layer.
///
/// # Safety
/// `physical` is a valid physical device.
unsafe fn vendor(physical: Handle) -> Option<u32> {
    // SAFETY: the caller's; the instance is the physical device's, by its dispatch key.
    unsafe {
        let instance = find(&INSTANCES, key(physical))?;
        let name = c"vkGetPhysicalDeviceProperties".as_ptr();
        let get =
            cast::<GetPhysicalDeviceProperties>((instance.next)(instance.handle as Handle, name))?;
        // `VkPhysicalDeviceProperties` is 824 bytes, with the vendor ID its third word.
        let mut properties = [0u64; 128];
        get(physical, properties.as_mut_ptr().cast());
        Some((properties[1] & 0xffff_ffff) as u32)
    }
}

/// The layer's `vkGetDeviceProcAddr`: its own `vkWaitForFences` on NVIDIA, and the next
/// layer's functions otherwise.
unsafe extern "system" fn get_device_proc_addr(
    device: Handle,
    name: *const c_char,
) -> VoidFunction {
    // SAFETY: the loader's name, a C string.
    let name = unsafe { CStr::from_ptr(name) };
    if name == c"vkGetDeviceProcAddr" {
        return as_void(get_device_proc_addr as GetDeviceProcAddr);
    }
    if device.is_null() {
        return None;
    }
    // SAFETY: the loader's device, valid.
    let found = find(&DEVICES, unsafe { key(device) })?;
    if name == c"vkWaitForFences" && found.wait.is_some() {
        return as_void(wait_for_fences as WaitForFences);
    }
    // SAFETY: the next layer's, with the loader's arguments.
    unsafe { (found.next)(device, name.as_ptr()) }
}

/// The layer's `vkGetInstanceProcAddr`: its own create calls and lookups, and the next layer's
/// functions otherwise.
unsafe extern "system" fn get_instance_proc_addr(
    instance: Handle,
    name: *const c_char,
) -> VoidFunction {
    // SAFETY: the loader's name, a C string.
    let name = unsafe { CStr::from_ptr(name) };
    match name.to_bytes() {
        b"vkGetInstanceProcAddr" => {
            return as_void(get_instance_proc_addr as GetInstanceProcAddr);
        }
        b"vkGetDeviceProcAddr" => return as_void(get_device_proc_addr as GetDeviceProcAddr),
        b"vkCreateInstance" => return as_void(create_instance as CreateInstance),
        b"vkCreateDevice" => return as_void(create_device as CreateDevice),
        _ => {}
    }
    if instance.is_null() {
        return None;
    }
    // SAFETY: the loader's instance, valid.
    let found = find(&INSTANCES, unsafe { key(instance) })?;
    // SAFETY: the next layer's, with the loader's arguments.
    unsafe { (found.next)(instance, name.as_ptr()) }
}

/// A function as `vkGet*ProcAddr` hands it out.
fn as_void<T: Copy>(f: T) -> VoidFunction {
    assert_eq!(size_of::<T>(), size_of::<unsafe extern "system" fn()>());
    // SAFETY: `T` is a function pointer type, the same size; the loader casts it back.
    Some(unsafe { std::mem::transmute_copy::<T, unsafe extern "system" fn()>(&f) })
}

/// The loader's first call: the interface version both speak, and the layer's lookups.
///
/// # Safety
/// `interface` is the loader's, valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkNegotiateLoaderLayerInterfaceVersion(
    interface: *mut NegotiateLayerInterface,
) -> VkResult {
    // SAFETY: the caller's.
    let interface = unsafe { &mut *interface };
    if interface.loaderLayerInterfaceVersion < LOADER_LAYER_INTERFACE_VERSION {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    interface.loaderLayerInterfaceVersion = LOADER_LAYER_INTERFACE_VERSION;
    interface.pfnGetInstanceProcAddr = Some(get_instance_proc_addr);
    interface.pfnGetDeviceProcAddr = Some(get_device_proc_addr);
    interface.pfnGetPhysicalDeviceProcAddr = std::ptr::null();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_wait_goes_through_whole() {
        let mut slices = Vec::new();
        let result = sliced(500_000, |s| {
            slices.push(s);
            VK_TIMEOUT
        });
        assert_eq!((result, slices), (VK_TIMEOUT, vec![500_000]));
    }

    #[test]
    fn a_long_wait_ends_when_the_fence_signals() {
        let mut calls = 0;
        let result = sliced(u64::MAX, |s| {
            assert_eq!(s, SLICE_NS);
            calls += 1;
            if calls == 5 { 0 } else { VK_TIMEOUT }
        });
        assert_eq!((result, calls), (0, 5));
    }

    #[test]
    fn a_long_wait_still_times_out() {
        let start = Instant::now();
        let result = sliced(3_000_000, |s| {
            assert!(s <= SLICE_NS);
            std::thread::sleep(std::time::Duration::from_nanos(s));
            VK_TIMEOUT
        });
        assert_eq!(result, VK_TIMEOUT);
        let took = start.elapsed().as_nanos();
        assert!((3_000_000..30_000_000).contains(&took), "{took} ns");
    }

    #[test]
    fn errors_end_the_wait() {
        assert_eq!(sliced(u64::MAX, |_| VK_ERROR_DEVICE_LOST), VK_ERROR_DEVICE_LOST);
    }
}
