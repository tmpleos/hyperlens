/*
 * Loaded into AssaultCube with LD_PRELOAD under --virgl, by assaultcube.sh: the guest's virtio_gpu
 * DRM driver shows only XRGB8888 framebuffers on its primary plane, and SDL 3's KMSDRM backend
 * makes its framebuffers ARGB8888, which the kernel takes at ADDFB2 and then refuses at SETCRTC
 * (EINVAL), so nothing reaches the screen. The two formats lay pixels out the same way, XRGB just
 * ignores the alpha byte, as the screen would anyway: so this turns every ARGB8888 framebuffer
 * into an XRGB8888 one as it's made, at the ioctl, which libdrm makes with ioctl() from libc
 * whether SDL calls it through its own dlopen of libdrm or not. Everything else goes through.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <sys/ioctl.h>

#include <drm/drm.h>
#include <drm/drm_fourcc.h>
#include <drm/drm_mode.h>

int ioctl(int fd, unsigned long request, ...)
{
    static int (*next)(int, unsigned long, void *);
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (!next)
        next = (int (*)(int, unsigned long, void *))dlsym(RTLD_NEXT, "ioctl");
    if (request == DRM_IOCTL_MODE_ADDFB2) {
        struct drm_mode_fb_cmd2 *cmd = arg;
        if (cmd->pixel_format == DRM_FORMAT_ARGB8888)
            cmd->pixel_format = DRM_FORMAT_XRGB8888;
    } else if (request == DRM_IOCTL_MODE_ADDFB) {
        struct drm_mode_fb_cmd *cmd = arg;
        if (cmd->bpp == 32 && cmd->depth == 32)
            cmd->depth = 24;
    }
    return next(fd, request, arg);
}
