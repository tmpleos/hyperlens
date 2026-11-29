/*
 * A virgl client without Mesa, for the 3D GPU's integration test: through the guest's
 * virtio_gpu DRM driver it makes a render target on the host's GPU, clears it to a colour and
 * writes four pixels into its top left corner (a virgl command stream), reads it back, and puts
 * it on the screen with KMS. It prints what it read back, then "shown", and keeps the screen
 * for a second, as the screen goes back to fbcon's when the program lets go of it.
 *
 * The command stream is virgl's protocol (virgl_protocol.h in Mesa and virglrenderer).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <drm/virtgpu_drm.h>

#define WIDTH 640
#define HEIGHT 400

#define VIRGL_CMD0(cmd, obj, len) ((cmd) | ((obj) << 8) | ((len) << 16))
#define VIRGL_CCMD_CREATE_OBJECT 1
#define VIRGL_CCMD_SET_FRAMEBUFFER_STATE 5
#define VIRGL_CCMD_CLEAR 7
#define VIRGL_CCMD_RESOURCE_INLINE_WRITE 9
#define VIRGL_OBJECT_SURFACE 8
#define PIPE_CLEAR_COLOR0 (1 << 2)
#define VIRGL_FORMAT_B8G8R8X8_UNORM 2
#define PIPE_TEXTURE_2D 2
#define VIRGL_BIND_RENDER_TARGET (1 << 1)
#define VIRGL_BIND_SAMPLER_VIEW (1 << 3)
#define VIRGL_BIND_SCANOUT (1 << 18)

static int fd;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("virgl-clear: %s: %s\n", what, strerror(errno));
        exit(1);
    }
}

static int io(unsigned long request, void *arg) {
    int rc;
    do {
        rc = ioctl(fd, request, arg);
    } while (rc < 0 && (errno == EINTR || errno == EAGAIN));
    return rc;
}

static uint32_t float_bits(float f) {
    uint32_t u;
    memcpy(&u, &f, 4);
    return u;
}

int main(void) {
    fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    check(fd >= 0, "open /dev/dri/card0");

    uint64_t has_3d = 0;
    struct drm_virtgpu_getparam param = {VIRTGPU_PARAM_3D_FEATURES, (uintptr_t)&has_3d};
    check(io(DRM_IOCTL_VIRTGPU_GETPARAM, &param) == 0, "GETPARAM");
    printf("3d=%llu\n", (unsigned long long)has_3d);
    if (!has_3d)
        return 1;

    // The capset Mesa reads first: its first dword is the highest version.
    uint32_t caps[1024] = {0};
    struct drm_virtgpu_get_caps get_caps = {VIRTGPU_DRM_CAPSET_VIRGL2, 2, (uintptr_t)caps,
                                            sizeof(caps), 0};
    check(io(DRM_IOCTL_VIRTGPU_GET_CAPS, &get_caps) == 0, "GET_CAPS");
    printf("virgl2 caps max_version=%u\n", caps[0]);

    struct drm_virtgpu_resource_create create = {
        .target = PIPE_TEXTURE_2D,
        .format = VIRGL_FORMAT_B8G8R8X8_UNORM,
        .bind = VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW | VIRGL_BIND_SCANOUT,
        .width = WIDTH,
        .height = HEIGHT,
        .depth = 1,
        .array_size = 1,
        .size = WIDTH * HEIGHT * 4,
        .stride = WIDTH * 4,
    };
    check(io(DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &create) == 0, "RESOURCE_CREATE");

    // Surface 1 on the resource, as the only colour buffer; clear it; then the top left four
    // pixels, straight into the texture.
    uint32_t cmds[64];
    int n = 0;
    cmds[n++] = VIRGL_CMD0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SURFACE, 5);
    cmds[n++] = 1;                           // handle
    cmds[n++] = create.res_handle;           // resource
    cmds[n++] = VIRGL_FORMAT_B8G8R8X8_UNORM; // format
    cmds[n++] = 0;                           // level
    cmds[n++] = 0;                           // first and last layer
    cmds[n++] = VIRGL_CMD0(VIRGL_CCMD_SET_FRAMEBUFFER_STATE, 0, 3);
    cmds[n++] = 1; // colour buffers
    cmds[n++] = 0; // no depth buffer
    cmds[n++] = 1; // surface 1
    cmds[n++] = VIRGL_CMD0(VIRGL_CCMD_CLEAR, 0, 8);
    cmds[n++] = PIPE_CLEAR_COLOR0;
    cmds[n++] = float_bits(0.0f);           // red
    cmds[n++] = float_bits(128.0f / 255.0f); // green
    cmds[n++] = float_bits(1.0f);           // blue
    cmds[n++] = float_bits(1.0f);           // alpha
    cmds[n++] = 0;                          // depth (a double)
    cmds[n++] = 0;
    cmds[n++] = 0; // stencil
    cmds[n++] = VIRGL_CMD0(VIRGL_CCMD_RESOURCE_INLINE_WRITE, 0, 11 + 4);
    cmds[n++] = create.res_handle;
    cmds[n++] = 0;      // level
    cmds[n++] = 0;      // usage
    cmds[n++] = 4 * 4;  // stride
    cmds[n++] = 0;      // layer stride
    cmds[n++] = 0;      // x
    cmds[n++] = 0;      // y
    cmds[n++] = 0;      // z
    cmds[n++] = 4;      // w
    cmds[n++] = 1;      // h
    cmds[n++] = 1;      // d
    for (int i = 0; i < 4; i++)
        cmds[n++] = 0x00ff0000 | (i * 0x11); // red, with a little blue to tell them apart

    struct drm_virtgpu_execbuffer exec = {
        .size = n * 4,
        .command = (uintptr_t)cmds,
        .bo_handles = (uintptr_t)&create.bo_handle,
        .num_bo_handles = 1,
        .fence_fd = -1,
    };
    check(io(DRM_IOCTL_VIRTGPU_EXECBUFFER, &exec) == 0, "EXECBUFFER");

    struct drm_virtgpu_3d_transfer_from_host from = {
        .bo_handle = create.bo_handle,
        .box = {0, 0, 0, WIDTH, HEIGHT, 1},
        // No stride: Linux takes the resource's own for one that isn't a blob.
    };
    check(io(DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST, &from) == 0, "TRANSFER_FROM_HOST");
    struct drm_virtgpu_3d_wait wait = {create.bo_handle, 0};
    check(io(DRM_IOCTL_VIRTGPU_WAIT, &wait) == 0, "WAIT");
    struct drm_virtgpu_map map = {.handle = create.bo_handle};
    check(io(DRM_IOCTL_VIRTGPU_MAP, &map) == 0, "MAP");
    uint32_t *px = mmap(NULL, create.size, PROT_READ, MAP_SHARED, fd, map.offset);
    check(px != MAP_FAILED, "mmap");
    printf("read back: %08x %08x %08x %08x %08x\n", px[0], px[3], px[4], px[WIDTH],
           px[WIDTH * HEIGHT - 1]);

    // On the screen: the first CRTC and connector, in the connector's preferred (first) mode.
    struct drm_mode_card_res res = {0};
    check(io(DRM_IOCTL_MODE_GETRESOURCES, &res) == 0, "GETRESOURCES");
    uint32_t crtcs[8], connectors[8], fbs[8], encoders[8];
    check(res.count_crtcs && res.count_connectors && res.count_crtcs <= 8 &&
              res.count_connectors <= 8 && res.count_fbs <= 8 && res.count_encoders <= 8,
          "counting CRTCs and connectors");
    res.crtc_id_ptr = (uintptr_t)crtcs;
    res.connector_id_ptr = (uintptr_t)connectors;
    res.fb_id_ptr = (uintptr_t)fbs;
    res.encoder_id_ptr = (uintptr_t)encoders;
    check(io(DRM_IOCTL_MODE_GETRESOURCES, &res) == 0, "GETRESOURCES");
    struct drm_mode_get_connector conn = {.connector_id = connectors[0]};
    check(io(DRM_IOCTL_MODE_GETCONNECTOR, &conn) == 0, "GETCONNECTOR");
    struct drm_mode_modeinfo modes[64];
    uint32_t props[64];
    uint64_t values[64];
    uint32_t conn_encoders[8];
    check(conn.count_modes && conn.count_modes <= 64 && conn.count_props <= 64 &&
              conn.count_encoders <= 8,
          "counting modes");
    conn.modes_ptr = (uintptr_t)modes;
    conn.props_ptr = (uintptr_t)props;
    conn.prop_values_ptr = (uintptr_t)values;
    conn.encoders_ptr = (uintptr_t)conn_encoders;
    check(io(DRM_IOCTL_MODE_GETCONNECTOR, &conn) == 0, "GETCONNECTOR");
    printf("mode %ux%u\n", modes[0].hdisplay, modes[0].vdisplay);

    struct drm_mode_fb_cmd fb = {
        .width = WIDTH,
        .height = HEIGHT,
        .pitch = WIDTH * 4,
        .bpp = 32,
        .depth = 24,
        .handle = create.bo_handle,
    };
    check(io(DRM_IOCTL_MODE_ADDFB, &fb) == 0, "ADDFB");
    struct drm_mode_crtc crtc = {
        .set_connectors_ptr = (uintptr_t)&connectors[0],
        .count_connectors = 1,
        .crtc_id = crtcs[0],
        .fb_id = fb.fb_id,
        .mode_valid = 1,
        .mode = modes[0],
    };
    check(io(DRM_IOCTL_MODE_SETCRTC, &crtc) == 0, "SETCRTC");
    printf("shown\n");
    fflush(stdout);
    sleep(1);
    return 0;
}
