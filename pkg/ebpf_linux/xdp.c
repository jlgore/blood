// Linux UAPI boundary. The caller owns returned descriptors and all buffers.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <linux/magic.h>
#include <linux/perf_event.h>
#include <net/if.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
_Static_assert(offsetof(struct __sk_buff, data) == 76 && offsetof(struct __sk_buff, data_end) == 80, "TC packet layout");
_Static_assert(BPF_LSM_MAC == 27 && BPF_TRACE_FENTRY == 24 && BPF_MODIFY_RETURN == 26, "Linux BPF attach_type ABI");

int32_t blood_xdp_big_endian(void) {
    return __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__;
}

void blood_xdp_close_fd(int32_t fd) {
    if (fd >= 0) close(fd);
}

static int32_t bpf_call(enum bpf_cmd cmd, union bpf_attr *attr) {
    long result = syscall(SYS_bpf, cmd, attr, sizeof(*attr));
    return result < 0 ? -errno : (int32_t)result;
}

int32_t blood_xdp_btf_load(const uint8_t *btf, uint64_t btf_len, uint8_t *log, uint64_t cap) {
    if (!btf || !btf_len || btf_len > UINT32_MAX || !cap || cap > UINT32_MAX || !log) return -EINVAL;
    log[0] = 0;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.btf = (uintptr_t)btf;
    attr.btf_size = (uint32_t)btf_len;
    int32_t fd = bpf_call(BPF_BTF_LOAD, &attr);
    if (fd >= 0 || fd == -EPERM) return fd;
    memset(&attr, 0, sizeof(attr));
    attr.btf = (uintptr_t)btf;
    attr.btf_size = (uint32_t)btf_len;
    attr.btf_log_level = 1;
    attr.btf_log_buf = (uintptr_t)log;
    attr.btf_log_size = (uint32_t)cap;
    return bpf_call(BPF_BTF_LOAD, &attr);
}

static void fill_prog_attr(union bpf_attr *attr, const uint8_t *code, uint64_t size,
                           const uint8_t *license, const uint8_t *name, uint64_t nlen,
                           uint32_t prog_type, uint32_t expected_attach_type, uint32_t prog_flags,
                           uint32_t attach_btf_id, int32_t attach_btf_obj_fd, int32_t prog_btf_fd,
                           const uint8_t *func_info, uint32_t fi_cnt, const int32_t *fds) {
    memset(attr, 0, sizeof(*attr));
    attr->prog_type = prog_type;
    attr->expected_attach_type = expected_attach_type;
    attr->prog_flags = prog_flags;
    attr->attach_btf_id = attach_btf_id;
    if (attach_btf_obj_fd >= 0) attr->attach_btf_obj_fd = (uint32_t)attach_btf_obj_fd;
    attr->insn_cnt = (uint32_t)(size / sizeof(struct bpf_insn));
    attr->insns = (uintptr_t)code;
    attr->license = (uintptr_t)license;
    if (prog_btf_fd >= 0 && fi_cnt > 0) {
        attr->prog_btf_fd = (uint32_t)prog_btf_fd;
        attr->func_info = (uintptr_t)func_info;
        attr->func_info_rec_size = sizeof(struct bpf_func_info);
        attr->func_info_cnt = fi_cnt;
    }
    if (fds) attr->fd_array = (uintptr_t)fds;
    size_t out = 0;
    for (uint64_t i = 0; i < nlen && out + 1 < BPF_OBJ_NAME_LEN; i++) {
        uint8_t c = name[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
            attr->prog_name[out++] = (char)c;
        }
    }
}

int32_t blood_xdp_load_prog_ex(const uint8_t *code, uint64_t size,
                               const uint8_t *license, uint64_t len,
                               const uint8_t *name, uint64_t nlen,
                               uint8_t *log, uint64_t cap,
                               uint32_t prog_type, uint32_t expected_attach_type,
                               uint32_t prog_flags, uint32_t attach_btf_id, int32_t attach_btf_obj_fd,
                               int32_t prog_btf_fd, const uint8_t *func_info, uint64_t fi_len,
                               const uint8_t *fd_array_bytes, uint64_t fd_array_len) {
    if (!code || !size || size % sizeof(struct bpf_insn) ||
        size / sizeof(struct bpf_insn) > UINT32_MAX ||
        !license || !len || license[len - 1] || !log || !cap || cap > UINT32_MAX) return -EINVAL;
    if (fi_len % sizeof(struct bpf_func_info) != 0 ||
        fi_len / sizeof(struct bpf_func_info) > UINT32_MAX) return -EINVAL;
    if (fd_array_len % sizeof(int32_t) != 0 || fd_array_len > 64u * sizeof(int32_t)) return -EINVAL;
    int32_t fds[64];
    const int32_t *fd_ptr = NULL;
    if (fd_array_len > 0) {
        if (!fd_array_bytes) return -EINVAL;
        memcpy(fds, fd_array_bytes, (size_t)fd_array_len);
        fd_ptr = fds;
    }
    log[0] = 0;
    uint32_t fi_cnt = (uint32_t)(fi_len / sizeof(struct bpf_func_info));
    union bpf_attr attr;
    fill_prog_attr(&attr, code, size, license, name, nlen, prog_type, expected_attach_type,
                   prog_flags, attach_btf_id, attach_btf_obj_fd, prog_btf_fd, func_info, fi_cnt, fd_ptr);
    // Load quietly first so valid programs with verbose traces never fail with -ENOSPC.
    int32_t fd = bpf_call(BPF_PROG_LOAD, &attr);
    if (fd >= 0 || fd == -EPERM) return fd;
    fill_prog_attr(&attr, code, size, license, name, nlen, prog_type, expected_attach_type,
                   prog_flags, attach_btf_id, attach_btf_obj_fd, prog_btf_fd, func_info, fi_cnt, fd_ptr);
    attr.log_level = 1;
    attr.log_buf = (uintptr_t)log;
    attr.log_size = (uint32_t)cap;
    return bpf_call(BPF_PROG_LOAD, &attr);
}

int32_t blood_xdp_link_create(int32_t prog_fd, int32_t target_fd,
                              uint32_t attach_type, uint32_t flags, uint32_t target_btf_id) {
    if (prog_fd < 0) return -EINVAL;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.link_create.prog_fd = (uint32_t)prog_fd;
    if (target_fd >= 0) attr.link_create.target_fd = (uint32_t)target_fd;
    attr.link_create.attach_type = attach_type;
    attr.link_create.flags = flags;
    if (target_btf_id != 0) attr.link_create.target_btf_id = target_btf_id;
    return bpf_call(BPF_LINK_CREATE, &attr);
}

int32_t blood_xdp_test(int32_t fd, const uint8_t *data, uint64_t len, uint32_t *action) {
    if (len > UINT32_MAX) return -E2BIG;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.test.prog_fd = (uint32_t)fd;
    attr.test.data_in = (uintptr_t)data;
    attr.test.data_size_in = (uint32_t)len;
    attr.test.repeat = 1;
    int32_t result = bpf_call(BPF_PROG_TEST_RUN, &attr);
    if (!result) *action = attr.test.retval;
    return result;
}

int32_t blood_xdp_attach(int32_t fd, const uint8_t *name, uint64_t len, int32_t native) {
    if (!len || len >= IF_NAMESIZE || memchr(name, 0, len)) return -EINVAL;
    char dev[IF_NAMESIZE] = {0};
    memcpy(dev, name, len);
    unsigned index = if_nametoindex(dev);
    if (!index) return errno ? -errno : -ENODEV;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.link_create.prog_fd = (uint32_t)fd;
    attr.link_create.target_ifindex = index;
    if (native == 2 || native == 3) {
        attr.link_create.attach_type = native == 2 ? BPF_TCX_INGRESS : BPF_TCX_EGRESS;
    } else {
        attr.link_create.attach_type = BPF_XDP;
        attr.link_create.flags = native ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
    }
    return bpf_call(BPF_LINK_CREATE, &attr);
}

int32_t blood_xdp_map_create_ex(uint32_t type, uint32_t key, uint32_t value,
                                uint32_t entries, uint32_t flags,
                                int32_t btf_fd, uint32_t btf_key_id, uint32_t btf_val_id,
                                int32_t inner_fd) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type = type;
    attr.key_size = key;
    attr.value_size = value;
    attr.max_entries = entries;
    attr.map_flags = flags;
    if (btf_fd >= 0) {
        attr.btf_fd = (uint32_t)btf_fd;
        attr.btf_key_type_id = btf_key_id;
        attr.btf_value_type_id = btf_val_id;
    }
    if (inner_fd >= 0) attr.inner_map_fd = (uint32_t)inner_fd;
    return bpf_call(BPF_MAP_CREATE, &attr);
}

// C only validates klen > 0 / vlen > 0 here and relies on the Blood caller
// (ebpf_linux.check_width on the descriptor owner) to enforce exact map
// key/value widths before the FFI call.
int32_t blood_xdp_lookup(int32_t fd, const uint8_t *key, uint64_t klen,
                         uint8_t *out, uint64_t vlen) {
    if (!klen || !vlen) return -EINVAL;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key = (uintptr_t)key;
    attr.value = (uintptr_t)out;
    return bpf_call(BPF_MAP_LOOKUP_ELEM, &attr);
}

int32_t blood_xdp_update(int32_t fd, const uint8_t *key, uint64_t klen,
                         const uint8_t *value, uint64_t vlen, uint64_t flags) {
    if (!klen || !vlen) return -EINVAL;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key = (uintptr_t)key;
    attr.value = (uintptr_t)value;
    attr.flags = flags;
    return bpf_call(BPF_MAP_UPDATE_ELEM, &attr);
}

int32_t blood_xdp_delete(int32_t fd, const uint8_t *key, uint64_t klen) {
    if (!klen) return -EINVAL;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key = (uintptr_t)key;
    return bpf_call(BPF_MAP_DELETE_ELEM, &attr);
}

struct blood_ring {
    unsigned long *consumer;
    unsigned long *producer;
    size_t page;
    size_t prod_bytes;
    uint32_t capacity;
};

int32_t blood_xdp_ring_open(int32_t fd, uint32_t capacity, uint64_t *out) {
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || !capacity || (capacity & (capacity - 1)) ||
        capacity % (uint32_t)page || capacity > (SIZE_MAX - (size_t)page) / 2) return -EINVAL;
    size_t bytes = (size_t)page + 2 * (size_t)capacity;
    unsigned long *consumer = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (consumer == MAP_FAILED) return -errno;
    unsigned long *producer = mmap(NULL, bytes, PROT_READ, MAP_SHARED, fd, page);
    if (producer == MAP_FAILED) {
        int err = errno;
        munmap(consumer, (size_t)page);
        return -err;
    }
    struct blood_ring *ring = malloc(sizeof(*ring));
    if (!ring) {
        munmap(producer, bytes);
        munmap(consumer, (size_t)page);
        return -ENOMEM;
    }
    ring->consumer = consumer;
    ring->producer = producer;
    ring->page = (size_t)page;
    ring->prod_bytes = bytes;
    ring->capacity = capacity;
    *out = (uint64_t)(uintptr_t)ring;
    return 0;
}

void blood_xdp_ring_close(uint64_t handle) {
    if (!handle) return;
    struct blood_ring *ring = (struct blood_ring *)(uintptr_t)handle;
    munmap(ring->producer, ring->prod_bytes);
    munmap(ring->consumer, ring->page);
    free(ring);
}

int32_t blood_xdp_ring_drain(uint64_t handle, uint32_t width, uint8_t *out, uint64_t len) {
    if (!handle || !width || len / width > INT32_MAX) return -EINVAL;
    struct blood_ring *ring = (struct blood_ring *)(uintptr_t)handle;
    uint32_t capacity = ring->capacity;
    const uint8_t *data = (const uint8_t *)ring->producer + ring->page;
    unsigned long pos = __atomic_load_n(ring->consumer, __ATOMIC_ACQUIRE);
    unsigned long end = __atomic_load_n(ring->producer, __ATOMIC_ACQUIRE);
    int32_t count = 0;
    while (pos != end && len >= width) {
        if (end - pos > capacity || end - pos < BPF_RINGBUF_HDR_SZ || (pos & 7)) {
            count = -EIO;
            break;
        }
        const uint8_t *record = data + (pos & (capacity - 1));
        uint32_t header = __atomic_load_n((const uint32_t *)record, __ATOMIC_ACQUIRE);
        if (header & BPF_RINGBUF_BUSY_BIT) break;
        uint32_t size = header & ~(uint32_t)BPF_RINGBUF_DISCARD_BIT;
        size_t step = (size + BPF_RINGBUF_HDR_SZ + 7u) & ~7u;
        if (step > end - pos) { count = -EIO; break; }
        if (!(header & BPF_RINGBUF_DISCARD_BIT)) {
            if (size != width) { count = -EMSGSIZE; break; }
            memcpy(out, record + BPF_RINGBUF_HDR_SZ, size);
            out += width;
            len -= width;
            count++;
        }
        pos += step;
    }
    if (count >= 0) __atomic_store_n(ring->consumer, pos, __ATOMIC_RELEASE);
    return count;
}

int32_t blood_xdp_ring_drain_one(uint64_t handle, uint8_t *out, uint64_t cap, uint32_t *out_len) {
    if (!handle || !out_len || (cap > 0 && !out)) return -EINVAL;
    struct blood_ring *ring = (struct blood_ring *)(uintptr_t)handle;
    uint32_t capacity = ring->capacity;
    const uint8_t *data = (const uint8_t *)ring->producer + ring->page;
    unsigned long pos = __atomic_load_n(ring->consumer, __ATOMIC_ACQUIRE);
    unsigned long end = __atomic_load_n(ring->producer, __ATOMIC_ACQUIRE);
    while (pos != end) {
        if (end - pos > capacity || end - pos < BPF_RINGBUF_HDR_SZ || (pos & 7)) return -EIO;
        const uint8_t *record = data + (pos & (capacity - 1));
        uint32_t header = __atomic_load_n((const uint32_t *)record, __ATOMIC_ACQUIRE);
        if (header & BPF_RINGBUF_BUSY_BIT) {
            __atomic_store_n(ring->consumer, pos, __ATOMIC_RELEASE);
            return 0;
        }
        uint32_t size = header & ~(uint32_t)BPF_RINGBUF_DISCARD_BIT;
        size_t step = (size + BPF_RINGBUF_HDR_SZ + 7u) & ~7u;
        if (step > end - pos) return -EIO;
        if (header & BPF_RINGBUF_DISCARD_BIT) { pos += step; continue; }
        if (size > cap) {
            *out_len = size;
            __atomic_store_n(ring->consumer, pos, __ATOMIC_RELEASE);
            return -EMSGSIZE;
        }
        if (size > 0) memcpy(out, record + BPF_RINGBUF_HDR_SZ, size);
        *out_len = size;
        pos += step;
        __atomic_store_n(ring->consumer, pos, __ATOMIC_RELEASE);
        return 1;
    }
    __atomic_store_n(ring->consumer, pos, __ATOMIC_RELEASE);
    return 0;
}

int32_t blood_xdp_directory(const uint8_t *path, uint64_t len) {
    if (!len || path[len - 1] || memchr(path, 0, len - 1)) return -EINVAL;
    int fd = open((const char *)path, O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct statfs fs;
    struct stat st;
    int err = 0;
    if (fstatfs(fd, &fs) || fstat(fd, &st)) err = errno;
    else if ((unsigned long)fs.f_type != BPF_FS_MAGIC) err = EINVAL;
    else if (st.st_uid != geteuid() || (st.st_mode & 077)) err = EACCES;
    else if (flock(fd, LOCK_EX | LOCK_NB)) err = errno;
    if (err) { close(fd); return -err; }
    return fd;
}

int32_t blood_xdp_pinned(int32_t dir, const uint8_t *name, uint64_t len,
                         uint32_t type, uint32_t key, uint32_t value,
                         uint32_t entries, uint32_t flags) {
    if (!len || len > 255 || memchr(name, '/', len) || memchr(name, '.', len) ||
        memchr(name, 0, len)) return -EINVAL;
    char path[320];
    snprintf(path, sizeof(path), "/proc/self/fd/%d/%.*s", dir, (int)len, (const char *)name);
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.pathname = (uintptr_t)path;
    int fd = bpf_call(BPF_OBJ_GET, &attr);
    if (fd == -ENOENT) {
        fd = blood_xdp_map_create_ex(type, key, value, entries, flags, -1, 0, 0, -1);
        if (fd < 0) return fd;
        attr.bpf_fd = (uint32_t)fd;
        int rc = bpf_call(BPF_OBJ_PIN, &attr);
        if (rc < 0) { close(fd); return rc; }
        return fd;
    }
    if (fd < 0) return fd;
    struct bpf_map_info info;
    memset(&info, 0, sizeof(info));
    union bpf_attr query;
    memset(&query, 0, sizeof(query));
    query.info.bpf_fd = (uint32_t)fd;
    query.info.info_len = sizeof(info);
    query.info.info = (uintptr_t)&info;
    int rc = bpf_call(BPF_OBJ_GET_INFO_BY_FD, &query);
    if (rc < 0 || info.type != type || info.key_size != key || info.value_size != value ||
        info.max_entries != entries || info.map_flags != flags) {
        close(fd);
        return rc < 0 ? rc : -EINVAL;
    }
    return fd;
}

int32_t blood_xdp_next_key(int32_t fd, const uint8_t *key, uint64_t klen,
                           uint8_t *out, uint64_t olen) {
    if (!olen || !out) return -EINVAL;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key = klen ? (uintptr_t)key : 0;
    attr.next_key = (uintptr_t)out;
    return bpf_call(BPF_MAP_GET_NEXT_KEY, &attr);
}

int32_t blood_xdp_wait(int32_t fd, int32_t timeout) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int rc = poll(&p, 1, timeout);
    if (rc < 0) return errno == EINTR ? 0 : -errno;
    return p.revents & (POLLERR | POLLNVAL | POLLHUP) ? -EIO : rc;
}

int32_t blood_xdp_wait2(int32_t fd0, int32_t fd1, int32_t timeout) {
    struct pollfd p[2] = {
        { .fd = fd0, .events = POLLIN },
        { .fd = fd1, .events = POLLIN },
    };
    int rc = poll(p, 2, timeout);
    if (rc < 0) return errno == EINTR ? 0 : -errno;
    if (rc == 0) return 0;
    if ((p[0].revents | p[1].revents) & (POLLERR | POLLNVAL | POLLHUP)) return -EIO;
    int32_t mask = 0;
    if (p[0].revents & POLLIN) mask |= 1;
    if (p[1].revents & POLLIN) mask |= 2;
    return mask;
}

int32_t blood_xdp_attach_raw_tp(int32_t prog_fd, const uint8_t *name, uint64_t len) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    char tp[256] = {0};
    if (len > 0) {
        if (len >= sizeof(tp) || memchr(name, 0, len)) return -EINVAL;
        memcpy(tp, name, len);
        attr.raw_tracepoint.name = (uintptr_t)tp;
    }
    attr.raw_tracepoint.prog_fd = (uint32_t)prog_fd;
    return bpf_call(BPF_RAW_TRACEPOINT_OPEN, &attr);
}

// Unified perf_event attachment for tracepoints (slen==0), kprobe/kretprobe (offset==0),
// and uprobe/uretprobe (sym=binary path, offset=file offset).
int32_t blood_xdp_attach_perf(int32_t prog_fd, uint32_t pmu_type, uint64_t config,
                              const uint8_t *sym, uint64_t slen, uint64_t offset) {
    char buf[512] = {0};
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = pmu_type;
    pe.size = sizeof(pe);
    pe.config = config;
    if (slen > 0) {
        if (!sym || slen >= sizeof(buf) || memchr(sym, 0, slen)) return -EINVAL;
        memcpy(buf, sym, slen);
        pe.config1 = (uintptr_t)buf;
        pe.config2 = offset;
    }
    int perf_fd = (int)syscall(SYS_perf_event_open, &pe, -1, 0, -1, PERF_FLAG_FD_CLOEXEC);
    if (perf_fd < 0) return -errno;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.link_create.prog_fd = (uint32_t)prog_fd;
    attr.link_create.target_fd = (uint32_t)perf_fd;
    attr.link_create.attach_type = BPF_PERF_EVENT;
    int32_t link_fd = bpf_call(BPF_LINK_CREATE, &attr);
    if (link_fd >= 0) { close(perf_fd); return link_fd; }
    if (ioctl(perf_fd, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0 ||
        ioctl(perf_fd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
        int err = errno ? errno : -link_fd;
        close(perf_fd);
        return -err;
    }
    return perf_fd;
}

int32_t blood_xdp_btf_fd_by_name(const uint8_t *name, uint64_t len) {
    if (!name || !len || len >= 128 || memchr(name, 0, len)) return -EINVAL;
    uint32_t id = 0;
    for (;;) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.start_id = id;
        if (bpf_call(BPF_BTF_GET_NEXT_ID, &attr) < 0) return -ENOENT;
        id = attr.next_id;
        memset(&attr, 0, sizeof(attr));
        attr.btf_id = id;
        int32_t fd = bpf_call(BPF_BTF_GET_FD_BY_ID, &attr);
        if (fd < 0) continue;
        struct bpf_btf_info info;
        char bname[128] = {0};
        memset(&info, 0, sizeof(info));
        info.name = (uintptr_t)bname;
        info.name_len = sizeof(bname) - 1;
        memset(&attr, 0, sizeof(attr));
        attr.info.bpf_fd = (uint32_t)fd;
        attr.info.info_len = sizeof(info);
        attr.info.info = (uintptr_t)&info;
        if (bpf_call(BPF_OBJ_GET_INFO_BY_FD, &attr) == 0 &&
            strlen(bname) == len && memcmp(bname, name, len) == 0) return fd;
        close(fd);
    }
}
