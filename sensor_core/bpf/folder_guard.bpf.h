#ifndef CENTINELA_FOLDER_GUARD_BPF_H
#define CENTINELA_FOLDER_GUARD_BPF_H

#define MAX_PREFIX_LEN 64

struct folder_key {
    char prefix[MAX_PREFIX_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, struct folder_key);
    __type(value, __u8); // 1 = detectar, 2 = bloquear (-EPERM)
} blocked_folders SEC(".maps");

static __always_inline __u8 check_blocked_filename(const char *filename) {
    char full[128] = {};
    long len = bpf_probe_read_kernel_str(full, sizeof(full), filename);
    if (len <= 0)
        return 0;

    struct folder_key key = {};
    #pragma unroll
    for (int i = 0; i < MAX_PREFIX_LEN - 1; i++) {
        char c = full[i];
        if (c == '\0')
            break;
        key.prefix[i] = c;
        if (c == '/') {
            __u8 *mode = bpf_map_lookup_elem(&blocked_folders, &key);
            if (mode)
                return *mode;
        }
    }
    return 0;
}

#endif
