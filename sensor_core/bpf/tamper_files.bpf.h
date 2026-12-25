#ifndef CENTINELA_TAMPER_FILES_BPF_H
#define CENTINELA_TAMPER_FILES_BPF_H

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8); // 0 = protegido, 1 = ventana de mantenimiento
} maintenance_mode SEC(".maps");

SEC("lsm/file_open")
int BPF_PROG(lsm_protect_agent_files, struct file *file) {
    __u32 zero = 0;
    __u8 *maint = bpf_map_lookup_elem(&maintenance_mode, &zero);
    if (maint && *maint == 1)
        return 0;

    unsigned int flags = BPF_CORE_READ(file, f_flags);
    // O_WRONLY (1) | O_RDWR (2) | O_TRUNC (01000) | O_APPEND (02000)
    if ((flags & (1 | 2 | 01000 | 02000)) == 0)
        return 0;

    const unsigned char *name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    char dname[32] = {};
    if (bpf_probe_read_kernel_str(dname, sizeof(dname), name) <= 0)
        return 0;

    if (__builtin_memcmp(dname, "agent.env", 9) == 0 ||
        __builtin_memcmp(dname, "centinela-sensor", 16) == 0 ||
        __builtin_memcmp(dname, "centinela-agent", 15) == 0) {
        return -1; // -EPERM
    }
    return 0;
}

#endif
