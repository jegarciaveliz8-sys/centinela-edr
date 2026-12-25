#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "folder_guard.bpf.h"
#include "tamper_files.bpf.h"

char LICENSE[] SEC("license") = "GPL";

struct event {
    __u64 ts_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 dst_ip;
    __u16 dst_port;
    __u8  kind; // 1=exec, 2=net, 3=lsm_block, 4=ptrace, 5=mem, 6=priv, 7=kmod
    char  comm[16];
    char  path[128];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, __u8);
} protected_pids SEC(".maps");

static __always_inline void fill_common(struct event *e, __u8 kind) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->ts_ns = bpf_ktime_get_ns();
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid = bpf_get_current_uid_gid();
    e->dst_ip = 0;
    e->dst_port = 0;
    e->kind = kind;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

SEC("tracepoint/syscalls/sys_enter_execve")
int tp_execve(struct trace_event_raw_sys_enter *ctx) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 1);
    bpf_probe_read_user_str(&e->path, sizeof(e->path), (const char *)ctx->args[0]);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int tp_execveat(struct trace_event_raw_sys_enter *ctx) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 1);
    bpf_probe_read_user_str(&e->path, sizeof(e->path), (const char *)ctx->args[1]);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(kp_tcp_v4_connect, struct sock *sk) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 2);
    e->dst_ip = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    e->dst_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(kp_tcp_v6_connect, struct sock *sk) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 2);
    e->dst_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    __builtin_memcpy(e->path, "ipv6", 5);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(kp_udp_sendmsg, struct sock *sk) {
    __u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (dport != 53) return 0;
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 2);
    e->dst_ip = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    e->dst_port = dport;
    __builtin_memcpy(e->path, "dns", 4);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int tp_ptrace(struct trace_event_raw_sys_enter *ctx) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 4);
    e->dst_ip = (__u32)ctx->args[1];
    e->dst_port = (__u16)ctx->args[0];
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int tp_memfd(struct trace_event_raw_sys_enter *ctx) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 5);
    __builtin_memcpy(e->path, "memfd:", 7);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_mprotect")
int tp_mprotect(struct trace_event_raw_sys_enter *ctx) {
    unsigned long prot = (unsigned long)ctx->args[2];
    if (!(prot & 0x4)) return 0; // solo PROT_EXEC
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 5);
    __builtin_memcpy(e->path, "mprotect:PROT_EXEC", 19);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/commit_creds")
int BPF_KPROBE(kp_commit_creds, struct cred *new_cred) {
    __u32 old_uid = bpf_get_current_uid_gid();
    __u32 new_uid = BPF_CORE_READ(new_cred, uid.val);
    if (old_uid == 0 || new_uid != 0) return 0;
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 6);
    __builtin_memcpy(e->path, "uid_escalate_to_root", 21);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_init_module")
int tp_init_module(struct trace_event_raw_sys_enter *ctx) {
    (void)ctx;
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 7);
    __builtin_memcpy(e->path, "init_module", 12);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int tp_finit_module(struct trace_event_raw_sys_enter *ctx) {
    (void)ctx;
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    fill_common(e, 7);
    __builtin_memcpy(e->path, "finit_module", 13);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(lsm_block_mem_exec, struct linux_binprm *bprm) {
        __u8 folder_mode = check_blocked_filename(BPF_CORE_READ(bprm, filename));
    if (folder_mode > 0) {
        struct event *fe = bpf_ringbuf_reserve(&events, sizeof(*fe), 0);
        if (fe) {
            fill_common(fe, 3);
            bpf_probe_read_kernel_str(fe->path, sizeof(fe->path), BPF_CORE_READ(bprm, filename));
            bpf_ringbuf_submit(fe, 0);
        }
        if (folder_mode == 2)
            return -1;
    }
    const char *fn = BPF_CORE_READ(bprm, filename);
    char buf[16] = {};
    bpf_probe_read_kernel_str(buf, sizeof(buf), fn);
    if (__builtin_memcmp(buf, "/dev/shm/", 9) == 0 ||
        __builtin_memcmp(buf, "memfd:", 6) == 0 ||
        __builtin_memcmp(buf, "/memfd:", 7) == 0) {
        struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (e) {
            fill_common(e, 3);
            bpf_probe_read_kernel_str(&e->path, sizeof(e->path), fn);
            bpf_ringbuf_submit(e, 0);
        }
        return -1;
    }
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(lsm_guard_preload, struct file *file) {
    unsigned int flags = BPF_CORE_READ(file, f_flags);
    if (!(flags & 3)) return 0;
    const unsigned char *name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    char dname[16] = {};
    bpf_probe_read_kernel_str(dname, sizeof(dname), name);
    if (__builtin_memcmp(dname, "ld.so.preload", 13) == 0) {
        struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (e) {
            fill_common(e, 3);
            __builtin_memcpy(e->path, "/etc/ld.so.preload", 19);
            bpf_ringbuf_submit(e, 0);
        }
        return -1;
    }
    return 0;
}

SEC("lsm/task_kill")
int BPF_PROG(lsm_tamper_guard, struct task_struct *p, struct kernel_siginfo *info, int sig) {
    __u32 target_pid = BPF_CORE_READ(p, tgid);
    if ((sig == 9 || sig == 15) && bpf_map_lookup_elem(&protected_pids, &target_pid)) {
        return -1;
    }
    return 0;
}
