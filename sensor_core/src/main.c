#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "centinela.skel.h"

struct event {
    __u64 ts_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 dst_ip;
    __u16 dst_port;
    __u8  kind;
    char  comm[16];
    char  path[128];
};

static volatile sig_atomic_t exiting = 0;

static void handle_sig(int sig) {
    (void)sig;
    exiting = 1;
}

static int handle_event(void *ctx, void *data, size_t data_sz) {
    (void)ctx;
    if (data_sz < sizeof(struct event)) return 0;
    const struct event *e = data;
    char ip_str[INET_ADDRSTRLEN] = "0.0.0.0";
    if (e->kind == 2 && e->dst_ip != 0) {
        struct in_addr addr = { .s_addr = e->dst_ip };
        inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));
    }
    printf("{\"ts_ns\":%llu,\"cgroup_id\":%llu,\"pid\":%u,\"ppid\":%u,\"uid\":%u,\"kind\":%u,\"dst_ip\":\"%s\",\"dst_port\":%u,\"comm\":\"%.16s\",\"path\":\"%.128s\"}\n",
           (unsigned long long)e->ts_ns,
           (unsigned long long)e->cgroup_id,
           e->pid, e->ppid, e->uid, e->kind,
           ip_str, e->dst_port, e->comm, e->path);
    fflush(stdout);
    return 0;
}

int main(void) {
    signal(SIGINT, handle_sig);
    signal(SIGTERM, handle_sig);

    struct centinela_bpf *skel = centinela_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Error cargando centinela.bpf\n");
        return 1;
    }

    if (centinela_bpf__attach(skel)) {
        fprintf(stderr, "Error adjuntando hooks eBPF/LSM\n");
        centinela_bpf__destroy(skel);
        return 1;
    }

    __u32 self_pid = (__u32)getpid();
    __u8 one = 1;
    bpf_map__update_elem(skel->maps.protected_pids,
                         &self_pid, sizeof(self_pid),
                         &one, sizeof(one), BPF_ANY);

    struct ring_buffer *rb = ring_buffer__new(
        bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Error creando ring buffer\n");
        centinela_bpf__destroy(skel);
        return 1;
    }

    fprintf(stderr, "[centinela-sensor] v2 activo (PID protegido: %u)\n", self_pid);
    while (!exiting) {
        ring_buffer__poll(rb, 250);
    }

    ring_buffer__free(rb);
    centinela_bpf__destroy(skel);
    return 0;
}
