#include <linux/bpf.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

struct sockaddr_un {
    unsigned short sun_family;
    char sun_path[108];
} __attribute__((preserve_access_index));

struct bpf_sock_addr_kern {
    void *uaddr;
    int uaddrlen;
} __attribute__((preserve_access_index));

extern void *bpf_cast_to_kern_ctx(void *ctx) __ksym;
extern void *bpf_rdonly_cast(const void *obj, __u32 btf_id) __ksym;
extern int bpf_sock_addr_set_sun_path(struct bpf_sock_addr_kern *ctx,
                                    const __u8 *address, __u32 length) __ksym;

struct resolver {
    __u64 namespace_cookie;
    __u32 uid;
    __u32 relay_pid;
    __u32 length;
    __u8 path[108];
};
_Static_assert(sizeof(struct resolver) == 128 && __builtin_offsetof(struct resolver, path) == 20,
               "resolver map layout must match Settings in resolve.rs");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct resolver);
} resolver_settings SEC(".maps");

SEC("cgroup/connect_unix")
int redirect_resolver(struct bpf_sock_addr *ctx)
{
    const __u32 key = 0;
    const struct resolver *settings = bpf_map_lookup_elem(&resolver_settings, &key);
    if (!settings || settings->length == 0 ||
        (__u32)bpf_get_current_uid_gid() != settings->uid ||
        (bpf_get_current_pid_tgid() >> 32) == settings->relay_pid ||
        bpf_get_netns_cookie(ctx) != settings->namespace_cookie)
        return 1;

    static const char resolved[] = "/run/systemd/resolve/io.systemd.Resolve";
    struct bpf_sock_addr_kern *kern = bpf_cast_to_kern_ctx(ctx);
    const int path_offset = __builtin_offsetof(struct sockaddr_un, sun_path);
    if (kern->uaddrlen != path_offset + sizeof(resolved) &&
        kern->uaddrlen != path_offset + sizeof(resolved) - 1)
        return 1;

    const struct sockaddr_un *address = bpf_core_cast(kern->uaddr, struct sockaddr_un);
#pragma clang loop unroll(full)
    for (int i = 0; i < sizeof(resolved) - 1; ++i) {
        if (address->sun_path[i] != resolved[i])
            return 1;
    }
    if (kern->uaddrlen == path_offset + sizeof(resolved) && address->sun_path[sizeof(resolved) - 1])
        return 1;

    __u32 length = settings->length;
    if (length > sizeof(settings->path))
        return 1;
    return bpf_sock_addr_set_sun_path(kern, settings->path, length) == 0;
}

char LICENSE[] SEC("license") = "GPL";
