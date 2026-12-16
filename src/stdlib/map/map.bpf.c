#define __KERNEL__
#include <linux/errno.h>
#include <linux/types.h>
#include <stddef.h>

#include <bpf/bpf_helpers.h>

struct bpf_map;
#ifdef BPFTRACE_HAVE_KERNEL_BTF
extern __s64 bpf_map_sum_elem_count(const struct bpf_map *map) __ksym __weak;
#endif

static long __delete_all_cb(void *map, const void *key, void *value, void *ctx)
{
    long *failed = ctx;
    long err = bpf_map_delete_elem(map, key);
    if (err && err != -ENOENT) {
        *failed = 1;
    }
    return 0;
}

// Returns true if iterating the map succeeded and every element was deleted.
_Bool __delete_all(void *map) {
    long failed = 0;
    long ret = bpf_for_each_map_elem(map, &__delete_all_cb, &failed, 0);
    return ret >= 0 && !failed;
}

static long __empty_map_elem_cb(void *map, const void *key, void *value, void *ctx)
{
    return 0;
}

long __elem_count(void * map) {
    // This was added in kernel version 6.6
    // https://docs.ebpf.io/linux/kfuncs/bpf_map_sum_elem_count/
#ifdef BPFTRACE_HAVE_KERNEL_BTF
    if (bpf_map_sum_elem_count) {
        return bpf_map_sum_elem_count(map);
    }
#endif
    return bpf_for_each_map_elem(map, &__empty_map_elem_cb, NULL, 0);
}
