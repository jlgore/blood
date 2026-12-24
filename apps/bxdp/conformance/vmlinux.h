// Minimal local declarations used by test_core_reloc_module.c. The target
// offsets come from the guest's vmlinux and split bpf_testmod BTF.
#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef long long loff_t;
struct task_struct {
    int pid;
    int tgid;
    char comm[16];
} __attribute__((preserve_access_index));
