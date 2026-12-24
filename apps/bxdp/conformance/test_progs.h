// Minimal test_progs interface for Linux v6.12 prog_tests/core_reloc.c.
// The upstream runner owns the inputs, attachment, triggers and byte checks.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/libbpf.h>
typedef int64_t s64;
typedef uint64_t u64;
static struct { bool has_testmod; } env;
static const char *current;
static int failures, selected, rejected, poisoned;
static bool minimal;
static char path[256];

static bool failed(bool condition, const char *what)
{
    if (condition) {
        fprintf(stderr, "FAIL %s %s\n", current, what);
        failures++;
    }
    return condition;
}

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define CHECK(cond, tag, ...) failed(!!(cond), tag)
#define CHECK_FAIL(cond) failed(!!(cond), #cond)
#define ASSERT_OK(x, tag) (!failed((x) != 0, tag))
#define ASSERT_FALSE(x, tag) ASSERT_OK(x, tag)
#define ASSERT_GE(x, y, tag) (!failed((x) < (y), tag))
#define ASSERT_OK_PTR(p, tag) (!failed(!(p) || libbpf_get_error(p), tag))
#define test__skip() failed(true, "unexpected skip")
static void trigger_module_test_read(size_t n)
{
    char buffer[256];
    int fd = open("/sys/kernel/bpf_testmod", O_RDONLY);
    if (failed(fd < 0, "open testmod")) return;
    // The module deliberately returns EIO after firing its tracepoint.
    if (!failed(n > sizeof(buffer), "read size"))
        failed(read(fd, buffer, n) != -1 || errno != EIO, "testmod read");
    close(fd);
}

// A privilege error or unrelated verifier failure cannot satisfy a negative.
static int checked_load(struct bpf_object *obj, struct bpf_program *prog, bool negative)
{
    static char log[65536];
    log[0] = 0;
    if (negative && failed(bpf_program__set_log_buf(prog, log, sizeof(log)), "log buffer"))
        return -1;
    int err = bpf_object__load(obj);
    if (negative && err && !failed(!strstr(log, "invalid func unknown#195896080"), "expected poison"))
        poisoned++;
    return err;
}
#define bpf_object__load(obj) checked_load(obj, prog, test_case->fails)

static bool select_case(const char *name, const char **object, bool negative)
{
    current = name;
    selected++;
    snprintf(path, sizeof(path), "%s.reject", name);
    if (access(path, F_OK) == 0) {
        failed(!negative, "unexpected relocation rejection");
        rejected++;
        return false;
    }
    snprintf(path, sizeof(path), "%s.o", name);
    *object = path;
    return true;
}

// Leave original object names in place for upstream btfgen and type-ID setup.
// The bpftool wrapper relocates that object against each generated target.
#define bpf_object__open_file(file, opts) bpf_object__open_file(minimal ? "minimal.o" : (file), opts)
#define test__start_subtest(name) (minimal ? \
    (test_case->btf_src_file && !test_case->run_btfgen_fails && (current = name, ++selected)) : \
    (!test_case->needs_testmod || env.has_testmod) && \
    select_case(name, &test_case->bpf_obj_file, test_case->fails))

void test_core_reloc(void);
void test_core_reloc_btfgen(void);
int main(int argc, char **argv)
{
    env.has_testmod = !access("/sys/kernel/btf/bpf_testmod", R_OK);
    minimal = argc == 2 && !strcmp(argv[1], "--minimal");
    if (minimal)
        test_core_reloc_btfgen();
    else
        test_core_reloc();
    printf("Linux v6.12 CO-RE %s   %d selected   %d relocation rejections   %d verifier rejections   %d failures\n",
           minimal ? "minimal" : "runtime", selected, rejected, poisoned, failures);
    if (minimal) return failures || selected != 63 || rejected || poisoned != 11;
    return failures || selected != (env.has_testmod ? 77 : 75) || rejected != 5 || poisoned != 17;
}
