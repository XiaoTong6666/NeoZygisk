#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>

#include "helper.hpp"

// Resident for init's lifetime. The embedded IPC helper stays mapped with the
// hook entry points; neither can be unloaded while libc can branch into them.
namespace {
int installation = 0;

bool interesting_exec(const char *path) {
    if (!path) return false;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return strcmp(base, "app_process32") == 0 || strcmp(base, "app_process64") == 0 ||
           strcmp(base, "stub_zygote") == 0 || strcmp(base, "hyos_spawner") == 0;
}

}  // namespace

// Replacement targets for the tracer's validated direct branches. No
// trampoline or executable allocation is needed inside init.
extern "C" __attribute__((visibility("default"))) int neo_init_execve_impl(const char *file,
                                                                           char *const argv[],
                                                                           char *const envp[]) {
    if (interesting_exec(file)) neo_init_helper_before_exec(file);
    return static_cast<int>(syscall(SYS_execve, file, argv, envp));
}

#if defined(__x86_64__)
// Some bootstrap bionic builds implement execve by first changing reserved
// signal dispositions, then tail-calling the hidden __execveat syscall stub.
// Hook that final stub instead of replacing execve's signal-handling wrapper.
// Its full five-argument ABI and the syscall are preserved, including when
// execveat is called independently.
extern "C" __attribute__((visibility("default"))) int neo_init_execveat(int dirfd, const char *file,
                                                                        char *const argv[],
                                                                        char *const envp[],
                                                                        int flags) {
    if (interesting_exec(file) && dirfd == AT_FDCWD && flags == 0)
        neo_init_helper_before_exec(file);
    return static_cast<int>(syscall(SYS_execveat, dirfd, file, argv, envp, flags));
}
#endif

extern "C" __attribute__((visibility("default"))) pid_t neo_init_wait4_impl(pid_t pid, int *status,
                                                                            int options,
                                                                            struct rusage *ru) {
    // AOSP init observes status with waitid(WNOWAIT), then actually reaps with
    // waitpid(pid, nullptr, WNOHANG), which bionic forwards to wait4.
    int discarded_status = 0;
    int *observed_status = status ? status : &discarded_status;
    pid_t child = static_cast<pid_t>(syscall(SYS_wait4, pid, observed_status, options, ru));
    const int saved_errno = errno;
    if (child > 0 && (WIFEXITED(*observed_status) || WIFSIGNALED(*observed_status)))
        neo_init_helper_child_reaped(child, *observed_status);
    errno = saved_errno;
    return child;
}

#if defined(__aarch64__)
// The ELF advertises BTI and the linker maps this segment with PROT_BTI.
// Keep explicit landing pads at the two addresses reached through `br x17`.
asm(".pushsection .text\n"
    ".balign 4\n"
    ".global neo_init_execve\n"
    ".type neo_init_execve,%function\n"
    "neo_init_execve:\n"
    ".inst 0xd503245f\n"  // bti c
    "b neo_init_execve_impl\n"
    ".size neo_init_execve, .-neo_init_execve\n"
    ".balign 4\n"
    ".global neo_init_wait4\n"
    ".type neo_init_wait4,%function\n"
    "neo_init_wait4:\n"
    ".inst 0xd503245f\n"  // bti c
    "b neo_init_wait4_impl\n"
    ".size neo_init_wait4, .-neo_init_wait4\n"
    ".popsection\n");
#else
extern "C"
    __attribute__((visibility("default"),
                   alias("neo_init_execve_impl"))) int neo_init_execve(const char *, char *const[],
                                                                       char *const[]);
extern "C" __attribute__((visibility("default"), alias("neo_init_wait4_impl"))) pid_t
neo_init_wait4(pid_t, int *, int, struct rusage *);
#endif

extern "C"
    __attribute__((visibility("default"))) int entry(void *, size_t, const char *workdir, int) {
    // A restarted monitor may re-open this already resident library. Do not
    // hook our own trampolines or overwrite the immutable IPC configuration.
    if (installation != 0) return installation > 0;
    if (!workdir) return 0;
    installation = -1;
    // The tracer detaches after installing the branches. Configuration is
    // completed first, so a live hook never sees an uninitialised socket path.
    if (!neo_init_helper_configure(workdir)) {
        __android_log_print(ANDROID_LOG_ERROR, "NeoInitAgent", "init IPC configuration failed");
        return 0;
    }

    // The tracer publishes both branches while all init threads are stopped.
    installation = 1;
    return 1;
}
