#pragma once

#include <sys/types.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

struct MapInfo {
    /// \brief The start address of the memory region.
    uintptr_t start;
    /// \brief The end address of the memory region.
    uintptr_t end;
    /// \brief The permissions of the memory region. This is a bit mask of the following values:
    /// - PROT_READ
    /// - PROT_WRITE
    /// - PROT_EXEC
    uint8_t perms;
    /// \brief Whether the memory region is private.
    bool is_private;
    /// \brief The offset of the memory region.
    uintptr_t offset;
    /// \brief The device number of the memory region.
    /// Major can be obtained by #major()
    /// Minor can be obtained by #minor()
    dev_t dev;
    /// \brief The inode number of the memory region.
    ino_t inode;
    /// \brief The path of the memory region.
    std::string path;

    /// Reads the process maps; an unreadable file yields an empty list.
    static std::vector<MapInfo> Scan(const std::string &pid = "self");
};

/// The executable path, or an empty string on failure.
std::string get_program(int pid);
/// Reads the thread name, not argv[0], without trailing newline. Empty when unreadable.
std::string get_comm(pid_t pid);
/// Reads the parent pid from /proc/<pid>/status, or -1 when unreadable.
pid_t get_ppid(pid_t pid);
/// Reads the argument vector rather than the thread name. Empty when unreadable.
std::vector<std::string> read_cmdline(pid_t pid);
std::vector<pid_t> find_processes_by_exe(std::string_view exe);
/// Reads the single-letter state from /proc/<pid>/status: 'T' for a process stopped by a
/// signal, 't' for one in a ptrace stop. Zero when unreadable.
char get_process_state(pid_t pid);
/// The tracer pid, 0 when untraced, or -1 when unreadable.
pid_t get_tracer_pid(pid_t pid);
bool has_zygote_cmdline(pid_t pid);
std::vector<pid_t> find_zygotes();
/// Tests for a path containing the given substring. A mapping alone does not
/// establish that the library is functioning.
bool has_library_mapped(pid_t pid, std::string_view suffix);
// Sampling gate only. The recovery tracer also verifies the stopped syscall.
bool is_zygote_idle(pid_t pid);
/// The module directory, resolved once from /proc/self/exe. Every path the monitor and the
/// tracer need is built from this, not from the working directory, which a reinstall
/// invalidates and a root shell never sets sensibly.
const std::string &get_module_dir();

std::string get_addr_mem_region(const std::vector<MapInfo> &info, uintptr_t addr);
/// The first matching zero-offset mapping, or nullptr if none is found.
void *find_module_base(const std::vector<MapInfo> &info, std::string_view suffix);
void *find_module_return_addr(const std::vector<MapInfo> &info, std::string_view suffix);
