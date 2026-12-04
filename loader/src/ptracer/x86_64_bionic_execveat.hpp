#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

// Android 17 x86_64 bootstrap bionic:
// execve saves its arguments, ignores two reserved signals, then tail-jumps
// to __execveat(AT_FDCWD, path, argv, envp, 0). Only redirect that proven
// execution path; an unrelated __execveat symbol is NOT sufficient.
namespace x86_64_bionic_execveat {
inline bool matches(const unsigned char *code, size_t size, uintptr_t execve,
                    uintptr_t hidden_execveat) {
    // Explicitly validate the entire exported wrapper, not an arbitrary
    // occurrence of SYS_execveat or a short prologue.
    constexpr std::array<unsigned char, 81> expected = {
        0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50, 0x48, 0x89, 0xd3, 0x49,
        0x89, 0xf6, 0x49, 0x89, 0xff, 0xbe, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x24, 0x00, 0x00,
        0x00, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xbe, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x26, 0x00,
        0x00, 0x00, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x9c, 0xff, 0xff, 0xff, 0x4c, 0x89,
        0xfe, 0x4c, 0x89, 0xf2, 0x48, 0x89, 0xd9, 0x45, 0x31, 0xc0, 0x48, 0x83, 0xc4, 0x08,
        0x5b, 0x41, 0x5e, 0x41, 0x5f, 0x5d, 0xe9, 0x00, 0x00, 0x00, 0x00,
    };
    if (!code || !execve || !hidden_execveat || size != expected.size()) return false;
    for (size_t i = 0; i < expected.size(); ++i) {
        const bool displacement = (i >= 30 && i < 34) || (i >= 45 && i < 49) || (i >= 77 && i < 81);
        if (!displacement && code[i] != expected[i]) return false;
    }

    int32_t first_call = 0, second_call = 0, tail_jump = 0;
    memcpy(&first_call, code + 30, sizeof(first_call));
    memcpy(&second_call, code + 45, sizeof(second_call));
    memcpy(&tail_jump, code + 77, sizeof(tail_jump));
    const auto base = static_cast<int64_t>(execve);
    // Both signal calls must resolve to the same PLT entry, and the terminal
    // direct jump must resolve to the exact hidden syscall stub we will hook.
    return base + 34 + first_call == base + 49 + second_call &&
           static_cast<uintptr_t>(base + 81 + tail_jump) == hidden_execveat;
}
}  // namespace x86_64_bionic_execveat
