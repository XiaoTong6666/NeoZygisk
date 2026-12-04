#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

// Android 6/API 23 x86 Bionic.
//
// execve and wait4 preserve the callee-saved argument registers, load syscall
// arguments from the 32-bit stack, issue "int $0x80", translate negative
// errno, then restore the saved registers. Other x86 Bionic generations use
// __kernel_syscall and are deliberately not recognized by this template.
// Verify the entire fixed prologue, syscall and epilogue before replacing the
// function entry; a free-floating "mov eax, NR; int 0x80" is insufficient.
namespace x86_bionic_syscall {

inline bool matches_int80(const unsigned char* code, size_t size, unsigned number) {
    if (!code) return false;
    static constexpr unsigned char execve_prefix[] = {
        0x53, 0x51, 0x52,        // push ebx; ecx; edx
        0x8b, 0x5c, 0x24, 0x10,  // mov ebx, [esp+16]
        0x8b, 0x4c, 0x24, 0x14,  // mov ecx, [esp+20]
        0x8b, 0x54, 0x24, 0x18,  // mov edx, [esp+24]
    };
    static constexpr unsigned char wait4_prefix[] = {
        0x53, 0x51, 0x52, 0x56,  // push ebx; ecx; edx; esi
        0x8b, 0x5c, 0x24, 0x14,  // mov ebx, [esp+20]
        0x8b, 0x4c, 0x24, 0x18,  // mov ecx, [esp+24]
        0x8b, 0x54, 0x24, 0x1c,  // mov edx, [esp+28]
        0x8b, 0x74, 0x24, 0x20,  // mov esi, [esp+32]
    };
    const bool execve = number == 11;
    if (!execve && number != 114) return false;
    const auto* prefix = execve ? execve_prefix : wait4_prefix;
    const size_t prefix_size = execve ? sizeof(execve_prefix) : sizeof(wait4_prefix);
    const size_t total = execve ? 44 : 50;
    if (size < total || memcmp(code, prefix, prefix_size)) return false;
    const size_t syscall = prefix_size;
    if (code[syscall] != 0xb8 || code[syscall + 1] != number || code[syscall + 2] ||
        code[syscall + 3] || code[syscall + 4] || code[syscall + 5] != 0xcd ||
        code[syscall + 6] != 0x80)
        return false;
    const size_t error = syscall + 7;
    const unsigned char errno_check[] = {0x3d, 0x01, 0xf0, 0xff, 0xff, 0x72,
                                         0x0b, 0xf7, 0xd8, 0x50, 0xe8};
    if (memcmp(code + error, errno_check, sizeof(errno_check))) return false;
    // The relative CALL to __set_errno_internal is toolchain-dependent.
    if (memcmp(code + error + 15, "\x83\xc4\x04", 3)) return false;
    if (execve) return memcmp(code + total - 4, "\x5a\x59\x5b\xc3", 4) == 0;
    return memcmp(code + total - 5, "\x5e\x5a\x59\x5b\xc3", 5) == 0;
}

inline std::array<unsigned char, 5> make_jump(uintptr_t source, uintptr_t target) {
    std::array<unsigned char, 5> jump{};
    jump[0] = 0xe9;
    // Near rel32 branches wrap modulo 2^32 in 32-bit protected mode.
    const uint32_t relative =
        static_cast<uint32_t>(target) - (static_cast<uint32_t>(source) + jump.size());
    memcpy(jump.data() + 1, &relative, sizeof(relative));
    return jump;
}

}  // namespace x86_bionic_syscall
