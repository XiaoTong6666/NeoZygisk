#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

// Bionic's ARM32 short syscall stub, not a glibc wrapper. See
// bionic/libc/tools/gensyscalls.py (arm_call_default) and
// bionic/libc/private/bionic_asm_arm.h (DO_SYSCALL_RETURN).
//
//   mov ip, r7                  (preserve EABI r7)
//   ldr r7, =__NR_<syscall>    (the assembler emits a MOV for small numbers)
//   swi #0
//   mov r7, ip
//   cmn r0, #4096
//   bxls lr
//   b __set_errno_internal
//
// Match a complete, known entry sequence rather than merely finding an
// unrelated r7 assignment and svc somewhere in a function. This format is
// verified against LOS's compiled ARM32 libc.so for execve=11 and wait4=114.
namespace arm32_bionic_syscall {
inline uint32_t load_word(const unsigned char* code) {
    uint32_t result = 0;
    std::memcpy(&result, code, sizeof(result));
    return result;
}

inline bool matches_a32(const unsigned char* code, size_t size, unsigned number) {
    if (!code || size < 24 || number > 255) return false;
    return load_word(code) == 0xe1a0c007U &&                 // mov ip, r7
           load_word(code + 4) == (0xe3a07000U | number) &&  // mov r7, #NR
           load_word(code + 8) == 0xef000000U &&             // swi #0
           load_word(code + 12) == 0xe1a0700cU &&            // mov r7, ip
           load_word(code + 16) == 0xe3700a01U &&            // cmn r0, #4096
           load_word(code + 20) == 0x912fff1eU;              // bxls lr
}
}  // namespace arm32_bionic_syscall
