#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

// AAELF32: STT_FUNC's low address bit identifies Thumb state. Keep it on
// the destination pointer, but clear it when reading/writing instructions.
// Neither branch needs a trampoline: the hooked syscall stubs never return
// to their overwritten instructions.
namespace arm32_branch {
struct Jump {
    uintptr_t address = 0;
    std::array<uint8_t, 10> bytes{};
    size_t size = 0;
};

inline bool make_jump(uintptr_t target, uintptr_t replacement, Jump &jump) {
    if (!target || !replacement || target > UINT32_MAX || replacement > UINT32_MAX) return false;
    const bool thumb = (target & 1U) != 0;
    jump = {};
    jump.address = target & ~uintptr_t{1};
    const uint32_t destination = static_cast<uint32_t>(replacement);
    if (!thumb) {
        if (jump.address & 3U) return false;
        // A32: ldr pc, [pc, #-4]; .word <ARM-or-Thumb-function-pointer>
        constexpr uint32_t ldr_pc = 0xe51ff004U;
        std::memcpy(jump.bytes.data(), &ldr_pc, sizeof(ldr_pc));
        std::memcpy(jump.bytes.data() + 4, &destination, sizeof(destination));
        jump.size = 8;
        return true;
    }
    // T32: ldr.w pc, [pc, #0] loads from Align(PC+4, 4).
    // For a 2 mod 4 entry, prepend a 16-bit NOP so the LDR begins aligned;
    // its literal then immediately follows at an aligned address.
    size_t offset = 0;
    if (jump.address & 2U) {
        constexpr uint16_t nop = 0xbf00U;
        std::memcpy(jump.bytes.data(), &nop, sizeof(nop));
        offset = 2;
    }
    constexpr uint32_t ldr_pc = 0xf000f8dfU;  // halfwords f8df f000
    std::memcpy(jump.bytes.data() + offset, &ldr_pc, sizeof(ldr_pc));
    std::memcpy(jump.bytes.data() + offset + 4, &destination, sizeof(destination));
    jump.size = offset + 8;
    return true;
}
}  // namespace arm32_branch
