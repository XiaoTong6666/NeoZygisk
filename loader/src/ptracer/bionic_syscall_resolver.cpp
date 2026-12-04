#include "bionic_syscall_resolver.hpp"

#include <elf.h>

#include <algorithm>
#include <array>
#include <cstring>

#include "arm32_bionic_syscall.hpp"
#include "arm64_bionic_syscall.hpp"
#include "x86_64_bionic_execveat.hpp"
#include "x86_bionic_syscall.hpp"

namespace BionicSyscall {
namespace {
uint32_t word(const unsigned char* code) {
    uint32_t result;
    memcpy(&result, code, sizeof(result));
    return result;
}

bool callPad(uint32_t instruction) {
    return instruction == 0xd503245fU || instruction == 0xd50324dfU;
}

std::array<unsigned char, 8> arm64Pattern(int number) {
    std::array<unsigned char, 8> pattern{};
    const uint32_t instructions[] = {0xd2800008U | (static_cast<uint32_t>(number) << 5),
                                     0xd4000001U};
    memcpy(pattern.data(), instructions, sizeof(pattern));
    return pattern;
}

std::array<unsigned char, 7> x64Pattern(int number) {
    std::array<unsigned char, 7> pattern{0xb8, 0, 0, 0, 0, 0x0f, 0x05};
    memcpy(pattern.data() + 1, &number, sizeof(uint32_t));
    return pattern;
}

std::array<unsigned char, 7> x86Pattern(int number) {
    std::array<unsigned char, 7> pattern{0xb8, 0, 0, 0, 0, 0xcd, 0x80};
    memcpy(pattern.data() + 1, &number, sizeof(uint32_t));
    return pattern;
}

std::array<unsigned char, 24> arm32Pattern(int number) {
    constexpr uint32_t original[] = {0xe1a0c007U, 0xe3a07000U, 0xef000000U,
                                     0xe1a0700cU, 0xe3700a01U, 0x912fff1eU};
    auto instructions = std::to_array(original);
    instructions[1] |= number;
    std::array<unsigned char, 24> pattern{};
    memcpy(pattern.data(), instructions.data(), pattern.size());
    return pattern;
}
}  // namespace

const char* sourceName(Source source) {
    switch (source) {
    case Source::PublicSymbol:
        return "public symbol";
    case Source::HiddenSymbol:
        return "hidden symbol";
    case Source::ExecutableSegment:
        return "executable PT_LOAD";
    case Source::ExecveatWrapper:
        return "verified execve -> __execveat";
    }
    return "unknown";
}

bool Resolver::isSyscall(uintptr_t address, size_t size, int number) const {
    if (!address || !size) return false;
    std::array<unsigned char, 64> code{};
    const size_t count = std::min(size, code.size());
    if (!image_.readExecutable(address, code.data(), count)) return false;
    switch (image_.machine()) {
    case EM_AARCH64: {
        size_t landing_pad = 0;
        return arm64_bionic_syscall::matches(code.data(), count, number, &landing_pad) &&
               size >= landing_pad + 16;
    }
    case EM_ARM:
        return size >= 24 && arm32_bionic_syscall::matches_a32(code.data(), count, number);
    case EM_386:
        return x86_bionic_syscall::matches_int80(code.data(), count, number);
    case EM_X86_64: {
        if (size < 14) return false;
        size_t offset = count >= 4 && memcmp(code.data(), "\xf3\x0f\x1e\xfa", 4) == 0 ? 4 : 0;
        // Bionic either begins with mov eax,NR or first copies the fourth
        // syscall argument into r10. A byte match elsewhere in a wrapper
        // cannot justify overwriting the function's first 14 bytes.
        if (count >= offset + 3 && memcmp(code.data() + offset, "\x49\x89\xca", 3) == 0)
            offset += 3;
        const auto pattern = x64Pattern(number);
        return count >= offset + pattern.size() &&
               memcmp(code.data() + offset, pattern.data(), pattern.size()) == 0;
    }
    default:
        return false;
    }
}

bool Resolver::knownArm64Stub(uintptr_t address) const {
    // Complete generated Bionic syscall/error/return sequence observed on
    // fuxi and Mi 5s. Eight matching bytes alone do not establish function
    // bounds when .symtab is missing.
    uint32_t code[6]{};
    if (!image_.readExecutable(address, code, sizeof(code))) return false;
    return code[2] == 0xb140041fU && code[3] == 0xda809400U &&
           (code[4] & 0xff00001fU) == 0x54000008U && code[5] == 0xd65f03c0U;
}

std::optional<uintptr_t> Resolver::tailTarget(const ElfParser::ElfImage::Symbol& exported) const {
    if (exported.size < 4) return std::nullopt;
    std::array<unsigned char, 128> code{};
    const size_t size = std::min(exported.size, code.size());
    if (!image_.readExecutable(exported.address, code.data(), size)) return std::nullopt;
    switch (image_.machine()) {
    case EM_AARCH64: {
        size_t offset = callPad(word(code.data())) ? 4 : 0;
        // A normal tail jump (including BTI + B) is unconditionally reached.
        // The vendor wrapper form is deliberately exact, not a linear sweep
        // that might skip a call/conditional branch before the final B.
        constexpr uint32_t fuxi[] = {0xd503233fU, 0xa9bf7bfdU, 0x910003fdU, 0xd53bd048U,
                                     0xf9400508U, 0xf901851dU, 0xa8c17bfdU, 0xd50323bfU};
        if (size >= 36 && memcmp(code.data(), fuxi, sizeof(fuxi)) == 0) offset = sizeof(fuxi);
        if (size < offset + 4) return std::nullopt;
        const uint32_t jump = word(code.data() + offset);
        if ((jump & 0xfc000000U) != 0x14000000U) return std::nullopt;
        const int64_t relative = static_cast<int32_t>(jump << 6) >> 4;
        return exported.address + offset + relative;
    }
    case EM_X86_64: {
        const size_t offset = size >= 4 && memcmp(code.data(), "\xf3\x0f\x1e\xfa", 4) == 0 ? 4 : 0;
        if (size >= offset + 5 && code[offset] == 0xe9) {
            int32_t relative;
            memcpy(&relative, code.data() + offset + 1, sizeof(relative));
            return exported.address + offset + 5 + relative;
        }
        if (size >= offset + 2 && code[offset] == 0xeb)
            return exported.address + offset + 2 + static_cast<int8_t>(code[offset + 1]);
        return std::nullopt;
    }
    default:
        return std::nullopt;
    }
}

std::vector<Candidate> Resolver::discover(std::string_view name, std::string_view alias,
                                          int number) const {
    std::vector<Candidate> candidates;
    if (!image_.isValid()) return candidates;
    const auto exported = image_.findFunctionSymbol(name);
    const auto branch = exported ? tailTarget(*exported) : std::nullopt;
    const uintptr_t public_address = exported ? exported->address : 0;
    const size_t public_size = exported ? exported->size : 0;
    auto reached = [&](uintptr_t entry) {
        return branch &&
               (*branch == entry || (image_.machine() == EM_AARCH64 && *branch + 4 == entry && [&] {
                   uint32_t pad;
                   return image_.readExecutable(*branch, &pad, 4) && callPad(pad);
               }()));
    };

    if (exported) {
        candidates.push_back({exported->address, exported->size, number, Source::PublicSymbol,
                              isSyscall(exported->address, exported->size, number), public_address,
                              public_size});
    }
    if (!alias.empty()) {
        if (const auto hidden = image_.findFunctionSymbol(alias)) {
            candidates.push_back(
                {hidden->address, hidden->size, number, Source::HiddenSymbol,
                 isSyscall(hidden->address, hidden->size, number) && reached(hidden->address),
                 public_address, public_size});
        }
    }

    std::vector<uintptr_t> matches;
    if (image_.machine() == EM_AARCH64 && number >= 0 && number <= 0xffff) {
        const auto pattern = arm64Pattern(number);
        matches = image_.scanExecutable(pattern.data(), pattern.size());
    } else if (image_.machine() == EM_ARM && number >= 0 && number <= 255) {
        const auto pattern = arm32Pattern(number);
        matches = image_.scanExecutable(pattern.data(), pattern.size());
    } else if (image_.machine() == EM_386) {
        const auto pattern = x86Pattern(number);
        matches = image_.scanExecutable(pattern.data(), pattern.size());
    } else if (image_.machine() == EM_X86_64) {
        const auto pattern = x64Pattern(number);
        matches = image_.scanExecutable(pattern.data(), pattern.size());
    }
    for (const auto match : matches) {
        if (image_.machine() != EM_X86_64 && image_.machine() != EM_386 && (match & 3U)) continue;
        uintptr_t entry = match;
        size_t size = 0;
        if (image_.machine() == EM_AARCH64 && knownArm64Stub(match)) {
            size = 24;
            uint32_t pad = 0;
            if (match >= 4 && image_.readExecutable(match - 4, &pad, 4) && callPad(pad)) {
                entry -= 4;
                size += 4;
            }
        }
        // An unknown size means the hit is a useful diagnostic, never an
        // authorization to overwrite nearby instructions.
        const bool proven = size && reached(entry) && isSyscall(entry, size, number);
        candidates.push_back(
            {entry, size, number, Source::ExecutableSegment, proven, public_address, public_size});
    }
    return candidates;
}

std::optional<Candidate> Resolver::select(std::string_view name, std::string_view alias,
                                          int number) const {
    const auto found = discover(name, alias, number);
    for (const auto source : {Source::PublicSymbol, Source::HiddenSymbol}) {
        for (const auto& candidate : found)
            if (candidate.source == source && candidate.reachable) return candidate;
    }
    std::optional<Candidate> chosen;
    for (const auto& candidate : found) {
        if (candidate.source != Source::ExecutableSegment || !candidate.reachable) continue;
        if (chosen && chosen->address != candidate.address) return std::nullopt;
        chosen = candidate;
    }
    return chosen;
}

std::optional<Targets> Resolver::resolve() const {
    if (!image_.isValid()) return std::nullopt;
    int execve = 0, wait4 = 0;
    switch (image_.machine()) {
    case EM_AARCH64:
        execve = 221;
        wait4 = 260;
        break;
    case EM_ARM:
        execve = 11;
        wait4 = 114;
        break;
    case EM_386:
        execve = 11;
        wait4 = 114;
        break;
    case EM_X86_64:
        execve = 59;
        wait4 = 61;
        break;
    default:
        return std::nullopt;
    }
    auto execute = select("execve", "__execve", execve);
    const auto wait = select("wait4", "", wait4);

    // Android 17 x86_64's exported execve is a known 81-byte wrapper
    // that tails into __execveat after the signal setup and arg rearrangement.
    if (!execute && image_.machine() == EM_X86_64) {
        const auto exported = image_.findFunctionSymbol("execve");
        const auto hidden = image_.findFunctionSymbol("__execveat");
        if (exported && hidden && exported->size == 81 &&
            isSyscall(hidden->address, hidden->size, 322)) {
            std::array<unsigned char, 81> bytes{};
            if (image_.readExecutable(exported->address, bytes.data(), bytes.size()) &&
                x86_64_bionic_execveat::matches(bytes.data(), bytes.size(), exported->address,
                                                hidden->address))
                execute =
                    Candidate{hidden->address,   hidden->size,  322, Source::ExecveatWrapper, true,
                              exported->address, exported->size};
        }
    }
    if (!execute || !wait) return std::nullopt;
    return Targets{{*execute, *wait}};
}

bool Resolver::verifyRuntime(const Candidate& target, const Reader& read) const {
    if (!target.reachable || !target.size || !read) return false;
    const auto compare = [&](uintptr_t address, size_t size) {
        std::array<unsigned char, 128> expected{}, actual{};
        const size_t length = std::min(size, expected.size());
        return length && image_.readExecutable(address, expected.data(), length) &&
               read(address, actual.data(), length) &&
               memcmp(expected.data(), actual.data(), length) == 0;
    };
    return compare(target.address, target.size) &&
           (!target.public_address || target.public_address == target.address ||
            compare(target.public_address, target.public_size));
}

}  // namespace BionicSyscall
