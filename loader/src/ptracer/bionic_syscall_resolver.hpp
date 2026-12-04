#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <vector>

#include "elf_parser.hpp"

namespace BionicSyscall {

enum class Source { PublicSymbol, HiddenSymbol, ExecutableSegment, ExecveatWrapper };

struct Candidate {
    uintptr_t address = 0;
    size_t size = 0;
    int number = 0;
    Source source = Source::PublicSymbol;
    bool reachable = false;
    uintptr_t public_address = 0;
    size_t public_size = 0;
};

struct Targets {
    std::array<Candidate, 2> hooks{};
};

// Pure read-only analysis. A matching syscall sequence is only a candidate;
// the public wrapper must demonstrably reach it before it can be installed.
class Resolver {
public:
    explicit Resolver(const ElfParser::ElfImage& image) : image_(image) {}

    std::vector<Candidate> discover(std::string_view name, std::string_view alias,
                                    int number) const;
    std::optional<Targets> resolve() const;

    // Detect changes between the on-disk ELF and PID1 before remote dlopen.
    using Reader = std::function<bool(uintptr_t, void*, size_t)>;
    bool verifyRuntime(const Candidate& target, const Reader& read) const;

private:
    std::optional<uintptr_t> tailTarget(const ElfParser::ElfImage::Symbol& exported) const;
    std::optional<Candidate> select(std::string_view name, std::string_view alias,
                                    int number) const;
    bool isSyscall(uintptr_t address, size_t size, int number) const;
    bool knownArm64Stub(uintptr_t syscall) const;
    const ElfParser::ElfImage& image_;
};

const char* sourceName(Source source);

}  // namespace BionicSyscall
