// src/enumeration_set.hpp
// C++20 / src/enumeration_set.hpp / Win32+NT usermode / x64 / Windows 10-11 / CS2 Stage 1
#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace cs2::stage1 {

struct EnumeratedModule {
    std::wstring name;
    std::wstring full_path;
    std::uintptr_t base = 0;
    std::uint32_t size = 0;
    std::uintptr_t entry_point = 0;
    bool in_load_order = false;
    bool in_memory_order = false;
    bool in_init_order = false;
    bool in_toolhelp = false;
};

struct MemorySpanInfo {
    std::uintptr_t base = 0;
    std::size_t region_size = 0;
    DWORD state = 0;
    DWORD protect = 0;
    DWORD type = 0;
};

struct EnumerationSnapshot {
    DWORD pid = 0;
    std::uintptr_t peb_address = 0;
    std::uintptr_t ldr_address = 0;
    std::vector<EnumeratedModule> modules;
    std::vector<MemorySpanInfo> private_executable_spans;
    std::uint32_t last_error = 0;
    bool complete = false;

    [[nodiscard]] const EnumeratedModule* find_module(const std::wstring& module_name) const noexcept;
    [[nodiscard]] bool contains_address(std::uintptr_t addr, std::size_t span_size) const noexcept;
};

struct ProcessLocatorResult {
    DWORD pid = 0;
    std::wstring exe_name;
    DWORD last_error = 0;
    bool found = false;
};

[[nodiscard]] ProcessLocatorResult locate_process_by_name(const std::wstring& process_name) noexcept;

[[nodiscard]] EnumerationSnapshot read_enumeration_set(HANDLE process, DWORD pid) noexcept;

[[nodiscard]] std::uintptr_t resolve_remote_export(
    HANDLE process,
    std::uintptr_t module_base,
    const std::string& export_name,
    const EnumerationSnapshot& enum_set,
    int forward_depth = 0) noexcept;

[[nodiscard]] std::uintptr_t resolve_remote_export_ordinal(
    HANDLE process,
    std::uintptr_t module_base,
    std::uint16_t ordinal,
    const EnumerationSnapshot& enum_set,
    int forward_depth = 0) noexcept;

} // namespace cs2::stage1
