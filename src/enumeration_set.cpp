// src/enumeration_set.cpp
// C++20 / src/enumeration_set.cpp / Win32+NT usermode / x64 / Windows 10-11 / CS2 Stage 1

#include "enumeration_set.hpp"
#include "raii_handle.hpp"

#include <tlhelp32.h>
#include <winternl.h>
#include <algorithm>
#include <cwctype>
#include <cstring>
#include <unordered_map>

namespace cs2::stage1 {

namespace {

#pragma pack(push, 8)
struct LdrDataTableEntry64 {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    std::uintptr_t DllBase;
    std::uintptr_t EntryPoint;
    ULONG SizeOfImage;
    ULONG ReservedPad0;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
};

struct PebLdrData64 {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
};
#pragma pack(pop)

using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength);

std::wstring to_lower_copy(const std::wstring& in) {
    std::wstring out = in;
    std::transform(out.begin(), out.end(), out.begin(), [](wchar_t ch) {
        return static_cast<wchar_t>(std::towlower(ch));
    });
    return out;
}

bool read_remote_bytes(HANDLE process, std::uintptr_t address, void* out, std::size_t size) noexcept {
    if (!process || address == 0 || !out || size == 0) {
        return false;
    }
    SIZE_T bytes_read = 0;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), out, size, &bytes_read) != FALSE
        && bytes_read == size;
}

std::wstring read_remote_unicode_string(HANDLE process, const UNICODE_STRING& ustr) {
    if (ustr.Length == 0 || ustr.Buffer == nullptr) {
        return {};
    }
    const std::size_t char_count = ustr.Length / sizeof(wchar_t);
    if (char_count > 1024) {
        return {};
    }
    std::wstring result(char_count, L'\0');
    if (!read_remote_bytes(
            process,
            reinterpret_cast<std::uintptr_t>(ustr.Buffer),
            result.data(),
            ustr.Length)) {
        return {};
    }
    return result;
}

enum class LdrListKind {
    LoadOrder,
    MemoryOrder,
    InitOrder
};

void walk_ldr_list(
    HANDLE process,
    std::uintptr_t list_head_addr,
    std::size_t link_offset,
    LdrListKind kind,
    std::unordered_map<std::uintptr_t, EnumeratedModule>& table) {
    LIST_ENTRY head{};
    if (!read_remote_bytes(process, list_head_addr, &head, sizeof(head))) {
        return;
    }

    std::uintptr_t curr = reinterpret_cast<std::uintptr_t>(head.Flink);
    constexpr std::size_t kMaxWalk = 2048;
    for (std::size_t i = 0; i < kMaxWalk && curr != 0 && curr != list_head_addr; ++i) {
        const std::uintptr_t entry_addr = curr - link_offset;
        LdrDataTableEntry64 entry{};
        if (!read_remote_bytes(process, entry_addr, &entry, sizeof(entry))) {
            break;
        }

        if (entry.DllBase != 0 && entry.SizeOfImage != 0) {
            auto& mod = table[entry.DllBase];
            if (mod.base == 0) {
                mod.base = entry.DllBase;
                mod.size = entry.SizeOfImage;
                mod.entry_point = entry.EntryPoint;
                mod.name = read_remote_unicode_string(process, entry.BaseDllName);
                mod.full_path = read_remote_unicode_string(process, entry.FullDllName);
            }
            switch (kind) {
            case LdrListKind::LoadOrder:
                mod.in_load_order = true;
                break;
            case LdrListKind::MemoryOrder:
                mod.in_memory_order = true;
                break;
            case LdrListKind::InitOrder:
                mod.in_init_order = true;
                break;
            }
        }

        LIST_ENTRY next_link{};
        if (!read_remote_bytes(process, curr, &next_link, sizeof(next_link))) {
            break;
        }
        curr = reinterpret_cast<std::uintptr_t>(next_link.Flink);
    }
}

void walk_toolhelp_modules(
    DWORD pid,
    std::unordered_map<std::uintptr_t, EnumeratedModule>& table) {
    ScopedHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap.valid()) {
        return;
    }

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (!Module32FirstW(snap.get(), &me)) {
        return;
    }

    do {
        const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(me.modBaseAddr);
        auto& mod = table[base];
        if (mod.base == 0) {
            mod.base = base;
            mod.size = me.modBaseSize;
            mod.name = me.szModule;
            mod.full_path = me.szExePath;
        } else {
            if (mod.name.empty()) {
                mod.name = me.szModule;
            }
            if (mod.full_path.empty()) {
                mod.full_path = me.szExePath;
            }
        }
        mod.in_toolhelp = true;
    } while (Module32NextW(snap.get(), &me));
}

void walk_private_exec_regions(HANDLE process, std::vector<MemorySpanInfo>& out) {
    SYSTEM_INFO sys_info{};
    GetNativeSystemInfo(&sys_info);

    std::uintptr_t cursor = reinterpret_cast<std::uintptr_t>(sys_info.lpMinimumApplicationAddress);
    const std::uintptr_t max_addr = reinterpret_cast<std::uintptr_t>(sys_info.lpMaximumApplicationAddress);

    while (cursor < max_addr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) != sizeof(mbi)) {
            break;
        }

        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE) {
            const DWORD exec_mask = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
            if ((mbi.Protect & exec_mask) != 0 && (mbi.Protect & PAGE_GUARD) == 0) {
                out.push_back(MemorySpanInfo{
                    reinterpret_cast<std::uintptr_t>(mbi.BaseAddress),
                    mbi.RegionSize,
                    mbi.State,
                    mbi.Protect,
                    mbi.Type
                });
            }
        }

        const std::uintptr_t next = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= cursor) {
            break;
        }
        cursor = next;
    }
}

std::wstring widen_ascii(const std::string& s) {
    std::wstring w;
    w.reserve(s.size());
    for (unsigned char c : s) {
        w.push_back(static_cast<wchar_t>(c));
    }
    return w;
}

std::uintptr_t resolve_forwarded_export(
    HANDLE process,
    const std::string& forward_spec,
    const EnumerationSnapshot& enum_set,
    int forward_depth) {
    if (forward_depth >= 6) {
        return 0;
    }
    const std::size_t dot = forward_spec.find('.');
    if (dot == std::string::npos || dot == 0 || dot + 1 >= forward_spec.size()) {
        return 0;
    }

    std::string mod_part = forward_spec.substr(0, dot);
    const std::string sym_part = forward_spec.substr(dot + 1);

    std::wstring mod_w = widen_ascii(mod_part);
    if (mod_w.find(L'.') == std::wstring::npos) {
        mod_w += L".dll";
    }

    const EnumeratedModule* target_mod = enum_set.find_module(mod_w);
    if (!target_mod) {
        // Handle API-set / kernelbase forwarding aliases common on Windows 10/11.
        const std::wstring lower = to_lower_copy(mod_w);
        if (lower.rfind(L"api-ms-win-", 0) == 0 || lower.rfind(L"ext-ms-win-", 0) == 0) {
            for (const auto* candidate : {L"kernelbase.dll", L"kernel32.dll", L"ntdll.dll", L"ucrtbase.dll"}) {
                const EnumeratedModule* m = enum_set.find_module(candidate);
                if (!m) {
                    continue;
                }
                const std::uintptr_t hit = (sym_part.front() == '#')
                    ? resolve_remote_export_ordinal(
                          process,
                          m->base,
                          static_cast<std::uint16_t>(std::strtoul(sym_part.c_str() + 1, nullptr, 10)),
                          enum_set,
                          forward_depth + 1)
                    : resolve_remote_export(process, m->base, sym_part, enum_set, forward_depth + 1);
                if (hit != 0) {
                    return hit;
                }
            }
        }
        return 0;
    }

    if (sym_part.front() == '#') {
        const std::uint16_t ord = static_cast<std::uint16_t>(std::strtoul(sym_part.c_str() + 1, nullptr, 10));
        return resolve_remote_export_ordinal(process, target_mod->base, ord, enum_set, forward_depth + 1);
    }
    return resolve_remote_export(process, target_mod->base, sym_part, enum_set, forward_depth + 1);
}

bool read_remote_export_directory(
    HANDLE process,
    std::uintptr_t module_base,
    IMAGE_DATA_DIRECTORY& export_dir_entry,
    IMAGE_EXPORT_DIRECTORY& export_dir) noexcept {
    IMAGE_DOS_HEADER dos{};
    if (!read_remote_bytes(process, module_base, &dos, sizeof(dos))) {
        return false;
    }
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!read_remote_bytes(process, module_base + static_cast<std::uintptr_t>(dos.e_lfanew), &nt, sizeof(nt))) {
        return false;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    export_dir_entry = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (export_dir_entry.VirtualAddress == 0 || export_dir_entry.Size == 0) {
        return false;
    }
    return read_remote_bytes(process, module_base + export_dir_entry.VirtualAddress, &export_dir, sizeof(export_dir));
}

} // namespace

const EnumeratedModule* EnumerationSnapshot::find_module(const std::wstring& module_name) const noexcept {
    const std::wstring needle = to_lower_copy(module_name);
    for (const auto& mod : modules) {
        if (to_lower_copy(mod.name) == needle) {
            return &mod;
        }
    }
    return nullptr;
}

bool EnumerationSnapshot::contains_address(std::uintptr_t addr, std::size_t span_size) const noexcept {
    if (addr == 0 || span_size == 0) {
        return false;
    }
    const std::uintptr_t end = addr + span_size;
    for (const auto& mod : modules) {
        const std::uintptr_t mod_end = mod.base + mod.size;
        if (addr < mod_end && end > mod.base) {
            return true;
        }
    }
    return false;
}

ProcessLocatorResult locate_process_by_name(const std::wstring& process_name) noexcept {
    ProcessLocatorResult res{};
    const std::wstring needle = to_lower_copy(process_name);

    ScopedHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.valid()) {
        res.last_error = GetLastError();
        return res;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap.get(), &pe)) {
        res.last_error = GetLastError();
        return res;
    }

    do {
        if (to_lower_copy(pe.szExeFile) == needle) {
            res.pid = pe.th32ProcessID;
            res.exe_name = pe.szExeFile;
            res.found = true;
            return res;
        }
    } while (Process32NextW(snap.get(), &pe));

    res.last_error = ERROR_NOT_FOUND;
    return res;
}

EnumerationSnapshot read_enumeration_set(HANDLE process, DWORD pid) noexcept {
    EnumerationSnapshot snap{};
    snap.pid = pid;

    if (!process || process == INVALID_HANDLE_VALUE) {
        snap.last_error = ERROR_INVALID_HANDLE;
        return snap;
    }

    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        snap.last_error = GetLastError();
        return snap;
    }

    const auto query_info = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (!query_info) {
        snap.last_error = GetLastError();
        return snap;
    }

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG ret_len = 0;
    const NTSTATUS status = query_info(process, ProcessBasicInformation, &pbi, sizeof(pbi), &ret_len);
    if (status < 0 || pbi.PebBaseAddress == nullptr) {
        snap.last_error = ERROR_PARTIAL_COPY;
        return snap;
    }

    snap.peb_address = reinterpret_cast<std::uintptr_t>(pbi.PebBaseAddress);

    PEB peb{};
    if (!read_remote_bytes(process, snap.peb_address, &peb, sizeof(peb))) {
        snap.last_error = GetLastError();
        return snap;
    }

    snap.ldr_address = reinterpret_cast<std::uintptr_t>(peb.Ldr);
    if (snap.ldr_address == 0) {
        snap.last_error = ERROR_INVALID_ADDRESS;
        return snap;
    }

    PebLdrData64 ldr{};
    if (!read_remote_bytes(process, snap.ldr_address, &ldr, sizeof(ldr))) {
        snap.last_error = GetLastError();
        return snap;
    }

    std::unordered_map<std::uintptr_t, EnumeratedModule> table;
    walk_ldr_list(
        process,
        snap.ldr_address + offsetof(PebLdrData64, InLoadOrderModuleList),
        offsetof(LdrDataTableEntry64, InLoadOrderLinks),
        LdrListKind::LoadOrder,
        table);
    walk_ldr_list(
        process,
        snap.ldr_address + offsetof(PebLdrData64, InMemoryOrderModuleList),
        offsetof(LdrDataTableEntry64, InMemoryOrderLinks),
        LdrListKind::MemoryOrder,
        table);
    walk_ldr_list(
        process,
        snap.ldr_address + offsetof(PebLdrData64, InInitializationOrderModuleList),
        offsetof(LdrDataTableEntry64, InInitializationOrderLinks),
        LdrListKind::InitOrder,
        table);

    if (pid != 0) {
        walk_toolhelp_modules(pid, table);
    }

    snap.modules.reserve(table.size());
    for (auto& kv : table) {
        snap.modules.push_back(std::move(kv.second));
    }
    std::sort(snap.modules.begin(), snap.modules.end(), [](const auto& a, const auto& b) {
        return a.base < b.base;
    });

    walk_private_exec_regions(process, snap.private_executable_spans);
    snap.complete = !snap.modules.empty();
    return snap;
}

std::uintptr_t resolve_remote_export(
    HANDLE process,
    std::uintptr_t module_base,
    const std::string& export_name,
    const EnumerationSnapshot& enum_set,
    int forward_depth) noexcept {
    if (!process || module_base == 0 || export_name.empty()) {
        return 0;
    }

    IMAGE_DATA_DIRECTORY dir_entry{};
    IMAGE_EXPORT_DIRECTORY exp{};
    if (!read_remote_export_directory(process, module_base, dir_entry, exp)) {
        return 0;
    }
    if (exp.NumberOfNames == 0 || exp.AddressOfNames == 0 || exp.AddressOfNameOrdinals == 0 || exp.AddressOfFunctions == 0) {
        return 0;
    }

    std::vector<DWORD> name_rvas(exp.NumberOfNames);
    std::vector<WORD> ordinals(exp.NumberOfNames);
    if (!read_remote_bytes(process, module_base + exp.AddressOfNames, name_rvas.data(), name_rvas.size() * sizeof(DWORD))) {
        return 0;
    }
    if (!read_remote_bytes(process, module_base + exp.AddressOfNameOrdinals, ordinals.data(), ordinals.size() * sizeof(WORD))) {
        return 0;
    }

    for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
        char name_buf[256]{};
        SIZE_T got = 0;
        if (!ReadProcessMemory(
                process,
                reinterpret_cast<LPCVOID>(module_base + name_rvas[i]),
                name_buf,
                sizeof(name_buf) - 1,
                &got) || got == 0) {
            continue;
        }
        name_buf[sizeof(name_buf) - 1] = '\0';
        if (export_name == name_buf) {
            const WORD func_idx = ordinals[i];
            if (func_idx >= exp.NumberOfFunctions) {
                return 0;
            }
            DWORD fn_rva = 0;
            if (!read_remote_bytes(process, module_base + exp.AddressOfFunctions + (func_idx * sizeof(DWORD)), &fn_rva, sizeof(fn_rva))) {
                return 0;
            }
            if (fn_rva >= dir_entry.VirtualAddress && fn_rva < (dir_entry.VirtualAddress + dir_entry.Size)) {
                char fwd_buf[256]{};
                SIZE_T fwd_got = 0;
                if (!ReadProcessMemory(
                        process,
                        reinterpret_cast<LPCVOID>(module_base + fn_rva),
                        fwd_buf,
                        sizeof(fwd_buf) - 1,
                        &fwd_got) || fwd_got == 0) {
                    return 0;
                }
                fwd_buf[sizeof(fwd_buf) - 1] = '\0';
                return resolve_forwarded_export(process, fwd_buf, enum_set, forward_depth);
            }
            return module_base + fn_rva;
        }
    }
    return 0;
}

std::uintptr_t resolve_remote_export_ordinal(
    HANDLE process,
    std::uintptr_t module_base,
    std::uint16_t ordinal,
    const EnumerationSnapshot& enum_set,
    int forward_depth) noexcept {
    if (!process || module_base == 0) {
        return 0;
    }

    IMAGE_DATA_DIRECTORY dir_entry{};
    IMAGE_EXPORT_DIRECTORY exp{};
    if (!read_remote_export_directory(process, module_base, dir_entry, exp)) {
        return 0;
    }

    if (ordinal < exp.Base) {
        return 0;
    }
    const DWORD idx = static_cast<DWORD>(ordinal - exp.Base);
    if (idx >= exp.NumberOfFunctions || exp.AddressOfFunctions == 0) {
        return 0;
    }

    DWORD fn_rva = 0;
    if (!read_remote_bytes(process, module_base + exp.AddressOfFunctions + (idx * sizeof(DWORD)), &fn_rva, sizeof(fn_rva))) {
        return 0;
    }
    if (fn_rva == 0) {
        return 0;
    }
    if (fn_rva >= dir_entry.VirtualAddress && fn_rva < (dir_entry.VirtualAddress + dir_entry.Size)) {
        char fwd_buf[256]{};
        SIZE_T fwd_got = 0;
        if (!ReadProcessMemory(
                process,
                reinterpret_cast<LPCVOID>(module_base + fn_rva),
                fwd_buf,
                sizeof(fwd_buf) - 1,
                &fwd_got) || fwd_got == 0) {
            return 0;
        }
        fwd_buf[sizeof(fwd_buf) - 1] = '\0';
        return resolve_forwarded_export(process, fwd_buf, enum_set, forward_depth);
    }
    return module_base + fn_rva;
}

} // namespace cs2::stage1
