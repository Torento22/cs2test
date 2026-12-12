// src/module_entry.cpp
// C++20 / src/module_entry.cpp / Win32 usermode / x64 / Windows 10-11 / CS2 Stage 1

#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <cwchar>

namespace {

struct alignas(16) Stage1ResidentConfig {
    std::uint32_t magic;
    std::uint32_t version;
    std::uintptr_t image_base;
    std::uint32_t image_size;
    std::uint32_t header_size;
    std::uintptr_t stop_event_handle;
    std::uintptr_t ready_event_handle;
    std::uint32_t heartbeat_ms;
    std::uint32_t reserved;
};

#pragma pack(push, 8)
struct LocalLdrEntry64 {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    std::uintptr_t DllBase;
    std::uintptr_t EntryPoint;
    ULONG SizeOfImage;
    ULONG Pad0;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
};
#pragma pack(pop)

using CreateInterfaceFn = void* (*)(const char* name, int* return_code);

struct ResidentState {
    HANDLE worker_thread = nullptr;
    HANDLE stop_event = nullptr;
    HANDLE ready_event = nullptr;
    std::uintptr_t image_base = 0;
    std::uint32_t image_size = 0;
    std::uint32_t heartbeat_ms = 50;
    std::uintptr_t client_base = 0;
    std::uintptr_t engine2_base = 0;
    std::uintptr_t schemasystem_base = 0;
    CreateInterfaceFn client_create_interface = nullptr;
    CreateInterfaceFn engine2_create_interface = nullptr;
    CreateInterfaceFn schema_create_interface = nullptr;
    volatile LONG running = 0;
    volatile LONG tick_count = 0;
    bool outside_ldr_set = false;
};

ResidentState g_state{};

bool wide_equals_ci(const wchar_t* a, std::size_t a_chars, const wchar_t* b) noexcept {
    if (!a || !b) {
        return false;
    }
    std::size_t i = 0;
    for (; i < a_chars && b[i] != L'\0'; ++i) {
        wchar_t ca = a[i];
        wchar_t cb = b[i];
        if (ca >= L'A' && ca <= L'Z') {
            ca = static_cast<wchar_t>(ca + (L'a' - L'A'));
        }
        if (cb >= L'A' && cb <= L'Z') {
            cb = static_cast<wchar_t>(cb + (L'a' - L'A'));
        }
        if (ca != cb) {
            return false;
        }
    }
    return i == a_chars && b[i] == L'\0';
}

bool ascii_equals(const char* a, const char* b) noexcept {
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

std::uintptr_t find_local_export(std::uintptr_t module_base, const char* symbol) noexcept {
    if (module_base == 0 || !symbol) {
        return 0;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module_base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return 0;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(module_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return 0;
    }
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return 0;
    }
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(module_base + dir.VirtualAddress);
    const auto* names = reinterpret_cast<const DWORD*>(module_base + exp->AddressOfNames);
    const auto* ords = reinterpret_cast<const WORD*>(module_base + exp->AddressOfNameOrdinals);
    const auto* funcs = reinterpret_cast<const DWORD*>(module_base + exp->AddressOfFunctions);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* name = reinterpret_cast<const char*>(module_base + names[i]);
        if (ascii_equals(name, symbol)) {
            const WORD idx = ords[i];
            if (idx < exp->NumberOfFunctions) {
                return module_base + funcs[idx];
            }
            return 0;
        }
    }
    return 0;
}

void scan_own_peb_enumeration_set() noexcept {
    const auto* peb = reinterpret_cast<const PEB*>(__readgsqword(0x60));
    if (!peb || !peb->Ldr) {
        return;
    }

    const LIST_ENTRY* head = &peb->Ldr->InMemoryOrderModuleList;
    const LIST_ENTRY* curr = head->Flink;
    bool self_found = false;

    for (std::size_t guard = 0; guard < 2048 && curr != nullptr && curr != head; ++guard) {
        const auto* entry = CONTAINING_RECORD(curr, LocalLdrEntry64, InMemoryOrderLinks);
        if (entry->DllBase != 0 && entry->SizeOfImage != 0) {
            if (g_state.image_base != 0) {
                const std::uintptr_t end_self = g_state.image_base + g_state.image_size;
                const std::uintptr_t end_mod = entry->DllBase + entry->SizeOfImage;
                if (g_state.image_base < end_mod && end_self > entry->DllBase) {
                    self_found = true;
                }
            }

            if (entry->BaseDllName.Buffer != nullptr && entry->BaseDllName.Length > 0) {
                const std::size_t chars = entry->BaseDllName.Length / sizeof(wchar_t);
                if (wide_equals_ci(entry->BaseDllName.Buffer, chars, L"client.dll")) {
                    g_state.client_base = entry->DllBase;
                } else if (wide_equals_ci(entry->BaseDllName.Buffer, chars, L"engine2.dll")) {
                    g_state.engine2_base = entry->DllBase;
                } else if (wide_equals_ci(entry->BaseDllName.Buffer, chars, L"schemasystem.dll")) {
                    g_state.schemasystem_base = entry->DllBase;
                }
            }
        }
        curr = curr->Flink;
    }

    g_state.outside_ldr_set = !self_found;
    g_state.client_create_interface = reinterpret_cast<CreateInterfaceFn>(
        find_local_export(g_state.client_base, "CreateInterface"));
    g_state.engine2_create_interface = reinterpret_cast<CreateInterfaceFn>(
        find_local_export(g_state.engine2_base, "CreateInterface"));
    g_state.schema_create_interface = reinterpret_cast<CreateInterfaceFn>(
        find_local_export(g_state.schemasystem_base, "CreateInterface"));
}

DWORD WINAPI stage1_worker_proc(LPVOID) noexcept {
    scan_own_peb_enumeration_set();

    if (g_state.ready_event != nullptr) {
        SetEvent(g_state.ready_event);
    }

    while (InterlockedCompareExchange(&g_state.running, 1, 1) == 1) {
        if (g_state.stop_event != nullptr) {
            const DWORD rc = WaitForSingleObject(g_state.stop_event, g_state.heartbeat_ms);
            if (rc == WAIT_OBJECT_0) {
                break;
            }
        } else {
            Sleep(g_state.heartbeat_ms);
        }
        InterlockedIncrement(&g_state.tick_count);
    }

    return 0;
}

} // namespace

extern "C" __declspec(dllexport) std::uint32_t __cdecl Stage1Entry(const Stage1ResidentConfig* cfg) noexcept {
    if (!cfg || cfg->magic != 0x43533231u || cfg->version != 1) {
        return 0xE0000001u;
    }
    if (InterlockedCompareExchange(&g_state.running, 1, 0) != 0) {
        return 0xE0000002u;
    }

    g_state.image_base = cfg->image_base;
    g_state.image_size = cfg->image_size;
    g_state.stop_event = reinterpret_cast<HANDLE>(cfg->stop_event_handle);
    g_state.ready_event = reinterpret_cast<HANDLE>(cfg->ready_event_handle);
    g_state.heartbeat_ms = cfg->heartbeat_ms ? cfg->heartbeat_ms : 50;
    g_state.tick_count = 0;

    g_state.worker_thread = CreateThread(nullptr, 0, stage1_worker_proc, nullptr, 0, nullptr);
    if (g_state.worker_thread == nullptr) {
        InterlockedExchange(&g_state.running, 0);
        return 0xE0000003u;
    }
    return 1;
}

extern "C" __declspec(dllexport) std::uint32_t __cdecl Stage1Cleanup(const Stage1ResidentConfig*) noexcept {
    InterlockedExchange(&g_state.running, 0);
    if (g_state.stop_event != nullptr) {
        SetEvent(g_state.stop_event);
    }
    if (g_state.worker_thread != nullptr) {
        WaitForSingleObject(g_state.worker_thread, 5000);
        CloseHandle(g_state.worker_thread);
        g_state.worker_thread = nullptr;
    }
    if (g_state.ready_event != nullptr) {
        CloseHandle(g_state.ready_event);
        g_state.ready_event = nullptr;
    }
    if (g_state.stop_event != nullptr) {
        CloseHandle(g_state.stop_event);
        g_state.stop_event = nullptr;
    }

    g_state.client_create_interface = nullptr;
    g_state.engine2_create_interface = nullptr;
    g_state.schema_create_interface = nullptr;
    g_state.client_base = 0;
    g_state.engine2_base = 0;
    g_state.schemasystem_base = 0;
    return 1;
}

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_DETACH) {
        (void)Stage1Cleanup(nullptr);
    }
    return TRUE;
}
