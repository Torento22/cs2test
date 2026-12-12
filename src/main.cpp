// src/main.cpp
// C++20 / src/main.cpp / Win32 usermode / x64 / Windows 10-11 / CS2 Stage 1

#include "enumeration_set.hpp"
#include "pe_image.hpp"
#include "placement_loader.hpp"
#include "raii_handle.hpp"

#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <string>

namespace {

using namespace cs2::stage1;

void print_usage() {
    std::printf(
        "cs2_stage1_loader [--process cs2.exe | --pid <pid>] [--module <path>] "
        "[--dump-enum] [--header-policy zero|strip|retain] [--hold-ms <ms>]\n");
}

std::wstring default_module_path() {
    wchar_t exe_path[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return L"cs2_stage1_mod.dll";
    }
    std::wstring dir(exe_path, len);
    const std::size_t slash = dir.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return L"cs2_stage1_mod.dll";
    }
    return dir.substr(0, slash + 1) + L"cs2_stage1_mod.dll";
}

void dump_enumeration_summary(const EnumerationSnapshot& snap) {
    std::printf(
        "[enum] pid=%lu peb=0x%llx ldr=0x%llx modules=%zu private_exec=%zu\n",
        static_cast<unsigned long>(snap.pid),
        static_cast<unsigned long long>(snap.peb_address),
        static_cast<unsigned long long>(snap.ldr_address),
        snap.modules.size(),
        snap.private_executable_spans.size());

    for (const wchar_t* key : {L"cs2.exe", L"client.dll", L"engine2.dll", L"schemasystem.dll", L"tier0.dll", L"ntdll.dll"}) {
        if (const auto* mod = snap.find_module(key)) {
            std::printf(
                "  %-16ls base=0x%016llx size=0x%08x lists=[L:%d M:%d I:%d T:%d]\n",
                mod->name.c_str(),
                static_cast<unsigned long long>(mod->base),
                mod->size,
                mod->in_load_order ? 1 : 0,
                mod->in_memory_order ? 1 : 0,
                mod->in_init_order ? 1 : 0,
                mod->in_toolhelp ? 1 : 0);
        }
    }
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring target_process = L"cs2.exe";
    DWORD target_pid = 0;
    std::wstring module_path = default_module_path();
    bool dump_enum_only = false;
    PeHeaderPolicy header_policy = PeHeaderPolicy::ZeroAfterInit;
    DWORD hold_ms = 2000;

    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        if (arg == L"--process" && i + 1 < argc) {
            target_process = argv[++i];
        } else if (arg == L"--pid" && i + 1 < argc) {
            target_pid = static_cast<DWORD>(std::wcstoul(argv[++i], nullptr, 10));
        } else if (arg == L"--module" && i + 1 < argc) {
            module_path = argv[++i];
        } else if (arg == L"--dump-enum") {
            dump_enum_only = true;
        } else if (arg == L"--header-policy" && i + 1 < argc) {
            const std::wstring pol = argv[++i];
            if (pol == L"zero") {
                header_policy = PeHeaderPolicy::ZeroAfterInit;
            } else if (pol == L"strip") {
                header_policy = PeHeaderPolicy::StripDosAndNtSignatures;
            } else if (pol == L"retain") {
                header_policy = PeHeaderPolicy::RetainReadOnly;
            } else {
                print_usage();
                return 2;
            }
        } else if (arg == L"--hold-ms" && i + 1 < argc) {
            hold_ms = static_cast<DWORD>(std::wcstoul(argv[++i], nullptr, 10));
        } else if (arg == L"--help" || arg == L"-h") {
            print_usage();
            return 0;
        } else {
            print_usage();
            return 2;
        }
    }

    if (target_pid == 0) {
        const ProcessLocatorResult loc = locate_process_by_name(target_process);
        if (!loc.found) {
            std::printf("Subject process '%ls' not found (err=%lu)\n",
                target_process.c_str(),
                static_cast<unsigned long>(loc.last_error));
            return 1;
        }
        target_pid = loc.pid;
    }

    if (dump_enum_only) {
        ScopedHandle h(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, target_pid));
        if (!h.valid()) {
            std::printf("OpenProcess failed for pid=%lu (err=%lu)\n",
                static_cast<unsigned long>(target_pid),
                static_cast<unsigned long>(GetLastError()));
            return 1;
        }
        const EnumerationSnapshot snap = read_enumeration_set(h.get(), target_pid);
        dump_enumeration_summary(snap);
        return snap.complete ? 0 : 1;
    }

    PlacementSession session;
    PlacementSummary summary{};
    std::string err;
    if (!session.place_into_process(target_pid, module_path, header_policy, summary, err)) {
        std::printf("[error] placement failed: %s\n", err.c_str());
        return 1;
    }

    dump_enumeration_summary(session.initial_enum_set());
    std::printf(
        "[placed] pid=%lu image=0x%016llx size=0x%zx outside_enum=%d headers_scrubbed=%d pdata=%d status=%u\n",
        static_cast<unsigned long>(summary.pid),
        static_cast<unsigned long long>(summary.image_base),
        summary.image_size,
        summary.outside_enumeration_set ? 1 : 0,
        summary.headers_scrubbed ? 1 : 0,
        summary.pdata_registered ? 1 : 0,
        summary.module_status);

    if (hold_ms > 0) {
        Sleep(hold_ms);
    }

    if (!session.unload_and_release(err)) {
        std::printf("[error] unload failed: %s\n", err.c_str());
        return 1;
    }

    std::printf("[unloaded] all remote allocations scrubbed/freed and handles closed\n");
    return 0;
}
