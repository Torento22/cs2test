// src/placement_loader.cpp
// C++20 / src/placement_loader.cpp / Win32 usermode / x64 / Windows 10-11 / CS2 Stage 1

#include "placement_loader.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace cs2::stage1 {

namespace {

// Minimal position-independent x64 bootstrap stub:
// RCX = RemoteBootstrapContext*
//
// Phase 1 (init):
//   - If rtl_add_function_table != 0 && exception_entry_count != 0:
//       RtlAddFunctionTable(exception_table_va, exception_entry_count, image_base)
//   - For i in [0, tls_count):
//       tls_callbacks[i](image_base, DLL_PROCESS_ATTACH, nullptr)
//   - Call entry_fn(config_ptr) -> store DWORD return in ctx->status
//
// Phase 2 (cleanup):
//   - If cleanup_fn != 0:
//       cleanup_fn(config_ptr)
//   - If rtl_delete_function_table != 0 && exception_entry_count != 0:
//       RtlDeleteFunctionTable(exception_table_va)
//
// Layout of RemoteBootstrapContext offsets (verified via static_assert below):
//   +0x00 image_base
//   +0x08 entry_fn
//   +0x10 cleanup_fn
//   +0x18 config_ptr
//   +0x20 exception_table_va
//   +0x28 exception_entry_count (u32)
//   +0x2C tls_count (u32)
//   +0x30 tls_callbacks[8] (8 * 8 = 64 bytes)
//   +0x70 rtl_add_function_table
//   +0x78 rtl_delete_function_table
//   +0x80 phase (u32)
//   +0x84 status (u32)
static_assert(offsetof(RemoteBootstrapContext, image_base) == 0x00);
static_assert(offsetof(RemoteBootstrapContext, entry_fn) == 0x08);
static_assert(offsetof(RemoteBootstrapContext, cleanup_fn) == 0x10);
static_assert(offsetof(RemoteBootstrapContext, config_ptr) == 0x18);
static_assert(offsetof(RemoteBootstrapContext, exception_table_va) == 0x20);
static_assert(offsetof(RemoteBootstrapContext, exception_entry_count) == 0x28);
static_assert(offsetof(RemoteBootstrapContext, tls_count) == 0x2C);
static_assert(offsetof(RemoteBootstrapContext, tls_callbacks) == 0x30);
static_assert(offsetof(RemoteBootstrapContext, rtl_add_function_table) == 0x70);
static_assert(offsetof(RemoteBootstrapContext, rtl_delete_function_table) == 0x78);
static_assert(offsetof(RemoteBootstrapContext, phase) == 0x80);
static_assert(offsetof(RemoteBootstrapContext, status) == 0x84);

// Hand-assembled x64 PIC matching the exact RemoteBootstrapContext offsets above.
constexpr std::uint8_t kBootstrapStubX64[] = {
    // prologue: push rbx; push rsi; push rdi; sub rsp, 0x28
    0x53,                               // push rbx
    0x56,                               // push rsi
    0x57,                               // push rdi
    0x48, 0x83, 0xEC, 0x28,             // sub rsp, 0x28
    0x48, 0x89, 0xCB,                   // mov rbx, rcx (ctx)
    // cmp dword ptr [rbx+0x80], 1
    0x83, 0xBB, 0x80, 0x00, 0x00, 0x00, 0x01,
    0x75, 0x5C,                         // jne phase_cleanup (+0x5C)

    // --- phase 1: init ---
    // check exception_entry_count != 0 && rtl_add_function_table != 0
    0x8B, 0x53, 0x28,                   // mov edx, dword ptr [rbx+0x28]
    0x85, 0xD2,                         // test edx, edx
    0x74, 0x14,                         // jz skip_pdata
    0x48, 0x8B, 0x43, 0x70,             // mov rax, qword ptr [rbx+0x70]
    0x48, 0x85, 0xC0,                   // test rax, rax
    0x74, 0x0B,                         // jz skip_pdata
    0x48, 0x8B, 0x4B, 0x20,             // mov rcx, qword ptr [rbx+0x20]
    0x4C, 0x8B, 0x03,                   // mov r8, qword ptr [rbx+0x00]
    0xFF, 0xD0,                         // call rax
    // skip_pdata:
    // tls loop: esi = 0; edi = [rbx+0x2C]
    0x31, 0xF6,                         // xor esi, esi
    0x8B, 0x7B, 0x2C,                   // mov edi, dword ptr [rbx+0x2C]
    // tls_loop_cmp:
    0x39, 0xFE,                         // cmp esi, edi
    0x73, 0x1E,                         // jae tls_done
    0x48, 0x63, 0xC6,                   // movsxd rax, esi
    0x48, 0x8B, 0x44, 0xC3, 0x30,       // mov rax, qword ptr [rbx+rax*8+0x30]
    0x48, 0x85, 0xC0,                   // test rax, rax
    0x74, 0x10,                         // jz tls_next
    0x48, 0x8B, 0x0B,                   // mov rcx, qword ptr [rbx+0x00]
    0xBA, 0x01, 0x00, 0x00, 0x00,       // mov edx, 1 (DLL_PROCESS_ATTACH)
    0x45, 0x31, 0xC0,                   // xor r8d, r8d
    0xFF, 0xD0,                         // call rax
    // tls_next:
    0xFF, 0xC6,                         // inc esi
    0xEB, 0xDE,                         // jmp tls_loop_cmp
    // tls_done:
    // call entry_fn(config_ptr)
    0x48, 0x8B, 0x43, 0x08,             // mov rax, qword ptr [rbx+0x08]
    0x48, 0x85, 0xC0,                   // test rax, rax
    0x74, 0x0C,                         // jz epilogue
    0x48, 0x8B, 0x4B, 0x18,             // mov rcx, qword ptr [rbx+0x18]
    0xFF, 0xD0,                         // call rax
    0x89, 0x83, 0x84, 0x00, 0x00, 0x00, // mov dword ptr [rbx+0x84], eax
    0xEB, 0x2A,                         // jmp epilogue

    // --- phase_cleanup ---
    0x83, 0xBB, 0x80, 0x00, 0x00, 0x00, 0x02, // cmp dword ptr [rbx+0x80], 2
    0x75, 0x21,                         // jne epilogue
    0x48, 0x8B, 0x43, 0x10,             // mov rax, qword ptr [rbx+0x10] (cleanup_fn)
    0x48, 0x85, 0xC0,                   // test rax, rax
    0x74, 0x0C,                         // jz cleanup_pdata
    0x48, 0x8B, 0x4B, 0x18,             // mov rcx, qword ptr [rbx+0x18]
    0xFF, 0xD0,                         // call rax
    0x89, 0x83, 0x84, 0x00, 0x00, 0x00, // mov dword ptr [rbx+0x84], eax
    // cleanup_pdata:
    0x8B, 0x53, 0x28,                   // mov edx, dword ptr [rbx+0x28]
    0x85, 0xD2,                         // test edx, edx
    0x74, 0x0E,                         // jz epilogue
    0x48, 0x8B, 0x43, 0x78,             // mov rax, qword ptr [rbx+0x78]
    0x48, 0x85, 0xC0,                   // test rax, rax
    0x74, 0x05,                         // jz epilogue
    0x48, 0x8B, 0x4B, 0x20,             // mov rcx, qword ptr [rbx+0x20]
    0xFF, 0xD0,                         // call rax

    // --- epilogue ---
    0x31, 0xC0,                         // xor eax, eax
    0x48, 0x83, 0xC4, 0x28,             // add rsp, 0x28
    0x5F,                               // pop rdi
    0x5E,                               // pop rsi
    0x5B,                               // pop rbx
    0xC3                                // ret
};

bool write_remote_exact(HANDLE process, std::uintptr_t address, const void* data, std::size_t size) noexcept {
    SIZE_T written = 0;
    return WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), data, size, &written) != FALSE
        && written == size;
}

bool read_remote_exact(HANDLE process, std::uintptr_t address, void* data, std::size_t size) noexcept {
    SIZE_T read_bytes = 0;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), data, size, &read_bytes) != FALSE
        && read_bytes == size;
}

} // namespace

PlacementSession::~PlacementSession() noexcept {
    std::string ignored;
    (void)unload_and_release(ignored);
}

bool PlacementSession::open_target_process(DWORD pid, std::string& error_out) {
    // Minimal handle rights required for enumeration read, allocation, section write, and init thread.
    constexpr DWORD kMinimalMask =
        PROCESS_VM_OPERATION |
        PROCESS_VM_READ |
        PROCESS_VM_WRITE |
        PROCESS_QUERY_INFORMATION |
        PROCESS_CREATE_THREAD |
        PROCESS_DUP_HANDLE;

    ScopedHandle h(OpenProcess(kMinimalMask, FALSE, pid));
    if (!h.valid()) {
        error_out = "OpenProcess failed for pid " + std::to_string(pid)
            + " (err=" + std::to_string(GetLastError()) + ")";
        return false;
    }

    BOOL target_wow64 = FALSE;
    if (!IsWow64Process(h.get(), &target_wow64) || target_wow64 != FALSE) {
        error_out = "Subject process bitness mismatch (x64 required)";
        return false;
    }

    process_ = std::move(h);
    return true;
}

bool PlacementSession::build_and_write_bootstrap(std::string& error_out) {
    const LPVOID ctx_mem = VirtualAllocEx(
        process_.get(),
        nullptr,
        sizeof(RemoteBootstrapContext),
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE);
    if (!ctx_mem) {
        error_out = "VirtualAllocEx failed for bootstrap context";
        return false;
    }
    remote_bootstrap_ctx_ = ScopedRemoteAlloc(
        process_.get(),
        reinterpret_cast<std::uintptr_t>(ctx_mem),
        sizeof(RemoteBootstrapContext));

    const LPVOID code_mem = VirtualAllocEx(
        process_.get(),
        nullptr,
        sizeof(kBootstrapStubX64),
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE);
    if (!code_mem) {
        error_out = "VirtualAllocEx failed for bootstrap stub";
        return false;
    }
    remote_bootstrap_code_ = ScopedRemoteAlloc(
        process_.get(),
        reinterpret_cast<std::uintptr_t>(code_mem),
        sizeof(kBootstrapStubX64));

    if (!write_remote_exact(process_.get(), remote_bootstrap_ctx_.base(), &host_ctx_, sizeof(host_ctx_))) {
        error_out = "WriteProcessMemory failed writing bootstrap context";
        return false;
    }

    if (!write_remote_exact(process_.get(), remote_bootstrap_code_.base(), kBootstrapStubX64, sizeof(kBootstrapStubX64))) {
        error_out = "WriteProcessMemory failed writing bootstrap stub";
        return false;
    }

    DWORD old_prot = 0;
    if (!VirtualProtectEx(
            process_.get(),
            reinterpret_cast<LPVOID>(remote_bootstrap_code_.base()),
            sizeof(kBootstrapStubX64),
            PAGE_EXECUTE_READ,
            &old_prot)) {
        error_out = "VirtualProtectEx failed arming bootstrap stub";
        return false;
    }
    FlushInstructionCache(
        process_.get(),
        reinterpret_cast<LPCVOID>(remote_bootstrap_code_.base()),
        sizeof(kBootstrapStubX64));
    return true;
}

bool PlacementSession::execute_bootstrap_phase(std::uint32_t phase, DWORD timeout_ms, std::string& error_out) {
    host_ctx_.phase = phase;
    host_ctx_.status = 0;
    if (!write_remote_exact(process_.get(), remote_bootstrap_ctx_.base(), &host_ctx_, sizeof(host_ctx_))) {
        error_out = "WriteProcessMemory failed updating bootstrap phase";
        return false;
    }

    ScopedHandle remote_thread(CreateRemoteThread(
        process_.get(),
        nullptr,
        0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_bootstrap_code_.base()),
        reinterpret_cast<LPVOID>(remote_bootstrap_ctx_.base()),
        0,
        nullptr));
    if (!remote_thread.valid()) {
        error_out = "CreateRemoteThread failed for bootstrap phase " + std::to_string(phase)
            + " (err=" + std::to_string(GetLastError()) + ")";
        return false;
    }

    const DWORD wait_rc = WaitForSingleObject(remote_thread.get(), timeout_ms);
    if (wait_rc != WAIT_OBJECT_0) {
        error_out = "Bootstrap remote thread wait failed (rc=" + std::to_string(wait_rc) + ")";
        return false;
    }

    if (!read_remote_exact(process_.get(), remote_bootstrap_ctx_.base(), &host_ctx_, sizeof(host_ctx_))) {
        error_out = "ReadProcessMemory failed reading bootstrap status";
        return false;
    }

    return true;
}

bool PlacementSession::apply_section_protections(const PeImage64& pe, std::string& error_out) {
    for (const auto& sec : pe.sections()) {
        if (sec.virtual_size == 0) {
            continue;
        }
        DWORD old_prot = 0;
        const std::uintptr_t sec_va = remote_image_.base() + sec.virtual_address;
        if (!VirtualProtectEx(
                process_.get(),
                reinterpret_cast<LPVOID>(sec_va),
                sec.virtual_size,
                sec.final_protect,
                &old_prot)) {
            error_out = std::string("VirtualProtectEx failed on section ") + sec.name;
            return false;
        }
        if ((sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            FlushInstructionCache(process_.get(), reinterpret_cast<LPCVOID>(sec_va), sec.virtual_size);
        }
    }
    return true;
}

bool PlacementSession::scrub_remote_headers(
    const PeImage64& pe,
    PeHeaderPolicy policy,
    std::string& error_out) {
    const auto& meta = pe.metadata();
    if (policy == PeHeaderPolicy::RetainReadOnly || meta.size_of_headers == 0) {
        DWORD old_prot = 0;
        VirtualProtectEx(
            process_.get(),
            reinterpret_cast<LPVOID>(remote_image_.base()),
            meta.size_of_headers,
            PAGE_READONLY,
            &old_prot);
        return true;
    }

    std::vector<std::uint8_t> scrubbed(meta.size_of_headers, 0);
    if (!read_remote_exact(process_.get(), remote_image_.base(), scrubbed.data(), scrubbed.size())) {
        error_out = "ReadProcessMemory failed reading remote PE header span";
        return false;
    }

    PeImage64::sanitize_header_bytes(scrubbed, meta, policy);

    ScopedRemoteProtection prot(
        process_.get(),
        remote_image_.base(),
        scrubbed.size(),
        PAGE_READWRITE);
    if (!prot.active()) {
        error_out = "VirtualProtectEx failed lifting header protection";
        return false;
    }

    if (!write_remote_exact(process_.get(), remote_image_.base(), scrubbed.data(), scrubbed.size())) {
        error_out = "WriteProcessMemory failed writing sanitized PE headers";
        return false;
    }

    // Lock sanitized header page down to PAGE_NOACCESS / PAGE_READONLY outside module list.
    prot.dismiss();
    DWORD unused = 0;
    VirtualProtectEx(
        process_.get(),
        reinterpret_cast<LPVOID>(remote_image_.base()),
        scrubbed.size(),
        PAGE_READONLY,
        &unused);
    return true;
}

bool PlacementSession::place_into_process(
    DWORD pid,
    const std::wstring& module_path,
    PeHeaderPolicy header_policy,
    PlacementSummary& summary_out,
    std::string& error_out) {
    std::string cleanup_err;
    (void)unload_and_release(cleanup_err);
    summary_out = {};

    PeImage64 pe;
    if (!pe.load_from_file(module_path, error_out)) {
        return false;
    }
    pe_meta_ = pe.metadata();

    if (!open_target_process(pid, error_out)) {
        return false;
    }

    enum_set_ = read_enumeration_set(process_.get(), pid);
    if (!enum_set_.complete) {
        error_out = "Failed reading subject PEB->Ldr enumeration set (err="
            + std::to_string(enum_set_.last_error) + ")";
        (void)unload_and_release(cleanup_err);
        return false;
    }

    const std::uint32_t entry_rva = pe.find_export_rva("Stage1Entry");
    const std::uint32_t cleanup_rva = pe.find_export_rva("Stage1Cleanup");
    if (entry_rva == 0 || cleanup_rva == 0) {
        error_out = "Stage1 module missing required Stage1Entry/Stage1Cleanup exports";
        (void)unload_and_release(cleanup_err);
        return false;
    }

    const LPVOID image_mem = VirtualAllocEx(
        process_.get(),
        nullptr,
        pe_meta_.size_of_image,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE);
    if (!image_mem) {
        error_out = "VirtualAllocEx failed for image span";
        (void)unload_and_release(cleanup_err);
        return false;
    }
    remote_image_ = ScopedRemoteAlloc(
        process_.get(),
        reinterpret_cast<std::uintptr_t>(image_mem),
        pe_meta_.size_of_image);

    std::vector<std::uint8_t> mapped;
    std::vector<std::uint32_t> tls_rvas;
    if (!pe.build_mapped_image(process_.get(), remote_image_.base(), enum_set_, mapped, tls_rvas, error_out)) {
        (void)unload_and_release(cleanup_err);
        return false;
    }

    if (!write_remote_exact(process_.get(), remote_image_.base(), mapped.data(), mapped.size())) {
        error_out = "WriteProcessMemory failed writing mapped sections";
        (void)unload_and_release(cleanup_err);
        return false;
    }

    if (!apply_section_protections(pe, error_out)) {
        (void)unload_and_release(cleanup_err);
        return false;
    }

    // Create paired shutdown/ready synchronization events and duplicate minimal rights into subject process.
    local_stop_event_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    local_ready_event_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!local_stop_event_.valid() || !local_ready_event_.valid()) {
        error_out = "CreateEventW failed for stage1 control events";
        (void)unload_and_release(cleanup_err);
        return false;
    }

    HANDLE remote_stop_raw = nullptr;
    HANDLE remote_ready_raw = nullptr;
    if (!DuplicateHandle(
            GetCurrentProcess(),
            local_stop_event_.get(),
            process_.get(),
            &remote_stop_raw,
            SYNCHRONIZE,
            FALSE,
            0)
        || !DuplicateHandle(
            GetCurrentProcess(),
            local_ready_event_.get(),
            process_.get(),
            &remote_ready_raw,
            EVENT_MODIFY_STATE | SYNCHRONIZE,
            FALSE,
            0)) {
        error_out = "DuplicateHandle failed duplicating stage1 events into subject process";
        (void)unload_and_release(cleanup_err);
        return false;
    }
    remote_stop_event_.reset(remote_stop_raw);
    remote_ready_event_.reset(remote_ready_raw);

    const LPVOID cfg_mem = VirtualAllocEx(
        process_.get(),
        nullptr,
        sizeof(Stage1ResidentConfig),
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE);
    if (!cfg_mem) {
        error_out = "VirtualAllocEx failed for Stage1ResidentConfig";
        (void)unload_and_release(cleanup_err);
        return false;
    }
    remote_config_ = ScopedRemoteAlloc(
        process_.get(),
        reinterpret_cast<std::uintptr_t>(cfg_mem),
        sizeof(Stage1ResidentConfig));

    Stage1ResidentConfig cfg{};
    cfg.image_base = remote_image_.base();
    cfg.image_size = pe_meta_.size_of_image;
    cfg.header_size = pe_meta_.size_of_headers;
    cfg.stop_event_handle = reinterpret_cast<std::uintptr_t>(remote_stop_event_.get());
    cfg.ready_event_handle = reinterpret_cast<std::uintptr_t>(remote_ready_event_.get());
    cfg.heartbeat_ms = 50;

    if (!write_remote_exact(process_.get(), remote_config_.base(), &cfg, sizeof(cfg))) {
        error_out = "WriteProcessMemory failed writing Stage1ResidentConfig";
        (void)unload_and_release(cleanup_err);
        return false;
    }

    host_ctx_ = {};
    host_ctx_.image_base = remote_image_.base();
    host_ctx_.entry_fn = remote_image_.base() + entry_rva;
    host_ctx_.cleanup_fn = remote_image_.base() + cleanup_rva;
    host_ctx_.config_ptr = remote_config_.base();

    if (pe_meta_.exception_dir_rva != 0 && pe_meta_.exception_dir_size >= sizeof(RUNTIME_FUNCTION)) {
        host_ctx_.exception_table_va = remote_image_.base() + pe_meta_.exception_dir_rva;
        host_ctx_.exception_entry_count = static_cast<std::uint32_t>(
            pe_meta_.exception_dir_size / sizeof(RUNTIME_FUNCTION));
        if (const auto* ntdll = enum_set_.find_module(L"ntdll.dll")) {
            host_ctx_.rtl_add_function_table = resolve_remote_export(
                process_.get(), ntdll->base, "RtlAddFunctionTable", enum_set_);
            host_ctx_.rtl_delete_function_table = resolve_remote_export(
                process_.get(), ntdll->base, "RtlDeleteFunctionTable", enum_set_);
        }
    }

    const std::size_t tls_count = std::min<std::size_t>(tls_rvas.size(), 8);
    host_ctx_.tls_count = static_cast<std::uint32_t>(tls_count);
    for (std::size_t i = 0; i < tls_count; ++i) {
        host_ctx_.tls_callbacks[i] = remote_image_.base() + tls_rvas[i];
    }

    if (!build_and_write_bootstrap(error_out)) {
        (void)unload_and_release(cleanup_err);
        return false;
    }

    if (!execute_bootstrap_phase(1, 10000, error_out)) {
        (void)unload_and_release(cleanup_err);
        return false;
    }

    if (host_ctx_.status != 1) {
        error_out = "Resident Stage1Entry returned failure status=" + std::to_string(host_ctx_.status);
        (void)unload_and_release(cleanup_err);
        return false;
    }

    // Confirm resident worker reached ready state before scrubbing headers.
    const DWORD ready_rc = WaitForSingleObject(local_ready_event_.get(), 5000);
    if (ready_rc != WAIT_OBJECT_0) {
        error_out = "Resident Stage1 worker ready event timed out";
        (void)unload_and_release(cleanup_err);
        return false;
    }

    if (!scrub_remote_headers(pe, header_policy, error_out)) {
        (void)unload_and_release(cleanup_err);
        return false;
    }

    active_ = true;

    bool outside = false;
    std::string verify_err;
    (void)verify_outside_enumeration_set(outside, verify_err);

    summary_out.pid = pid;
    summary_out.image_base = remote_image_.base();
    summary_out.image_size = remote_image_.size();
    summary_out.bootstrap_base = remote_bootstrap_code_.base();
    summary_out.config_base = remote_config_.base();
    summary_out.outside_enumeration_set = outside;
    summary_out.headers_scrubbed = (header_policy != PeHeaderPolicy::RetainReadOnly);
    summary_out.pdata_registered = (host_ctx_.rtl_add_function_table != 0 && host_ctx_.exception_entry_count != 0);
    summary_out.module_status = host_ctx_.status;
    return true;
}

bool PlacementSession::verify_outside_enumeration_set(bool& is_outside_out, std::string& error_out) const {
    is_outside_out = false;
    if (!process_.valid() || !remote_image_.valid()) {
        error_out = "PlacementSession not active";
        return false;
    }
    const EnumerationSnapshot fresh = read_enumeration_set(process_.get(), enum_set_.pid);
    if (!fresh.complete) {
        error_out = "Failed refreshing PEB->Ldr enumeration set";
        return false;
    }
    is_outside_out = !fresh.contains_address(remote_image_.base(), remote_image_.size());
    return true;
}

bool PlacementSession::unload_and_release(std::string& error_out) noexcept {
    bool ok = true;

    // Reverse path runs in strict reverse acquisition order:
    // 1. Signal resident worker stop event.
    if (local_stop_event_.valid()) {
        SetEvent(local_stop_event_.get());
    }

    // 2. Run remote cleanup phase (waits on worker exit, closes remote handles, deregisters .pdata).
    if (active_ && process_.valid() && remote_bootstrap_code_.valid() && remote_bootstrap_ctx_.valid()) {
        std::string phase_err;
        if (!execute_bootstrap_phase(2, 10000, phase_err)) {
            error_out = phase_err;
            ok = false;
        }
    }
    active_ = false;

    // 3. Close duplicated remote event handles inside subject process if cleanup did not already close them.
    if (process_.valid()) {
        if (remote_ready_event_.valid()) {
            DuplicateHandle(process_.get(), remote_ready_event_.get(), nullptr, nullptr, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
            (void)remote_ready_event_.release();
        }
        if (remote_stop_event_.valid()) {
            DuplicateHandle(process_.get(), remote_stop_event_.get(), nullptr, nullptr, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
            (void)remote_stop_event_.release();
        }
    } else {
        (void)remote_ready_event_.release();
        (void)remote_stop_event_.release();
    }

    // 4. Scrub and free remote allocations in reverse order of creation.
    if (!remote_bootstrap_code_.scrub_and_free()) {
        ok = false;
    }
    if (!remote_bootstrap_ctx_.scrub_and_free()) {
        ok = false;
    }
    if (!remote_config_.scrub_and_free()) {
        ok = false;
    }
    if (!remote_image_.scrub_and_free()) {
        ok = false;
    }

    // 5. Close local event handles and subject process handle last.
    local_ready_event_.reset();
    local_stop_event_.reset();
    process_.reset();
    return ok;
}

} // namespace cs2::stage1
