// src/placement_loader.hpp
// C++20 / src/placement_loader.hpp / Win32 usermode / x64 / Windows 10-11 / CS2 Stage 1
#pragma once

#include "enumeration_set.hpp"
#include "pe_image.hpp"
#include "raii_handle.hpp"

#include <windows.h>
#include <cstdint>
#include <string>

namespace cs2::stage1 {

struct alignas(16) Stage1ResidentConfig {
    std::uint32_t magic = 0x43533231u; // 'CS21'
    std::uint32_t version = 1;
    std::uintptr_t image_base = 0;
    std::uint32_t image_size = 0;
    std::uint32_t header_size = 0;
    std::uintptr_t stop_event_handle = 0;
    std::uintptr_t ready_event_handle = 0;
    std::uint32_t heartbeat_ms = 50;
    std::uint32_t reserved = 0;
};

struct alignas(16) RemoteBootstrapContext {
    std::uintptr_t image_base = 0;
    std::uintptr_t entry_fn = 0;
    std::uintptr_t cleanup_fn = 0;
    std::uintptr_t config_ptr = 0;
    std::uintptr_t exception_table_va = 0;
    std::uint32_t exception_entry_count = 0;
    std::uint32_t tls_count = 0;
    std::uintptr_t tls_callbacks[8]{};
    std::uintptr_t rtl_add_function_table = 0;
    std::uintptr_t rtl_delete_function_table = 0;
    std::uint32_t phase = 0; // 1 = init, 2 = cleanup
    std::uint32_t status = 0;
};

struct PlacementSummary {
    DWORD pid = 0;
    std::uintptr_t image_base = 0;
    std::size_t image_size = 0;
    std::uintptr_t bootstrap_base = 0;
    std::uintptr_t config_base = 0;
    bool outside_enumeration_set = false;
    bool headers_scrubbed = false;
    bool pdata_registered = false;
    std::uint32_t module_status = 0;
};

class PlacementSession final {
public:
    PlacementSession() noexcept = default;
    ~PlacementSession() noexcept;

    PlacementSession(const PlacementSession&) = delete;
    PlacementSession& operator=(const PlacementSession&) = delete;

    bool place_into_process(
        DWORD pid,
        const std::wstring& module_path,
        PeHeaderPolicy header_policy,
        PlacementSummary& summary_out,
        std::string& error_out);

    bool verify_outside_enumeration_set(bool& is_outside_out, std::string& error_out) const;

    bool unload_and_release(std::string& error_out) noexcept;

    [[nodiscard]] bool active() const noexcept { return active_; }
    [[nodiscard]] const EnumerationSnapshot& initial_enum_set() const noexcept { return enum_set_; }

private:
    bool open_target_process(DWORD pid, std::string& error_out);
    bool build_and_write_bootstrap(std::string& error_out);
    bool execute_bootstrap_phase(std::uint32_t phase, DWORD timeout_ms, std::string& error_out);
    bool apply_section_protections(const PeImage64& pe, std::string& error_out);
    bool scrub_remote_headers(const PeImage64& pe, PeHeaderPolicy policy, std::string& error_out);

    ScopedHandle process_;
    ScopedHandle remote_stop_event_;
    ScopedHandle remote_ready_event_;
    ScopedHandle local_stop_event_;
    ScopedHandle local_ready_event_;

    ScopedRemoteAlloc remote_image_;
    ScopedRemoteAlloc remote_config_;
    ScopedRemoteAlloc remote_bootstrap_ctx_;
    ScopedRemoteAlloc remote_bootstrap_code_;

    EnumerationSnapshot enum_set_{};
    PeHeaderMetadata pe_meta_{};
    RemoteBootstrapContext host_ctx_{};
    bool active_ = false;
};

} // namespace cs2::stage1
