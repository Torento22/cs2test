// src/pe_image.hpp
// C++20 / src/pe_image.hpp / Win32 usermode / x64 / Windows 10-11 / CS2 Stage 1
#pragma once

#include "enumeration_set.hpp"

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace cs2::stage1 {

enum class PeHeaderPolicy : std::uint8_t {
    ZeroAfterInit = 0,
    StripDosAndNtSignatures = 1,
    RetainReadOnly = 2
};

struct PeSectionPlan {
    char name[9]{};
    std::uint32_t virtual_address = 0;
    std::uint32_t virtual_size = 0;
    std::uint32_t raw_offset = 0;
    std::uint32_t raw_size = 0;
    std::uint32_t characteristics = 0;
    DWORD final_protect = PAGE_READONLY;
};

struct PeHeaderMetadata {
    std::uint16_t machine = 0;
    std::uint16_t subsystem = 0;
    std::uint16_t dll_characteristics = 0;
    std::uint32_t size_of_image = 0;
    std::uint32_t size_of_headers = 0;
    std::uint32_t section_alignment = 0;
    std::uint32_t file_alignment = 0;
    std::uint32_t entry_point_rva = 0;
    std::uint64_t preferred_image_base = 0;
    std::uint32_t reloc_dir_rva = 0;
    std::uint32_t reloc_dir_size = 0;
    std::uint32_t import_dir_rva = 0;
    std::uint32_t import_dir_size = 0;
    std::uint32_t tls_dir_rva = 0;
    std::uint32_t tls_dir_size = 0;
    std::uint32_t exception_dir_rva = 0;
    std::uint32_t exception_dir_size = 0;
    std::uint32_t export_dir_rva = 0;
    std::uint32_t export_dir_size = 0;
    std::uint32_t checksum_header = 0;
    std::uint32_t checksum_computed = 0;
};

class PeImage64 final {
public:
    bool load_from_file(const std::wstring& path, std::string& error_out);

    [[nodiscard]] bool valid() const noexcept { return valid_; }
    [[nodiscard]] const PeHeaderMetadata& metadata() const noexcept { return meta_; }
    [[nodiscard]] const std::vector<PeSectionPlan>& sections() const noexcept { return sections_; }

    bool build_mapped_image(
        HANDLE process,
        std::uintptr_t target_base,
        const EnumerationSnapshot& enum_set,
        std::vector<std::uint8_t>& mapped_out,
        std::vector<std::uint32_t>& tls_callback_rvas_out,
        std::string& error_out) const;

    [[nodiscard]] std::uint32_t find_export_rva(const std::string& export_name) const noexcept;

    static void sanitize_header_bytes(
        std::vector<std::uint8_t>& mapped_image,
        const PeHeaderMetadata& meta,
        PeHeaderPolicy policy) noexcept;

    static DWORD section_characteristics_to_protect(std::uint32_t characteristics) noexcept;

private:
    [[nodiscard]] std::uint32_t rva_to_file_offset(std::uint32_t rva) const noexcept;
    [[nodiscard]] std::uint32_t compute_pe_checksum() const noexcept;

    bool valid_ = false;
    std::vector<std::uint8_t> raw_;
    PeHeaderMetadata meta_{};
    std::vector<PeSectionPlan> sections_;
};

} // namespace cs2::stage1
