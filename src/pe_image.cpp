// src/pe_image.cpp
// C++20 / src/pe_image.cpp / Win32 usermode / x64 / Windows 10-11 / CS2 Stage 1

#include "pe_image.hpp"
#include "raii_handle.hpp"

#include <algorithm>
#include <cstring>

namespace cs2::stage1 {

namespace {

std::wstring widen_ascii(const char* s) {
    if (!s) {
        return {};
    }
    std::wstring w;
    while (*s != '\0') {
        w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*s)));
        ++s;
    }
    return w;
}

std::wstring resolve_import_module_name(const char* dll_name, const EnumerationSnapshot& enum_set) {
    std::wstring w = widen_ascii(dll_name);
    if (enum_set.find_module(w) != nullptr) {
        return w;
    }
    // Check common Windows API-set host DLLs when an API-set virtual contract is named.
    if (_strnicmp(dll_name, "api-ms-win-", 11) == 0 || _strnicmp(dll_name, "ext-ms-win-", 11) == 0) {
        for (const wchar_t* host : {L"kernelbase.dll", L"kernel32.dll", L"ntdll.dll", L"ucrtbase.dll", L"advapi32.dll"}) {
            if (enum_set.find_module(host) != nullptr) {
                return host;
            }
        }
    }
    return w;
}

} // namespace

DWORD PeImage64::section_characteristics_to_protect(std::uint32_t characteristics) noexcept {
    const bool exec = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    const bool read = (characteristics & IMAGE_SCN_MEM_READ) != 0;
    const bool write = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;

    if (exec) {
        if (write) {
            return PAGE_EXECUTE_READWRITE;
        }
        return read ? PAGE_EXECUTE_READ : PAGE_EXECUTE;
    }
    if (write) {
        return PAGE_READWRITE;
    }
    return read ? PAGE_READONLY : PAGE_NOACCESS;
}

std::uint32_t PeImage64::rva_to_file_offset(std::uint32_t rva) const noexcept {
    if (rva < meta_.size_of_headers && rva < raw_.size()) {
        return rva;
    }
    for (const auto& sec : sections_) {
        const std::uint32_t span = std::max(sec.virtual_size, sec.raw_size);
        if (rva >= sec.virtual_address && rva < sec.virtual_address + span) {
            const std::uint32_t delta = rva - sec.virtual_address;
            if (delta < sec.raw_size && (sec.raw_offset + delta) < raw_.size()) {
                return sec.raw_offset + delta;
            }
            return 0;
        }
    }
    return 0;
}

std::uint32_t PeImage64::compute_pe_checksum() const noexcept {
    if (raw_.size() < sizeof(IMAGE_DOS_HEADER)) {
        return 0;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw_.data());
    const std::size_t nt_off = static_cast<std::size_t>(dos->e_lfanew);
    const std::size_t checksum_off = nt_off + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
        + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);

    std::uint64_t sum = 0;
    for (std::size_t i = 0; i + 1 < raw_.size(); i += 2) {
        if (i == checksum_off || i == checksum_off + 2) {
            continue;
        }
        const std::uint16_t word = static_cast<std::uint16_t>(raw_[i])
            | (static_cast<std::uint16_t>(raw_[i + 1]) << 8);
        sum += word;
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    if ((raw_.size() & 1u) != 0) {
        sum += raw_.back();
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<std::uint32_t>(sum + raw_.size());
}

bool PeImage64::load_from_file(const std::wstring& path, std::string& error_out) {
    valid_ = false;
    raw_.clear();
    sections_.clear();
    meta_ = {};

    ScopedHandle file(CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!file.valid()) {
        error_out = "CreateFileW failed for PE image (err=" + std::to_string(GetLastError()) + ")";
        return false;
    }

    LARGE_INTEGER file_size{};
    if (!GetFileSizeEx(file.get(), &file_size) || file_size.QuadPart < static_cast<LONGLONG>(sizeof(IMAGE_DOS_HEADER))) {
        error_out = "GetFileSizeEx invalid or file smaller than DOS header";
        return false;
    }
    if (file_size.QuadPart > (64LL * 1024LL * 1024LL)) {
        error_out = "PE file exceeds 64 MiB stage-1 bound";
        return false;
    }

    raw_.resize(static_cast<std::size_t>(file_size.QuadPart));
    DWORD read_bytes = 0;
    if (!ReadFile(file.get(), raw_.data(), static_cast<DWORD>(raw_.size()), &read_bytes, nullptr)
        || read_bytes != raw_.size()) {
        error_out = "ReadFile failed reading PE bytes (err=" + std::to_string(GetLastError()) + ")";
        raw_.clear();
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw_.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0
        || static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > raw_.size()) {
        error_out = "Invalid IMAGE_DOS_HEADER or e_lfanew out of bounds";
        raw_.clear();
        return false;
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw_.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE
        || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64
        || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        error_out = "Image is not a valid PE32+ x64 module";
        raw_.clear();
        return false;
    }

    if (nt->OptionalHeader.SectionAlignment == 0
        || (nt->OptionalHeader.SectionAlignment & (nt->OptionalHeader.SectionAlignment - 1)) != 0) {
        error_out = "Invalid PE SectionAlignment invariant";
        raw_.clear();
        return false;
    }

    const std::size_t sec_table_offset = static_cast<std::size_t>(dos->e_lfanew)
        + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader;
    const std::size_t sec_count = nt->FileHeader.NumberOfSections;
    if (sec_table_offset + sec_count * sizeof(IMAGE_SECTION_HEADER) > raw_.size()) {
        error_out = "Section header table exceeds file size";
        raw_.clear();
        return false;
    }

    meta_.machine = nt->FileHeader.Machine;
    meta_.subsystem = nt->OptionalHeader.Subsystem;
    meta_.dll_characteristics = nt->OptionalHeader.DllCharacteristics;
    meta_.size_of_image = nt->OptionalHeader.SizeOfImage;
    meta_.size_of_headers = nt->OptionalHeader.SizeOfHeaders;
    meta_.section_alignment = nt->OptionalHeader.SectionAlignment;
    meta_.file_alignment = nt->OptionalHeader.FileAlignment;
    meta_.entry_point_rva = nt->OptionalHeader.AddressOfEntryPoint;
    meta_.preferred_image_base = nt->OptionalHeader.ImageBase;
    meta_.checksum_header = nt->OptionalHeader.CheckSum;

    const auto& dirs = nt->OptionalHeader.DataDirectory;
    meta_.export_dir_rva = dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    meta_.export_dir_size = dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    meta_.import_dir_rva = dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    meta_.import_dir_size = dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    meta_.exception_dir_rva = dirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
    meta_.exception_dir_size = dirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
    meta_.reloc_dir_rva = dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    meta_.reloc_dir_size = dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
    meta_.tls_dir_rva = dirs[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    meta_.tls_dir_size = dirs[IMAGE_DIRECTORY_ENTRY_TLS].Size;

    const auto* sec_hdrs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(raw_.data() + sec_table_offset);
    sections_.reserve(sec_count);
    for (std::size_t i = 0; i < sec_count; ++i) {
        const auto& sh = sec_hdrs[i];
        if (sh.VirtualAddress >= meta_.size_of_image) {
            error_out = "Section VirtualAddress exceeds SizeOfImage";
            raw_.clear();
            sections_.clear();
            return false;
        }
        if (sh.SizeOfRawData > 0
            && (static_cast<std::size_t>(sh.PointerToRawData) + sh.SizeOfRawData) > raw_.size()) {
            error_out = "Section raw span exceeds file size";
            raw_.clear();
            sections_.clear();
            return false;
        }

        PeSectionPlan plan{};
        std::memcpy(plan.name, sh.Name, 8);
        plan.name[8] = '\0';
        plan.virtual_address = sh.VirtualAddress;
        plan.virtual_size = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        plan.raw_offset = sh.PointerToRawData;
        plan.raw_size = sh.SizeOfRawData;
        plan.characteristics = sh.Characteristics;
        plan.final_protect = section_characteristics_to_protect(sh.Characteristics);
        sections_.push_back(plan);
    }

    meta_.checksum_computed = compute_pe_checksum();
    valid_ = true;
    return true;
}

std::uint32_t PeImage64::find_export_rva(const std::string& export_name) const noexcept {
    if (!valid_ || meta_.export_dir_rva == 0 || export_name.empty()) {
        return 0;
    }
    const std::uint32_t exp_off = rva_to_file_offset(meta_.export_dir_rva);
    if (exp_off == 0 || exp_off + sizeof(IMAGE_EXPORT_DIRECTORY) > raw_.size()) {
        return 0;
    }
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(raw_.data() + exp_off);
    const std::uint32_t names_off = rva_to_file_offset(exp->AddressOfNames);
    const std::uint32_t ords_off = rva_to_file_offset(exp->AddressOfNameOrdinals);
    const std::uint32_t funcs_off = rva_to_file_offset(exp->AddressOfFunctions);
    if (names_off == 0 || ords_off == 0 || funcs_off == 0) {
        return 0;
    }

    const auto* name_rvas = reinterpret_cast<const DWORD*>(raw_.data() + names_off);
    const auto* ords = reinterpret_cast<const WORD*>(raw_.data() + ords_off);
    const auto* funcs = reinterpret_cast<const DWORD*>(raw_.data() + funcs_off);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const std::uint32_t str_off = rva_to_file_offset(name_rvas[i]);
        if (str_off == 0 || str_off >= raw_.size()) {
            continue;
        }
        const char* sym = reinterpret_cast<const char*>(raw_.data() + str_off);
        const std::size_t max_len = raw_.size() - str_off;
        if (std::strncmp(sym, export_name.c_str(), max_len) == 0) {
            const WORD fn_idx = ords[i];
            if (fn_idx < exp->NumberOfFunctions) {
                return funcs[fn_idx];
            }
        }
    }
    return 0;
}

bool PeImage64::build_mapped_image(
    HANDLE process,
    std::uintptr_t target_base,
    const EnumerationSnapshot& enum_set,
    std::vector<std::uint8_t>& mapped_out,
    std::vector<std::uint32_t>& tls_callback_rvas_out,
    std::string& error_out) const {
    if (!valid_ || target_base == 0) {
        error_out = "Invalid PE image state or null target_base";
        return false;
    }

    tls_callback_rvas_out.clear();
    mapped_out.assign(meta_.size_of_image, 0);

    // Copy headers first; caller applies PeHeaderPolicy after placement/relocation/import binding.
    const std::size_t hdr_copy = std::min<std::size_t>(meta_.size_of_headers, raw_.size());
    if (hdr_copy > mapped_out.size()) {
        error_out = "SizeOfHeaders exceeds SizeOfImage";
        return false;
    }
    std::memcpy(mapped_out.data(), raw_.data(), hdr_copy);

    for (const auto& sec : sections_) {
        if (sec.raw_size == 0) {
            continue;
        }
        const std::size_t copy_len = std::min<std::size_t>(sec.raw_size, mapped_out.size() - sec.virtual_address);
        std::memcpy(mapped_out.data() + sec.virtual_address, raw_.data() + sec.raw_offset, copy_len);
    }

    // 1. Apply base relocations for delta between target_base and preferred ImageBase.
    const std::int64_t delta = static_cast<std::int64_t>(target_base - meta_.preferred_image_base);
    if (delta != 0 && meta_.reloc_dir_rva != 0 && meta_.reloc_dir_size >= sizeof(IMAGE_BASE_RELOCATION)) {
        std::size_t reloc_cursor = meta_.reloc_dir_rva;
        const std::size_t reloc_end = meta_.reloc_dir_rva + meta_.reloc_dir_size;

        while (reloc_cursor + sizeof(IMAGE_BASE_RELOCATION) <= reloc_end
               && reloc_cursor + sizeof(IMAGE_BASE_RELOCATION) <= mapped_out.size()) {
            const auto* block = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(mapped_out.data() + reloc_cursor);
            if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) {
                break;
            }
            const std::size_t entry_count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(std::uint16_t);
            const auto* entries = reinterpret_cast<const std::uint16_t*>(
                mapped_out.data() + reloc_cursor + sizeof(IMAGE_BASE_RELOCATION));

            for (std::size_t i = 0; i < entry_count; ++i) {
                const std::uint16_t raw_entry = entries[i];
                const std::uint16_t type = raw_entry >> 12;
                const std::uint16_t offset = raw_entry & 0x0FFFu;
                const std::size_t patch_rva = static_cast<std::size_t>(block->VirtualAddress) + offset;

                if (type == IMAGE_REL_BASED_ABSOLUTE) {
                    continue;
                }
                if (type == IMAGE_REL_BASED_DIR64) {
                    if (patch_rva + sizeof(std::uint64_t) > mapped_out.size()) {
                        error_out = "DIR64 relocation out of image bounds";
                        return false;
                    }
                    std::uint64_t val = 0;
                    std::memcpy(&val, mapped_out.data() + patch_rva, sizeof(val));
                    val = static_cast<std::uint64_t>(static_cast<std::int64_t>(val) + delta);
                    std::memcpy(mapped_out.data() + patch_rva, &val, sizeof(val));
                } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                    if (patch_rva + sizeof(std::uint32_t) > mapped_out.size()) {
                        error_out = "HIGHLOW relocation out of image bounds";
                        return false;
                    }
                    std::uint32_t val = 0;
                    std::memcpy(&val, mapped_out.data() + patch_rva, sizeof(val));
                    val = static_cast<std::uint32_t>(static_cast<std::int64_t>(val) + delta);
                    std::memcpy(mapped_out.data() + patch_rva, &val, sizeof(val));
                }
            }
            reloc_cursor += block->SizeOfBlock;
        }
    }

    // 2. Bind IAT against modules present in the subject process enumeration set.
    if (meta_.import_dir_rva != 0 && meta_.import_dir_size >= sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        std::size_t desc_rva = meta_.import_dir_rva;
        while (desc_rva + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= mapped_out.size()) {
            const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(mapped_out.data() + desc_rva);
            if (desc->Name == 0 && desc->FirstThunk == 0) {
                break;
            }
            if (desc->Name >= mapped_out.size()) {
                error_out = "Import descriptor module name RVA out of bounds";
                return false;
            }

            const char* raw_dll_name = reinterpret_cast<const char*>(mapped_out.data() + desc->Name);
            const std::wstring mod_name = resolve_import_module_name(raw_dll_name, enum_set);
            const EnumeratedModule* dep = enum_set.find_module(mod_name);
            if (!dep) {
                error_out = std::string("Required import module absent from subject enumeration set: ") + raw_dll_name;
                return false;
            }

            const std::uint32_t oft_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            std::size_t thunk_off = 0;
            while (true) {
                const std::size_t lookup_rva = oft_rva + thunk_off;
                const std::size_t iat_rva = desc->FirstThunk + thunk_off;
                if (lookup_rva + sizeof(IMAGE_THUNK_DATA64) > mapped_out.size()
                    || iat_rva + sizeof(IMAGE_THUNK_DATA64) > mapped_out.size()) {
                    error_out = "Import thunk out of image bounds";
                    return false;
                }

                IMAGE_THUNK_DATA64 thunk{};
                std::memcpy(&thunk, mapped_out.data() + lookup_rva, sizeof(thunk));
                if (thunk.u1.AddressOfData == 0) {
                    break;
                }

                std::uintptr_t resolved = 0;
                if (IMAGE_SNAP_BY_ORDINAL64(thunk.u1.Ordinal)) {
                    const std::uint16_t ord = static_cast<std::uint16_t>(IMAGE_ORDINAL64(thunk.u1.Ordinal));
                    resolved = resolve_remote_export_ordinal(process, dep->base, ord, enum_set);
                    if (resolved == 0) {
                        error_out = std::string("Failed resolving ordinal import #") + std::to_string(ord) + " from " + raw_dll_name;
                        return false;
                    }
                } else {
                    const std::size_t ibn_rva = static_cast<std::size_t>(thunk.u1.AddressOfData);
                    if (ibn_rva + sizeof(WORD) + 1 >= mapped_out.size()) {
                        error_out = "IMAGE_IMPORT_BY_NAME RVA out of bounds";
                        return false;
                    }
                    const char* fn_name = reinterpret_cast<const char*>(mapped_out.data() + ibn_rva + sizeof(WORD));
                    resolved = resolve_remote_export(process, dep->base, fn_name, enum_set);
                    if (resolved == 0 && mod_name != widen_ascii(raw_dll_name)) {
                        // Retry across secondary API-set hosts when forwarded out of kernelbase.
                        for (const wchar_t* alt : {L"ntdll.dll", L"kernel32.dll", L"ucrtbase.dll", L"advapi32.dll"}) {
                            if (const auto* alt_mod = enum_set.find_module(alt)) {
                                resolved = resolve_remote_export(process, alt_mod->base, fn_name, enum_set);
                                if (resolved != 0) {
                                    break;
                                }
                            }
                        }
                    }
                    if (resolved == 0) {
                        error_out = std::string("Failed resolving import ") + fn_name + " from " + raw_dll_name;
                        return false;
                    }
                }

                std::memcpy(mapped_out.data() + iat_rva, &resolved, sizeof(resolved));
                thunk_off += sizeof(IMAGE_THUNK_DATA64);
            }
            desc_rva += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }
    }

    // 3. Collect relocated TLS callback RVAs if IMAGE_DIRECTORY_ENTRY_TLS is present.
    if (meta_.tls_dir_rva != 0 && meta_.tls_dir_size >= sizeof(IMAGE_TLS_DIRECTORY64)
        && meta_.tls_dir_rva + sizeof(IMAGE_TLS_DIRECTORY64) <= mapped_out.size()) {
        IMAGE_TLS_DIRECTORY64 tls{};
        std::memcpy(&tls, mapped_out.data() + meta_.tls_dir_rva, sizeof(tls));
        if (tls.AddressOfCallBacks > target_base
            && (tls.AddressOfCallBacks - target_base) < mapped_out.size()) {
            std::size_t cb_rva = static_cast<std::size_t>(tls.AddressOfCallBacks - target_base);
            while (cb_rva + sizeof(std::uintptr_t) <= mapped_out.size()) {
                std::uintptr_t cb_va = 0;
                std::memcpy(&cb_va, mapped_out.data() + cb_rva, sizeof(cb_va));
                if (cb_va == 0) {
                    break;
                }
                if (cb_va > target_base && (cb_va - target_base) < mapped_out.size()) {
                    tls_callback_rvas_out.push_back(static_cast<std::uint32_t>(cb_va - target_base));
                }
                cb_rva += sizeof(std::uintptr_t);
            }
        }
    }

    return true;
}

void PeImage64::sanitize_header_bytes(
    std::vector<std::uint8_t>& mapped_image,
    const PeHeaderMetadata& meta,
    PeHeaderPolicy policy) noexcept {
    if (policy == PeHeaderPolicy::RetainReadOnly || mapped_image.empty()) {
        return;
    }

    const std::size_t hdr_span = std::min<std::size_t>(meta.size_of_headers, mapped_image.size());
    if (policy == PeHeaderPolicy::ZeroAfterInit) {
        std::fill(mapped_image.begin(), mapped_image.begin() + static_cast<std::ptrdiff_t>(hdr_span), 0);
        return;
    }

    if (policy == PeHeaderPolicy::StripDosAndNtSignatures && hdr_span >= sizeof(IMAGE_DOS_HEADER)) {
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(mapped_image.data());
        const LONG lfanew = dos->e_lfanew;
        dos->e_magic = 0;
        dos->e_lfanew = 0;
        if (lfanew > 0 && static_cast<std::size_t>(lfanew) + sizeof(IMAGE_NT_HEADERS64) <= hdr_span) {
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(mapped_image.data() + lfanew);
            nt->Signature = 0;
            std::memset(&nt->FileHeader, 0, sizeof(nt->FileHeader));
            std::memset(&nt->OptionalHeader, 0, sizeof(nt->OptionalHeader));
        }
    }
}

} // namespace cs2::stage1
