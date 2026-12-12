// src/raii_handle.hpp
// C++20 / src/raii_handle.hpp / Win32 usermode / x64 / Windows 10-11 / CS2 Stage 1
#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <utility>

namespace cs2::stage1 {

class ScopedHandle final {
public:
    ScopedHandle() noexcept = default;
    explicit ScopedHandle(HANDLE h) noexcept : handle_(h) {}

    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;

    ScopedHandle(ScopedHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}

    ScopedHandle& operator=(ScopedHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    ~ScopedHandle() noexcept {
        reset();
    }

    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

    [[nodiscard]] HANDLE get() const noexcept {
        return handle_;
    }

    [[nodiscard]] HANDLE* put() noexcept {
        reset();
        return &handle_;
    }

    [[nodiscard]] HANDLE release() noexcept {
        return std::exchange(handle_, nullptr);
    }

    void reset(HANDLE next = nullptr) noexcept {
        if (valid()) {
            CloseHandle(handle_);
        }
        handle_ = next;
    }

private:
    HANDLE handle_ = nullptr;
};

class ScopedRemoteAlloc final {
public:
    ScopedRemoteAlloc() noexcept = default;

    ScopedRemoteAlloc(HANDLE process, std::uintptr_t base, std::size_t size) noexcept
        : process_(process), base_(base), size_(size) {}

    ScopedRemoteAlloc(const ScopedRemoteAlloc&) = delete;
    ScopedRemoteAlloc& operator=(const ScopedRemoteAlloc&) = delete;

    ScopedRemoteAlloc(ScopedRemoteAlloc&& other) noexcept
        : process_(std::exchange(other.process_, nullptr))
        , base_(std::exchange(other.base_, 0))
        , size_(std::exchange(other.size_, 0)) {}

    ScopedRemoteAlloc& operator=(ScopedRemoteAlloc&& other) noexcept {
        if (this != &other) {
            reset();
            process_ = std::exchange(other.process_, nullptr);
            base_ = std::exchange(other.base_, 0);
            size_ = std::exchange(other.size_, 0);
        }
        return *this;
    }

    ~ScopedRemoteAlloc() noexcept {
        reset();
    }

    [[nodiscard]] bool valid() const noexcept {
        return process_ != nullptr && process_ != INVALID_HANDLE_VALUE && base_ != 0;
    }

    [[nodiscard]] std::uintptr_t base() const noexcept { return base_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }

    std::uintptr_t release() noexcept {
        process_ = nullptr;
        size_ = 0;
        return std::exchange(base_, 0);
    }

    bool scrub_and_free() noexcept {
        if (!valid()) {
            return true;
        }
        bool ok = true;
        if (size_ > 0) {
            DWORD old_prot = 0;
            if (VirtualProtectEx(process_, reinterpret_cast<LPVOID>(base_), size_, PAGE_READWRITE, &old_prot)) {
                BYTE zero_page[4096]{};
                std::size_t offset = 0;
                while (offset < size_) {
                    const std::size_t chunk = (size_ - offset) < sizeof(zero_page)
                        ? (size_ - offset)
                        : sizeof(zero_page);
                    SIZE_T written = 0;
                    if (!WriteProcessMemory(
                            process_,
                            reinterpret_cast<LPVOID>(base_ + offset),
                            zero_page,
                            chunk,
                            &written)) {
                        ok = false;
                        break;
                    }
                    offset += chunk;
                }
                FlushInstructionCache(process_, reinterpret_cast<LPCVOID>(base_), size_);
            }
        }
        if (!VirtualFreeEx(process_, reinterpret_cast<LPVOID>(base_), 0, MEM_RELEASE)) {
            ok = false;
        }
        process_ = nullptr;
        base_ = 0;
        size_ = 0;
        return ok;
    }

    void reset() noexcept {
        (void)scrub_and_free();
    }

private:
    HANDLE process_ = nullptr;
    std::uintptr_t base_ = 0;
    std::size_t size_ = 0;
};

class ScopedRemoteProtection final {
public:
    ScopedRemoteProtection() noexcept = default;

    ScopedRemoteProtection(
        HANDLE process,
        std::uintptr_t address,
        std::size_t size,
        DWORD new_protect) noexcept {
        acquire(process, address, size, new_protect);
    }

    ScopedRemoteProtection(const ScopedRemoteProtection&) = delete;
    ScopedRemoteProtection& operator=(const ScopedRemoteProtection&) = delete;

    ~ScopedRemoteProtection() noexcept {
        restore();
    }

    bool acquire(
        HANDLE process,
        std::uintptr_t address,
        std::size_t size,
        DWORD new_protect) noexcept {
        restore();
        if (!process || process == INVALID_HANDLE_VALUE || address == 0 || size == 0) {
            return false;
        }
        DWORD prev = 0;
        if (!VirtualProtectEx(
                process,
                reinterpret_cast<LPVOID>(address),
                size,
                new_protect,
                &prev)) {
            return false;
        }
        process_ = process;
        address_ = address;
        size_ = size;
        old_protect_ = prev;
        active_ = true;
        return true;
    }

    [[nodiscard]] bool active() const noexcept { return active_; }
    [[nodiscard]] DWORD previous_protect() const noexcept { return old_protect_; }

    bool restore() noexcept {
        if (!active_) {
            return true;
        }
        DWORD unused = 0;
        const BOOL ok = VirtualProtectEx(
            process_,
            reinterpret_cast<LPVOID>(address_),
            size_,
            old_protect_,
            &unused);
        active_ = false;
        process_ = nullptr;
        address_ = 0;
        size_ = 0;
        old_protect_ = 0;
        return ok != FALSE;
    }

    void dismiss() noexcept {
        active_ = false;
        process_ = nullptr;
        address_ = 0;
        size_ = 0;
        old_protect_ = 0;
    }

private:
    HANDLE process_ = nullptr;
    std::uintptr_t address_ = 0;
    std::size_t size_ = 0;
    DWORD old_protect_ = 0;
    bool active_ = false;
};

} // namespace cs2::stage1
