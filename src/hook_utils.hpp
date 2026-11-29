#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdint>
#include <cstring>

namespace parsec_cn {

inline size_t get_image_size(HMODULE mod) {
    if (!mod) return 0;
    auto base = reinterpret_cast<const uint8_t*>(mod);
    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    return nt->OptionalHeader.SizeOfImage;
}

inline bool get_text_section(HMODULE mod, const uint8_t*& out_base, size_t& out_size) {
    if (!mod) return false;
    auto base = reinterpret_cast<const uint8_t*>(mod);
    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    auto sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sec[i].Name, ".text", 5) == 0) {
            out_base = base + sec[i].VirtualAddress;
            out_size = sec[i].Misc.VirtualSize;
            return true;
        }
    }
    return false;
}

inline const uint8_t* find_pattern(const uint8_t* start, size_t size, const uint8_t* pat, size_t pat_len, const char* mask = nullptr) {
    if (!start || !pat || pat_len == 0 || size < pat_len) return nullptr;
    size_t limit = size - pat_len;
    for (size_t i = 0; i <= limit; ++i) {
        bool match = true;
        for (size_t j = 0; j < pat_len; ++j) {
            if (mask && mask[j] == '?') continue;
            if (start[i + j] != pat[j]) {
                match = false;
                break;
            }
        }
        if (match) return start + i;
    }
    return nullptr;
}

inline void* resolve_func_with_fallback(
    HMODULE mod,
    uint32_t known_rva,
    const uint8_t* prefix,
    size_t prefix_len,
    bool* used_fallback = nullptr) {
    auto base = reinterpret_cast<const uint8_t*>(mod);
    if (used_fallback) *used_fallback = false;
    size_t img_sz = get_image_size(mod);
    if (known_rva + prefix_len <= img_sz && std::memcmp(base + known_rva, prefix, prefix_len) == 0) {
        return const_cast<uint8_t*>(base + known_rva);
    }
    const uint8_t* text_base = nullptr;
    size_t text_size = 0;
    if (get_text_section(mod, text_base, text_size)) {
        if (const uint8_t* found = find_pattern(text_base, text_size, prefix, prefix_len)) {
            if (used_fallback) *used_fallback = true;
            return const_cast<uint8_t*>(found);
        }
    }
    return nullptr;
}

inline bool install_inline_hook(void* target, void* detour, size_t stolen_len, void** orig_out) {
    if (!target || !detour || stolen_len < 14 || !orig_out) return false;

    uint8_t* tramp = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, stolen_len + 14, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!tramp) return false;

    std::memcpy(tramp, target, stolen_len);
    // FF 25 00 00 00 00 <64-bit addr> -> jmp qword ptr [rip+0]
    tramp[stolen_len + 0] = 0xFF;
    tramp[stolen_len + 1] = 0x25;
    tramp[stolen_len + 2] = 0x00;
    tramp[stolen_len + 3] = 0x00;
    tramp[stolen_len + 4] = 0x00;
    tramp[stolen_len + 5] = 0x00;
    uint64_t ret_addr = reinterpret_cast<uintptr_t>(target) + stolen_len;
    std::memcpy(tramp + stolen_len + 6, &ret_addr, 8);

    DWORD old_prot = 0;
    if (!VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &old_prot)) {
        VirtualFree(tramp, 0, MEM_RELEASE);
        return false;
    }

    uint8_t* dst = static_cast<uint8_t*>(target);
    dst[0] = 0xFF;
    dst[1] = 0x25;
    dst[2] = 0x00;
    dst[3] = 0x00;
    dst[4] = 0x00;
    dst[5] = 0x00;
    uint64_t detour_addr = reinterpret_cast<uintptr_t>(detour);
    std::memcpy(dst + 6, &detour_addr, 8);

    DWORD dummy = 0;
    VirtualProtect(target, 14, old_prot, &dummy);
    FlushInstructionCache(GetCurrentProcess(), target, 14);
    FlushInstructionCache(GetCurrentProcess(), tramp, stolen_len + 14);

    *orig_out = tramp;
    return true;
}

inline bool hook_iat(HMODULE mod, const char* dll_name, const char* func_name, void* new_func, void** orig_out) {
    if (!mod || !dll_name || !func_name || !new_func) return false;

    auto base = reinterpret_cast<uint8_t*>(mod);
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size) return false;

    auto imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; imp->Name != 0; ++imp) {
        const char* mod_name = reinterpret_cast<const char*>(base + imp->Name);
        if (_stricmp(mod_name, dll_name) != 0) continue;

        auto orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(
            base + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
        auto iat_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + imp->FirstThunk);

        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++iat_thunk) {
            if (IMAGE_SNAP_BY_ORDINAL64(orig_thunk->u1.Ordinal)) continue;
            auto by_name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + orig_thunk->u1.AddressOfData);
            if (std::strcmp(by_name->Name, func_name) != 0) continue;

            DWORD old_prot = 0;
            if (!VirtualProtect(&iat_thunk->u1.Function, sizeof(ULONGLONG), PAGE_READWRITE, &old_prot)) {
                return false;
            }
            if (orig_out && !*orig_out) {
                *orig_out = reinterpret_cast<void*>(iat_thunk->u1.Function);
            }
            iat_thunk->u1.Function = reinterpret_cast<ULONGLONG>(new_func);
            DWORD dummy = 0;
            VirtualProtect(&iat_thunk->u1.Function, sizeof(ULONGLONG), old_prot, &dummy);
            return true;
        }
    }
    return false;
}

} // namespace parsec_cn
