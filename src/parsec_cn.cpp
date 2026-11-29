#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

#include <atomic>
#include <cfloat>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

#include "hook_utils.hpp"
#include "json_dict.hpp"

namespace parsec_cn {

// ============================================================================
// ImGui 1.73 binary ABI structures (verified against parsecd-150-105c.dll)
// ============================================================================

struct ImVec2 {
    float x;
    float y;
};

struct ImFontConfig_173 {
    void* FontData;                 // +0x00
    int FontDataSize;               // +0x08
    uint8_t FontDataOwnedByAtlas;   // +0x0C
    uint8_t pad0_[3];               // +0x0D
    int FontNo;                     // +0x10
    float SizePixels;               // +0x14
    int OversampleH;                // +0x18
    int OversampleV;                // +0x1C
    uint8_t PixelSnapH;             // +0x20
    uint8_t pad1_[3];               // +0x21
    ImVec2 GlyphExtraSpacing;       // +0x24
    ImVec2 GlyphOffset;             // +0x2C
    uint8_t pad2_[4];               // +0x34 (align ptr to 0x38)
    const uint16_t* GlyphRanges;    // +0x38
    float GlyphMinAdvanceX;         // +0x40
    float GlyphMaxAdvanceX;         // +0x44
    uint8_t MergeMode;              // +0x48
    uint8_t pad3_[3];               // +0x49
    unsigned int RasterizerFlags;   // +0x4C
    float RasterizerMultiply;       // +0x50
    uint16_t EllipsisChar;          // +0x54
    char Name[40];                  // +0x56
    uint8_t pad4_[2];               // +0x7E (align ptr to 0x80)
    void* DstFont;                  // +0x80
};

static_assert(sizeof(ImFontConfig_173) == 0x88, "ImFontConfig_173 size must be 0x88");
static_assert(offsetof(ImFontConfig_173, FontDataOwnedByAtlas) == 0x0C, "offset mismatch");
static_assert(offsetof(ImFontConfig_173, FontNo) == 0x10, "offset mismatch");
static_assert(offsetof(ImFontConfig_173, GlyphRanges) == 0x38, "offset mismatch");
static_assert(offsetof(ImFontConfig_173, MergeMode) == 0x48, "offset mismatch");
static_assert(offsetof(ImFontConfig_173, EllipsisChar) == 0x54, "offset mismatch");
static_assert(offsetof(ImFontConfig_173, DstFont) == 0x80, "offset mismatch");

inline void init_font_config(ImFontConfig_173& cfg) {
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.FontDataOwnedByAtlas = 1;
    cfg.OversampleH = 3;
    cfg.OversampleV = 1;
    cfg.GlyphMaxAdvanceX = FLT_MAX;
    cfg.RasterizerMultiply = 1.0f;
    cfg.EllipsisChar = 0xFFFF;
}

// ============================================================================
// Known RVAs & verified prologue signatures for parsecd-150-105c.dll
// ============================================================================

constexpr uint32_t kRvaAddFontFromMemoryCompressedTTF = 0x1cc510;
constexpr uint32_t kRvaAddFontFromMemoryTTF           = 0x1cc870;
constexpr uint32_t kRvaAddText                        = 0x1ce060;
constexpr uint32_t kRvaCalcTextSizeA                  = 0x1ce6b0;
constexpr uint32_t kRvaCalcWordWrapPositionA          = 0x1ce920;
constexpr uint32_t kRvaInputTextExStart               = 0x1f6820;
constexpr uint32_t kRvaInputTextExEnd                 = 0x1f9200;

[[maybe_unused]] constexpr int kCompressedSizeRegular = 0x28223; // 164387
constexpr int kCompressedSizeBold    = 0x27b86; // 162694
[[maybe_unused]] constexpr int kCompressedSizeAlt     = 0x27c4e; // 162894
[[maybe_unused]] constexpr int kCompressedSizeMono    = 0xfc93;  // 64659
constexpr int kCompressedSizeIcon    = 0x448a;  // 17546

static const uint8_t kSigAddFontCompressed[] = {
    0x4C, 0x8B, 0xDC, 0x55, 0x56, 0x57, 0x41, 0x55, 0x41, 0x57, 0x49, 0x8D, 0xAB, 0x48, 0xFF, 0xFF, 0xFF
}; // 17 bytes stolen
static const uint8_t kSigAddFontTTF[] = {
    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0x6C, 0x24, 0x98, 0x48, 0x81, 0xEC, 0x68, 0x01, 0x00, 0x00
};
static const uint8_t kSigAddText[] = {
    0x48, 0x8B, 0xC4, 0x48, 0x89, 0x68, 0x18, 0x56, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x70
}; // 16 bytes stolen
static const uint8_t kSigCalcTextSizeA[] = {
    0x48, 0x8B, 0xC4, 0x53, 0x56, 0x48, 0x81, 0xEC, 0x98, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x9C, 0x24, 0xD8, 0x00, 0x00, 0x00
}; // 20 bytes stolen
static const uint8_t kSigCalcWordWrap[] = {
    0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x10, 0x48, 0x89, 0x68, 0x18, 0x48, 0x89, 0x70, 0x20
}; // 15 bytes stolen

// ============================================================================
// Function pointer typedefs
// ============================================================================

using PFN_AddFontFromMemoryCompressedTTF = void* (*)(
    void* atlas, const void* compressed_data, int compressed_size,
    float size_pixels, const ImFontConfig_173* cfg, const uint16_t* glyph_ranges);

using PFN_AddFontFromMemoryTTF = void* (*)(
    void* atlas, void* font_data, int font_data_size,
    float size_pixels, const ImFontConfig_173* cfg, const uint16_t* glyph_ranges);

using PFN_AddText = void (*)(
    void* draw_list, const void* font, float font_size, const ImVec2* pos,
    uint32_t col, const char* text_begin, const char* text_end,
    float wrap_width, const void* cpu_fine_clip_rect);

// CRITICAL MSVC x64 ABI: ImVec2 has non-trivial ctor, so sret pointer is passed in RDX!
using PFN_CalcTextSizeA = ImVec2* (*)(
    void* font_this, ImVec2* out_ret, float size, float max_width, float wrap_width,
    const char* text_begin, const char* text_end, const char** remaining);

using PFN_CalcWordWrapPositionA = const char* (*)(
    const void* font_this, float scale, const char* text, const char* text_end, float wrap_width);

using PFN_CreateProcessW = BOOL(WINAPI*)(
    LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using PFN_InsertMenuW = BOOL(WINAPI*)(HMENU, UINT, UINT, UINT_PTR, LPCWSTR);
using PFN_InsertMenuItemW = BOOL(WINAPI*)(HMENU, UINT, BOOL, LPCMENUITEMINFOW);
using PFN_Shell_NotifyIconW = BOOL(WINAPI*)(DWORD, PNOTIFYICONDATAW);
using PFN_MessageBoxW = int(WINAPI*)(HWND, LPCWSTR, LPCWSTR, UINT);

// ============================================================================
// Global state
// ============================================================================

static HMODULE g_self_mod = nullptr;
static wchar_t g_self_dll_path[MAX_PATH] = {};
static wchar_t g_self_dir[MAX_PATH] = {};
static wchar_t g_data_dir[MAX_PATH] = {};

static INIT_ONCE g_res_init_once = INIT_ONCE_STATIC_INIT;
static TranslationDict g_dict;
static std::vector<uint16_t> g_cjk_ranges;
static std::vector<uint8_t> g_font_regular;
static std::vector<uint8_t> g_font_bold;

static bool g_log_missing = false;
static CRITICAL_SECTION g_log_lock;
static CRITICAL_SECTION g_missing_lock;
static bool g_locks_ready = false;
static std::unordered_set<std::string> g_seen_missing;
static std::unordered_set<std::string> g_seen_hits;
static std::atomic<int> g_hit_log_count{0};
static std::atomic<bool> g_atlas_verified{false};
static std::atomic<int> g_merged_text_fonts{0};
static std::atomic<int> g_skipped_icon_fonts{0};
static std::atomic<int> g_merge_failures{0};

static std::atomic<bool> g_parsecd_hooked{false};
static uintptr_t g_parsecd_base = 0;
static size_t g_parsecd_size = 0;
static bool g_is_exact_105c_layout = false;

static PFN_AddFontFromMemoryCompressedTTF g_orig_AddFontCompressed = nullptr;
static PFN_AddFontFromMemoryTTF g_fn_AddFontTTF = nullptr;
static PFN_AddText g_orig_AddText = nullptr;
static PFN_CalcTextSizeA g_orig_CalcTextSizeA = nullptr;
static PFN_CalcWordWrapPositionA g_orig_CalcWordWrap = nullptr;

static PFN_CreateProcessW g_orig_CreateProcessW = nullptr;
static PFN_InsertMenuW g_orig_InsertMenuW = nullptr;
static PFN_InsertMenuItemW g_orig_InsertMenuItemW = nullptr;
static PFN_Shell_NotifyIconW g_orig_ShellNotifyIconW = nullptr;
static PFN_MessageBoxW g_orig_MessageBoxW = nullptr;

static void* g_ldr_cookie = nullptr;

// Deferred hook log summary (recorded under loader lock, written later outside loader lock)
static char g_deferred_hook_msg[1024] = {};

// ============================================================================
// Logging & file helpers
// ============================================================================

static void write_log_line(const wchar_t* filename, const char* line) {
    if (!g_locks_ready || !g_data_dir[0]) return;
    wchar_t full[MAX_PATH];
    _snwprintf_s(full, MAX_PATH, _TRUNCATE, L"%s\\%s", g_data_dir, filename);

    EnterCriticalSection(&g_log_lock);
    HANDLE hf = CreateFileW(full, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hf, line, static_cast<DWORD>(std::strlen(line)), &written, nullptr);
        WriteFile(hf, "\r\n", 2, &written, nullptr);
        CloseHandle(hf);
    }
    LeaveCriticalSection(&g_log_lock);
}

static void log_info(const char* fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(msg, sizeof(msg), _TRUNCATE, fmt, ap);
    va_end(ap);

    char line[1152];
    _snprintf_s(line, sizeof(line), _TRUNCATE, "[pid=%lu] %s", GetCurrentProcessId(), msg);
    write_log_line(L"parsec_cn.log", line);
}

static bool load_binary_file(const wchar_t* path, std::vector<uint8_t>& out) {
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(hf);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD read = 0;
    BOOL ok = ReadFile(hf, out.data(), static_cast<DWORD>(out.size()), &read, nullptr);
    CloseHandle(hf);
    if (!ok || read != out.size()) {
        out.clear();
        return false;
    }
    return true;
}

static void ensure_data_dir() {
    wchar_t local_app[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, MAX_PATH);
    if (n > 0 && n < MAX_PATH - 20) {
        _snwprintf_s(g_data_dir, MAX_PATH, _TRUNCATE, L"%s\\Parsec-CN", local_app);
        CreateDirectoryW(g_data_dir, nullptr);
    } else if (g_self_dir[0]) {
        wcsncpy_s(g_data_dir, g_self_dir, _TRUNCATE);
    }
}

static BOOL CALLBACK init_resources_once(PINIT_ONCE, PVOID, PVOID*) {
    ensure_data_dir();

    wchar_t env_val[16] = {};
    wchar_t flag_path[MAX_PATH] = {};
    _snwprintf_s(flag_path, MAX_PATH, _TRUNCATE, L"%s\\debug_missing.flag", g_data_dir);
    if ((GetEnvironmentVariableW(L"PARSEC_CN_LOG_MISSING", env_val, 16) > 0 && env_val[0] == L'1') ||
        GetFileAttributesW(flag_path) != INVALID_FILE_ATTRIBUTES) {
        g_log_missing = true;
    }

    // Load dictionary: first check next to parsec_cn.dll, then %LOCALAPPDATA%\Parsec-CN\zh_CN.json
    wchar_t dict_path[MAX_PATH] = {};
    _snwprintf_s(dict_path, MAX_PATH, _TRUNCATE, L"%s\\zh_CN.json", g_self_dir);
    bool dict_ok = g_dict.load_from_file(dict_path);
    if (!dict_ok && g_data_dir[0]) {
        _snwprintf_s(dict_path, MAX_PATH, _TRUNCATE, L"%s\\zh_CN.json", g_data_dir);
        dict_ok = g_dict.load_from_file(dict_path);
    }

    if (dict_ok) {
        g_cjk_ranges = g_dict.build_cjk_glyph_ranges();
    } else {
        g_cjk_ranges = {0x3000, 0x303F, 0x4E00, 0x9FFF, 0xFF01, 0xFF5E, 0};
    }

    // Load Chinese fonts (Microsoft YaHei Regular & Bold, with fallbacks)
    const wchar_t* reg_candidates[] = {
        L"C:\\Windows\\Fonts\\msyh.ttc",
        L"C:\\Windows\\Fonts\\Deng.ttf",
        L"C:\\Windows\\Fonts\\simhei.ttf",
    };
    const wchar_t* bold_candidates[] = {
        L"C:\\Windows\\Fonts\\msyhbd.ttc",
        L"C:\\Windows\\Fonts\\Dengb.ttf",
        L"C:\\Windows\\Fonts\\msyh.ttc",
        L"C:\\Windows\\Fonts\\simhei.ttf",
    };
    for (const wchar_t* p : reg_candidates) {
        if (load_binary_file(p, g_font_regular)) break;
    }
    for (const wchar_t* p : bold_candidates) {
        if (load_binary_file(p, g_font_bold)) break;
    }

    size_t range_count = g_cjk_ranges.size() > 1 ? (g_cjk_ranges.size() - 1) / 2 : 0;
    log_info("init_resources: dict_ok=%d exact=%zu pat=%zu ranges=%zu font_reg=%zu font_bold=%zu log_missing=%d",
             dict_ok ? 1 : 0, g_dict.exact_count(), g_dict.pattern_count(),
             range_count, g_font_regular.size(), g_font_bold.size(), g_log_missing ? 1 : 0);

    if (g_deferred_hook_msg[0]) {
        log_info("%s", g_deferred_hook_msg);
    }
    return TRUE;
}

inline void ensure_resources_loaded() {
    InitOnceExecuteOnce(&g_res_init_once, init_resources_once, nullptr, nullptr);
}

static void maybe_log_hit(const char* tag, const char* src_begin, const char* src_end, const char* dst) {
    if (!g_log_missing || !src_begin || !dst) return;
    if (g_hit_log_count.load(std::memory_order_relaxed) >= 40) return;
    size_t len = src_end ? static_cast<size_t>(src_end - src_begin) : std::strlen(src_begin);
    if (len == 0 || len > 256) return;

    std::string key(src_begin, len);
    EnterCriticalSection(&g_missing_lock);
    bool inserted = false;
    if (g_seen_hits.size() < 40) {
        inserted = g_seen_hits.insert(key).second;
    }
    LeaveCriticalSection(&g_missing_lock);

    if (inserted) {
        g_hit_log_count.fetch_add(1, std::memory_order_relaxed);
        log_info("[%s] '%s' -> '%s'", tag, key.c_str(), dst);
    }
}

static void maybe_log_missing(const char* text_begin, const char* text_end) {
    if (!g_log_missing || !text_begin) return;
    size_t len = text_end ? static_cast<size_t>(text_end - text_begin) : std::strlen(text_begin);
    if (len < 2 || len > 512) return;

    bool has_alpha = false;
    bool has_cjk = false;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = static_cast<uint8_t>(text_begin[i]);
        if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')) has_alpha = true;
        if (b >= 0xE2 && b <= 0xE9) has_cjk = true;
    }
    if (!has_alpha || has_cjk) return;

    std::string key(text_begin, len);
    EnterCriticalSection(&g_missing_lock);
    bool inserted = false;
    if (g_seen_missing.size() < 4096) {
        inserted = g_seen_missing.insert(key).second;
    }
    LeaveCriticalSection(&g_missing_lock);

    if (inserted) {
        // Escape newlines for readable single-line log
        std::string esc;
        esc.reserve(key.size() + 8);
        for (char ch : key) {
            if (ch == '\n') esc += "\\n";
            else if (ch == '\r') esc += "\\r";
            else esc.push_back(ch);
        }
        write_log_line(L"missing.log", esc.c_str());
    }
}

// ============================================================================
// UTF-16 <-> UTF-8 helpers for Win32 menus / notifications / MessageBox
// ============================================================================

static std::wstring translate_utf16(LPCWSTR wstr, const char* hit_tag = nullptr) {
    if (!wstr || !wstr[0]) return {};
    int u8len = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (u8len <= 1) return {};
    std::string u8(static_cast<size_t>(u8len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, u8.data(), u8len, nullptr, nullptr);

    const char* tr = g_dict.translate(u8.data(), u8.data() + u8.size());
    if (!tr) {
        maybe_log_missing(u8.data(), u8.data() + u8.size());
        return {};
    }
    if (hit_tag) {
        maybe_log_hit(hit_tag, u8.data(), u8.data() + u8.size(), tr);
    }

    int wlen = MultiByteToWideChar(CP_UTF8, 0, tr, -1, nullptr, 0);
    if (wlen <= 1) return {};
    std::wstring out(static_cast<size_t>(wlen - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, tr, -1, out.data(), wlen);
    return out;
}

// ============================================================================
// ImGui Hooks
// ============================================================================

static void* hook_AddFontFromMemoryCompressedTTF(
    void* atlas,
    const void* compressed_data,
    int compressed_size,
    float size_pixels,
    const ImFontConfig_173* cfg,
    const uint16_t* glyph_ranges) {

    ensure_resources_loaded();

    bool already_merge = (cfg && cfg->MergeMode != 0);
    void* font = g_orig_AddFontCompressed(atlas, compressed_data, compressed_size, size_pixels, cfg, glyph_ranges);
    if (!font) {
        return font;
    }

    // Never merge into icon font or already-merged font configs
    if (glyph_ranges != nullptr || compressed_size == kCompressedSizeIcon || already_merge) {
        int skipped = g_skipped_icon_fonts.fetch_add(1, std::memory_order_relaxed) + 1;
        log_info("font_skip#%d: size=0x%x px=%.1f ranges=%p merge=%d",
                 skipped, compressed_size, size_pixels, glyph_ranges, already_merge ? 1 : 0);
        return font;
    }

    if (!g_fn_AddFontTTF || g_cjk_ranges.size() <= 1) {
        g_merge_failures.fetch_add(1, std::memory_order_relaxed);
        return font;
    }

    const std::vector<uint8_t>& font_buf =
        (compressed_size == kCompressedSizeBold && !g_font_bold.empty()) ? g_font_bold : g_font_regular;
    if (font_buf.empty()) {
        g_merge_failures.fetch_add(1, std::memory_order_relaxed);
        return font;
    }

    ImFontConfig_173 mcfg;
    init_font_config(mcfg);
    // AddFontFromMemoryTTF asserts font_cfg.FontData == NULL and fills FontData/FontDataSize from args 2 & 3.
    mcfg.FontData = nullptr;
    mcfg.FontDataSize = 0;
    mcfg.FontDataOwnedByAtlas = 0; // CRITICAL: forces ImGui to copy into its own heap and avoid cross-CRT IM_FREE
    mcfg.FontNo = 0;
    mcfg.SizePixels = size_pixels;
    mcfg.OversampleH = 1;
    mcfg.OversampleV = 1;
    mcfg.PixelSnapH = 1;
    mcfg.MergeMode = 1;
    mcfg.GlyphRanges = g_cjk_ranges.data();

    void* merged = g_fn_AddFontTTF(atlas, const_cast<uint8_t*>(font_buf.data()), static_cast<int>(font_buf.size()), size_pixels, &mcfg, g_cjk_ranges.data());
    if (merged) {
        int cnt = g_merged_text_fonts.fetch_add(1, std::memory_order_relaxed) + 1;
        log_info("font_merge#%d: src_size=0x%x px=%.1f bold=%d merged=%p (skipped_icons=%d)",
                 cnt, compressed_size, size_pixels,
                 (compressed_size == kCompressedSizeBold) ? 1 : 0, merged,
                 g_skipped_icon_fonts.load(std::memory_order_relaxed));
    } else {
        int fail = g_merge_failures.fetch_add(1, std::memory_order_relaxed) + 1;
        log_info("font_merge_FAIL#%d: src_size=0x%x px=%.1f", fail, compressed_size, size_pixels);
    }
    return font;
}

inline bool is_in_parsecd_image(const void* ptr) {
    uintptr_t p = reinterpret_cast<uintptr_t>(ptr);
    return p >= g_parsecd_base && p < g_parsecd_base + g_parsecd_size;
}

static void hook_AddText(
    void* draw_list,
    const void* font,
    float font_size,
    const ImVec2* pos,
    uint32_t col,
    const char* text_begin,
    const char* text_end,
    float wrap_width,
    const void* cpu_fine_clip_rect) {

    ensure_resources_loaded();

    if (text_begin && text_begin != text_end) {
        bool skip = false;
        if (g_is_exact_105c_layout) {
            uintptr_t ret_rva = reinterpret_cast<uintptr_t>(__builtin_return_address(0)) - g_parsecd_base;
            if (ret_rva >= kRvaInputTextExStart && ret_rva < kRvaInputTextExEnd) {
                // Inside InputTextEx: translate static placeholder hints in .rdata, skip user input buffers.
                if (!is_in_parsecd_image(text_begin)) {
                    skip = true;
                }
            }
        }
        if (!skip) {
            const char* tr = g_dict.translate(text_begin, text_end);
            if (tr) {
                if (font && !g_atlas_verified.exchange(true, std::memory_order_relaxed)) {
                    auto fb = reinterpret_cast<const uint8_t*>(font);
                    int idx_size = *reinterpret_cast<const int*>(fb + 0x00);
                    const float* idx_data = *reinterpret_cast<const float* const*>(fb + 0x08);
                    float fallback = *reinterpret_cast<const float*>(fb + 0x10);
                    float adv_7535 = (idx_data && idx_size > 0x7535) ? idx_data[0x7535] : -1.0f;
                    float adv_8bbe = (idx_data && idx_size > 0x8BBE) ? idx_data[0x8BBE] : -1.0f;
                    log_info("atlas_verify: font=%p idx_size=%d fallback=%.2f adv_U7535=%.2f adv_U8BBE=%.2f merged=%d skipped=%d",
                             font, idx_size, fallback, adv_7535, adv_8bbe,
                             g_merged_text_fonts.load(std::memory_order_relaxed),
                             g_skipped_icon_fonts.load(std::memory_order_relaxed));
                }
                maybe_log_hit("hit", text_begin, text_end, tr);
                g_orig_AddText(draw_list, font, font_size, pos, col, tr, nullptr, wrap_width, cpu_fine_clip_rect);
                return;
            }
            maybe_log_missing(text_begin, text_end);
        }
    }

    g_orig_AddText(draw_list, font, font_size, pos, col, text_begin, text_end, wrap_width, cpu_fine_clip_rect);
}

static ImVec2* hook_CalcTextSizeA(
    void* font_this,
    ImVec2* out_ret,
    float size,
    float max_width,
    float wrap_width,
    const char* text_begin,
    const char* text_end,
    const char** remaining) {

    ensure_resources_loaded();

    if (text_begin && text_begin != text_end && remaining == nullptr) {
        const char* tr = g_dict.translate(text_begin, text_end);
        if (tr) {
            return g_orig_CalcTextSizeA(font_this, out_ret, size, max_width, wrap_width, tr, nullptr, nullptr);
        }
    }
    return g_orig_CalcTextSizeA(font_this, out_ret, size, max_width, wrap_width, text_begin, text_end, remaining);
}

// UTF-8 decoder matching ImGui's ImTextCharFromUtf8
static int utf8_decode_char(uint32_t* out_char, const char* in_text, const char* in_text_end) {
    const uint8_t* s = reinterpret_cast<const uint8_t*>(in_text);
    uint8_t c0 = s[0];
    if (c0 < 0x80) {
        *out_char = c0;
        return 1;
    }
    if ((c0 & 0xE0) == 0xC0) {
        if (in_text_end && in_text + 2 > in_text_end) { *out_char = 0xFFFD; return 1; }
        uint8_t c1 = s[1];
        if ((c1 & 0xC0) != 0x80) { *out_char = 0xFFFD; return 1; }
        *out_char = ((c0 & 0x1F) << 6) | (c1 & 0x3F);
        return 2;
    }
    if ((c0 & 0xF0) == 0xE0) {
        if (in_text_end && in_text + 3 > in_text_end) { *out_char = 0xFFFD; return 1; }
        uint8_t c1 = s[1], c2 = s[2];
        if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) { *out_char = 0xFFFD; return 1; }
        *out_char = ((c0 & 0x0F) << 12) | ((c1 & 0x3F) << 6) | (c2 & 0x3F);
        return 3;
    }
    if ((c0 & 0xF8) == 0xF0) {
        if (in_text_end && in_text + 4 > in_text_end) { *out_char = 0xFFFD; return 1; }
        uint8_t c1 = s[1], c2 = s[2], c3 = s[3];
        if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) { *out_char = 0xFFFD; return 1; }
        *out_char = ((c0 & 0x07) << 18) | ((c1 & 0x3F) << 12) | ((c2 & 0x3F) << 6) | (c3 & 0x3F);
        return 4;
    }
    *out_char = 0xFFFD;
    return 1;
}

inline bool is_cjk_wrap_char(uint32_t cp) {
    return (cp >= 0x2E80 && cp <= 0x9FFF) ||
           (cp >= 0xF900 && cp <= 0xFAFF) ||
           (cp >= 0xFF00 && cp <= 0xFFEF);
}

inline bool is_no_line_start_punct(uint32_t cp) {
    switch (cp) {
        case 0x2019: case 0x201D: case 0x2026: // ’ ” …
        case 0x3001: case 0x3002:              // 、 。
        case 0x3009: case 0x300B: case 0x300D: case 0x300F: case 0x3011: // 〉 》 」 』 】
        case 0xFF01: case 0xFF09: case 0xFF0C: case 0xFF0E: // ！ ） ， ．
        case 0xFF1A: case 0xFF1B: case 0xFF1F:              // ： ； ？
        case ',': case '.': case ':': case ';': case '!': case '?': case ')': case ']':
            return true;
        default:
            return false;
    }
}

static const char* hook_CalcWordWrapPositionA(
    const void* font_this,
    float scale,
    const char* text,
    const char* text_end,
    float wrap_width) {

    if (!font_this || !text || text == text_end || scale <= 0.0f) {
        return text;
    }

    auto fbase = reinterpret_cast<const uint8_t*>(font_this);
    const int index_size = *reinterpret_cast<const int*>(fbase + 0x00);
    const float* index_data = *reinterpret_cast<const float* const*>(fbase + 0x08);
    const float fallback_adv = *reinterpret_cast<const float*>(fbase + 0x10);

    float line_width = 0.0f;
    float word_width = 0.0f;
    float blank_width = 0.0f;
    const float scaled_wrap = wrap_width / scale;

    const char* word_end = text;
    const char* prev_word_end = nullptr;
    bool inside_word = true;

    const char* s = text;
    while ((!text_end && *s != '\0') || (text_end && s < text_end)) {
        uint32_t c = static_cast<uint8_t>(*s);
        const char* next_s = nullptr;
        if (c < 0x80) {
            next_s = s + 1;
        } else {
            next_s = s + utf8_decode_char(&c, s, text_end);
        }
        if (c == 0) break;

        if (c < 32) {
            if (c == '\n') {
                line_width = word_width = blank_width = 0.0f;
                prev_word_end = nullptr;
                word_end = next_s;
                inside_word = true;
                s = next_s;
                continue;
            }
            if (c == '\r') {
                s = next_s;
                continue;
            }
        }

        const float char_width = (static_cast<int>(c) < index_size && index_data) ? index_data[c] : fallback_adv;
        const bool is_space = (c == ' ' || c == '\t' || c == 0x3000);

        if (is_space) {
            if (inside_word) {
                line_width += blank_width;
                blank_width = 0.0f;
                word_end = s;
            }
            blank_width += char_width;
            inside_word = false;
        } else {
            // Allow line break before CJK ideograph/punctuation (except forbidden line-start punctuation)
            if (is_cjk_wrap_char(c) && !is_no_line_start_punct(c) && s > text) {
                if (inside_word && word_width > 0.0f) {
                    if (line_width + word_width <= scaled_wrap) {
                        line_width += word_width + blank_width;
                        blank_width = 0.0f;
                        word_width = 0.0f;
                        prev_word_end = s;
                    }
                } else if (!inside_word) {
                    line_width += blank_width;
                    blank_width = 0.0f;
                    prev_word_end = word_end;
                }
                word_width += char_width;
                word_end = next_s;
                inside_word = true;
                if (line_width + word_width > scaled_wrap) {
                    if (line_width > 0.0f && prev_word_end != nullptr) {
                        return prev_word_end;
                    }
                    return (s > text) ? s : next_s;
                }
                s = next_s;
                continue;
            }

            word_width += char_width;
            if (inside_word) {
                word_end = next_s;
            } else {
                prev_word_end = word_end;
                line_width += word_width + blank_width;
                blank_width = 0.0f;
                word_width = 0.0f;
                word_end = next_s;
                inside_word = true;
            }

            if (line_width + word_width > scaled_wrap) {
                if (line_width > 0.0f && prev_word_end != nullptr) {
                    return prev_word_end;
                }
                if (prev_word_end != nullptr && prev_word_end > text) {
                    return prev_word_end;
                }
                return (s == text) ? next_s : s;
            }
        }
        s = next_s;
    }

    return s;
}

// ============================================================================
// Win32 Process & UI Hooks
// ============================================================================

static bool wcs_icontains(LPCWSTR haystack, LPCWSTR needle) {
    if (!haystack || !needle) return false;
    size_t hlen = std::wcslen(haystack);
    size_t nlen = std::wcslen(needle);
    if (nlen == 0 || hlen < nlen) return false;
    for (size_t i = 0; i <= hlen - nlen; ++i) {
        if (_wcsnicmp(haystack + i, needle, nlen) == 0) return true;
    }
    return false;
}

static bool inject_self_into_process(HANDLE hProcess) {
    if (!g_self_dll_path[0]) return false;
    size_t bytes = (std::wcslen(g_self_dll_path) + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(hProcess, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) return false;

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProcess, remote, g_self_dll_path, bytes, &written) || written != bytes) {
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
        return false;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    auto pLoadLib = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(k32, "LoadLibraryW"));
    HANDLE hThread = CreateRemoteThread(hProcess, nullptr, 0, pLoadLib, remote, 0, nullptr);
    if (!hThread) {
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
        return false;
    }
    WaitForSingleObject(hThread, 10000);
    CloseHandle(hThread);
    VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
    return true;
}

static BOOL WINAPI hook_CreateProcessW(
    LPCWSTR lpApplicationName,
    LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles,
    DWORD dwCreationFlags,
    LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory,
    LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {

    const bool is_parsec_child =
        wcs_icontains(lpApplicationName, L"parsecd.exe") ||
        wcs_icontains(lpCommandLine, L"parsecd.exe") ||
        wcs_icontains(lpCommandLine, L"PARSEC_IPC_");

    const bool caller_suspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD flags = dwCreationFlags;
    if (is_parsec_child) {
        flags |= CREATE_SUSPENDED;
    }

    BOOL ok = g_orig_CreateProcessW(
        lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
        bInheritHandles, flags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);

    if (ok && is_parsec_child && lpProcessInformation) {
        bool inj_ok = inject_self_into_process(lpProcessInformation->hProcess);
        ensure_resources_loaded();
        log_info("CreateProcessW child pid=%lu injected=%d", lpProcessInformation->dwProcessId, inj_ok ? 1 : 0);
        if (!caller_suspended && lpProcessInformation->hThread) {
            ResumeThread(lpProcessInformation->hThread);
        }
    }
    return ok;
}

static BOOL WINAPI hook_InsertMenuW(HMENU hMenu, UINT uPosition, UINT uFlags, UINT_PTR uIDNewItem, LPCWSTR lpNewItem) {
    ensure_resources_loaded();
    if (!(uFlags & (MF_BITMAP | MF_OWNERDRAW | MF_SEPARATOR)) && lpNewItem) {
        std::wstring tr = translate_utf16(lpNewItem, "tray_hit");
        if (!tr.empty()) {
            return g_orig_InsertMenuW(hMenu, uPosition, uFlags, uIDNewItem, tr.c_str());
        }
    }
    return g_orig_InsertMenuW(hMenu, uPosition, uFlags, uIDNewItem, lpNewItem);
}

static BOOL WINAPI hook_InsertMenuItemW(HMENU hMenu, UINT item, BOOL fByPosition, LPCMENUITEMINFOW lpmi) {
    ensure_resources_loaded();
    if (lpmi && lpmi->dwTypeData &&
        ((lpmi->fMask & MIIM_STRING) || ((lpmi->fMask & MIIM_TYPE) && lpmi->fType == MFT_STRING))) {
        std::wstring tr = translate_utf16(lpmi->dwTypeData, "tray_hit");
        if (!tr.empty()) {
            MENUITEMINFOW copy = *lpmi;
            copy.dwTypeData = const_cast<LPWSTR>(tr.c_str());
            copy.cch = static_cast<UINT>(tr.size());
            return g_orig_InsertMenuItemW(hMenu, item, fByPosition, &copy);
        }
    }
    return g_orig_InsertMenuItemW(hMenu, item, fByPosition, lpmi);
}

static BOOL WINAPI hook_Shell_NotifyIconW(DWORD dwMessage, PNOTIFYICONDATAW lpData) {
    ensure_resources_loaded();
    if (lpData && lpData->cbSize >= sizeof(NOTIFYICONDATAW) &&
        (lpData->uFlags & (NIF_TIP | NIF_INFO))) {
        NOTIFYICONDATAW copy = *lpData;
        bool changed = false;
        if ((copy.uFlags & NIF_TIP) && copy.szTip[0]) {
            std::wstring tr = translate_utf16(copy.szTip);
            if (!tr.empty()) {
                wcsncpy_s(copy.szTip, tr.c_str(), _TRUNCATE);
                changed = true;
            }
        }
        if ((copy.uFlags & NIF_INFO)) {
            if (copy.szInfo[0]) {
                std::wstring tr = translate_utf16(copy.szInfo);
                if (!tr.empty()) {
                    wcsncpy_s(copy.szInfo, tr.c_str(), _TRUNCATE);
                    changed = true;
                }
            }
            if (copy.szInfoTitle[0]) {
                std::wstring tr = translate_utf16(copy.szInfoTitle);
                if (!tr.empty()) {
                    wcsncpy_s(copy.szInfoTitle, tr.c_str(), _TRUNCATE);
                    changed = true;
                }
            }
        }
        if (changed) {
            return g_orig_ShellNotifyIconW(dwMessage, &copy);
        }
    }
    return g_orig_ShellNotifyIconW(dwMessage, lpData);
}

static int WINAPI hook_MessageBoxW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType) {
    ensure_resources_loaded();
    std::wstring tr_text = translate_utf16(lpText);
    std::wstring tr_cap = translate_utf16(lpCaption);
    return g_orig_MessageBoxW(
        hWnd,
        tr_text.empty() ? lpText : tr_text.c_str(),
        tr_cap.empty() ? lpCaption : tr_cap.c_str(),
        uType);
}

// ============================================================================
// parsecd-*.dll hook installation & LdrRegisterDllNotification
// ============================================================================

static void on_parsecd_dll_loaded(HMODULE hMod) {
    if (!hMod || g_parsecd_hooked.exchange(true)) return;

    g_parsecd_base = reinterpret_cast<uintptr_t>(hMod);
    g_parsecd_size = get_image_size(hMod);

    bool fb1 = false, fb2 = false, fb3 = false, fb4 = false, fb5 = false;
    void* fn_add_font_comp = resolve_func_with_fallback(hMod, kRvaAddFontFromMemoryCompressedTTF, kSigAddFontCompressed, sizeof(kSigAddFontCompressed), &fb1);
    void* fn_add_font_ttf  = resolve_func_with_fallback(hMod, kRvaAddFontFromMemoryTTF, kSigAddFontTTF, sizeof(kSigAddFontTTF), &fb2);
    void* fn_add_text      = resolve_func_with_fallback(hMod, kRvaAddText, kSigAddText, sizeof(kSigAddText), &fb3);
    void* fn_calc_size     = resolve_func_with_fallback(hMod, kRvaCalcTextSizeA, kSigCalcTextSizeA, sizeof(kSigCalcTextSizeA), &fb4);
    void* fn_calc_wrap     = resolve_func_with_fallback(hMod, kRvaCalcWordWrapPositionA, kSigCalcWordWrap, sizeof(kSigCalcWordWrap), &fb5);

    g_is_exact_105c_layout = (!fb1 && !fb2 && !fb3 && !fb4 && !fb5 && fn_add_text != nullptr);
    g_fn_AddFontTTF = reinterpret_cast<PFN_AddFontFromMemoryTTF>(fn_add_font_ttf);

    bool h1 = install_inline_hook(fn_add_font_comp, reinterpret_cast<void*>(hook_AddFontFromMemoryCompressedTTF), 17, reinterpret_cast<void**>(&g_orig_AddFontCompressed));
    bool h2 = install_inline_hook(fn_add_text, reinterpret_cast<void*>(hook_AddText), 16, reinterpret_cast<void**>(&g_orig_AddText));
    bool h3 = install_inline_hook(fn_calc_size, reinterpret_cast<void*>(hook_CalcTextSizeA), 20, reinterpret_cast<void**>(&g_orig_CalcTextSizeA));
    bool h4 = install_inline_hook(fn_calc_wrap, reinterpret_cast<void*>(hook_CalcWordWrapPositionA), 15, reinterpret_cast<void**>(&g_orig_CalcWordWrap));

    bool i1 = hook_iat(hMod, "KERNEL32.dll", "CreateProcessW", reinterpret_cast<void*>(hook_CreateProcessW), reinterpret_cast<void**>(&g_orig_CreateProcessW));
    bool i2 = hook_iat(hMod, "USER32.dll", "InsertMenuW", reinterpret_cast<void*>(hook_InsertMenuW), reinterpret_cast<void**>(&g_orig_InsertMenuW));
    bool i3 = hook_iat(hMod, "USER32.dll", "InsertMenuItemW", reinterpret_cast<void*>(hook_InsertMenuItemW), reinterpret_cast<void**>(&g_orig_InsertMenuItemW));
    bool i4 = hook_iat(hMod, "SHELL32.dll", "Shell_NotifyIconW", reinterpret_cast<void*>(hook_Shell_NotifyIconW), reinterpret_cast<void**>(&g_orig_ShellNotifyIconW));
    bool i5 = hook_iat(hMod, "USER32.dll", "MessageBoxW", reinterpret_cast<void*>(hook_MessageBoxW), reinterpret_cast<void**>(&g_orig_MessageBoxW));

    _snprintf_s(
        g_deferred_hook_msg, sizeof(g_deferred_hook_msg), _TRUNCATE,
        "parsecd hooked base=0x%llx size=0x%zx exact_105c=%d inline=[font:%d,ttf:%d,add:%d,calc:%d,wrap:%d] iat=[cp:%d,menu:%d,mi:%d,tray:%d,mb:%d]",
        static_cast<unsigned long long>(g_parsecd_base), g_parsecd_size, g_is_exact_105c_layout ? 1 : 0,
        h1 ? 1 : 0, fn_add_font_ttf ? 1 : 0, h2 ? 1 : 0, h3 ? 1 : 0, h4 ? 1 : 0,
        i1 ? 1 : 0, i2 ? 1 : 0, i3 ? 1 : 0, i4 ? 1 : 0, i5 ? 1 : 0);
}

struct UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct LDR_DLL_LOADED_NOTIFICATION_DATA_T {
    ULONG Flags;
    const UNICODE_STRING_T* FullDllName;
    const UNICODE_STRING_T* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};

struct LDR_DATA_TABLE_ENTRY_MIN_T {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING_T FullDllName;
    UNICODE_STRING_T BaseDllName;
};

static_assert(offsetof(LDR_DATA_TABLE_ENTRY_MIN_T, BaseDllName) == 0x58, "LDR_DATA_TABLE_ENTRY BaseDllName offset mismatch");

using PLDR_DLL_NOTIFICATION_FUNCTION = VOID(CALLBACK*)(ULONG Reason, const LDR_DLL_LOADED_NOTIFICATION_DATA_T* Data, PVOID Context);
using PFN_LdrRegisterDllNotification = LONG(NTAPI*)(ULONG Flags, PLDR_DLL_NOTIFICATION_FUNCTION Func, PVOID Context, PVOID* Cookie);
using PLDR_ENUM_CALLBACK = VOID(NTAPI*)(const LDR_DATA_TABLE_ENTRY_MIN_T* ModuleInformation, PVOID Parameter, BOOLEAN* Stop);
using PFN_LdrEnumerateLoadedModules = LONG(NTAPI*)(ULONG ReservedFlag, PLDR_ENUM_CALLBACK EnumProc, PVOID Context);

inline bool is_parsecd_dll_name(const wchar_t* buf, size_t chars) {
    if (!buf || chars < 11) return false;
    return _wcsnicmp(buf, L"parsecd", 7) == 0 && _wcsnicmp(buf + chars - 4, L".dll", 4) == 0;
}

static VOID NTAPI enum_loaded_mod_cb(const LDR_DATA_TABLE_ENTRY_MIN_T* mod, PVOID, BOOLEAN* stop) {
    if (!mod || !mod->BaseDllName.Buffer || !mod->DllBase) return;
    size_t chars = mod->BaseDllName.Length / sizeof(wchar_t);
    if (is_parsecd_dll_name(mod->BaseDllName.Buffer, chars)) {
        on_parsecd_dll_loaded(reinterpret_cast<HMODULE>(mod->DllBase));
        if (stop) *stop = TRUE;
    }
}

static VOID CALLBACK ldr_dll_callback(ULONG reason, const LDR_DLL_LOADED_NOTIFICATION_DATA_T* data, PVOID) {
    if (!data || !data->BaseDllName || !data->BaseDllName->Buffer) return;
    size_t chars = data->BaseDllName->Length / sizeof(wchar_t);
    if (is_parsecd_dll_name(data->BaseDllName->Buffer, chars)) {
        if (reason == 1) {
            on_parsecd_dll_loaded(reinterpret_cast<HMODULE>(data->DllBase));
        } else if (reason == 2 && reinterpret_cast<uintptr_t>(data->DllBase) == g_parsecd_base) {
            g_parsecd_hooked.store(false);
        }
    }
}

} // namespace parsec_cn

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    using namespace parsec_cn;
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        g_self_mod = hModule;

        InitializeCriticalSection(&g_log_lock);
        InitializeCriticalSection(&g_missing_lock);
        g_locks_ready = true;

        GetModuleFileNameW(hModule, g_self_dll_path, MAX_PATH);
        wcsncpy_s(g_self_dir, g_self_dll_path, _TRUNCATE);
        if (wchar_t* slash = wcsrchr(g_self_dir, L'\\')) {
            *slash = L'\0';
        }

        // Hook host executable (parsecd.exe) IAT
        HMODULE hExe = GetModuleHandleW(nullptr);
        hook_iat(hExe, "KERNEL32.dll", "CreateProcessW", reinterpret_cast<void*>(hook_CreateProcessW), reinterpret_cast<void**>(&g_orig_CreateProcessW));
        hook_iat(hExe, "USER32.dll", "MessageBoxW", reinterpret_cast<void*>(hook_MessageBoxW), reinterpret_cast<void**>(&g_orig_MessageBoxW));

        // Listen for parsecd-*.dll load & scan any already-mapped parsecd*.dll
        HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        if (hNtdll) {
            auto reg = reinterpret_cast<PFN_LdrRegisterDllNotification>(
                GetProcAddress(hNtdll, "LdrRegisterDllNotification"));
            if (reg) {
                reg(0, ldr_dll_callback, nullptr, &g_ldr_cookie);
            }
            auto enum_mods = reinterpret_cast<PFN_LdrEnumerateLoadedModules>(
                GetProcAddress(hNtdll, "LdrEnumerateLoadedModules"));
            if (enum_mods) {
                enum_mods(0, enum_loaded_mod_cb, nullptr);
            }
        }
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        if (g_locks_ready) {
            DeleteCriticalSection(&g_missing_lock);
            DeleteCriticalSection(&g_log_lock);
            g_locks_ready = false;
        }
    }
    return TRUE;
}
