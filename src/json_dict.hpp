#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace parsec_cn {

class TranslationDict {
public:
    bool load_from_file(const wchar_t* path);
    bool is_loaded() const { return loaded_; }

    // Translate [text_begin, text_end). If text_end == nullptr, uses strlen(text_begin).
    // Returns pointer to null-terminated UTF-8 translated string, or nullptr if no translation found.
    // Pattern results are stored in a thread-local ring buffer; exact matches return static arena pointers.
    const char* translate(const char* text_begin, const char* text_end = nullptr, int depth = 0) const;

    // Exact-match only lookup.
    const char* lookup_exact(const char* text, size_t len) const;

    // Build sorted, merged ImGui glyph range pairs [start, end, ..., 0] for all non-ASCII BMP characters
    // used in translations + common CJK punctuation.
    std::vector<uint16_t> build_cjk_glyph_ranges() const;

    size_t exact_count() const { return exact_count_; }
    size_t pattern_count() const { return patterns_.size(); }

private:
    enum class TokKind : uint8_t {
        Literal,
        Str,    // %s
        Signed, // %d
        Unsigned,// %u
        Hex,    // %x / %X
        Float   // %f
    };

    struct PatSeg {
        TokKind kind;
        std::string lit; // when kind == Literal
    };

    struct PatRule {
        std::vector<PatSeg> segs;
        std::string replacement;
        char first_char = 0; // non-zero if segs[0] is non-empty Literal
    };

    struct HashSlot {
        uint64_t hash = 0;
        uint32_t key_off = 0;
        uint32_t key_len = 0;
        uint32_t val_off = 0;
        bool occupied = false;
    };

    bool loaded_ = false;
    size_t exact_count_ = 0;
    std::string key_arena_;
    std::string val_arena_;
    std::vector<HashSlot> table_;

    std::vector<PatRule> patterns_;
    std::vector<size_t> bucket_by_char_[256];
    std::vector<size_t> wildcard_patterns_;

    void insert_exact(const std::string& key, const std::string& val);
    void compile_pattern(const std::string& pat, const std::string& rep);
    const char* match_patterns(const char* text, size_t len, int depth) const;
};

} // namespace parsec_cn
