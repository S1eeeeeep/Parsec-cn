#include "json_dict.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstring>

namespace parsec_cn {

namespace {

// Static atomic ring buffer avoids MinGW emutls issues in remotely injected DLLs.
constexpr uint32_t kRingSlots = 64;
constexpr size_t kRingSlotSize = 2048;
alignas(16) static char g_ring[kRingSlots][kRingSlotSize];
static std::atomic<uint32_t> g_ring_idx{0};

inline char* alloc_ring_slot() {
    uint32_t idx = g_ring_idx.fetch_add(1, std::memory_order_relaxed) & (kRingSlots - 1);
    return g_ring[idx];
}

inline uint64_t fnv1a_64(const char* data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint8_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h ? h : 1;
}

inline void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

inline int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline bool parse_hex4(const char* p, const char* end, uint32_t& out) {
    if (end - p < 4) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        int d = hex_val(p[i]);
        if (d < 0) return false;
        v = (v << 4) | static_cast<uint32_t>(d);
    }
    out = v;
    return true;
}

class JsonCursor {
public:
    JsonCursor(const char* p, const char* end) : p_(p), end_(end) {}

    void skip_ws() {
        while (p_ < end_) {
            char c = *p_;
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++p_;
            } else {
                break;
            }
        }
    }

    bool consume(char ch) {
        skip_ws();
        if (p_ < end_ && *p_ == ch) {
            ++p_;
            return true;
        }
        return false;
    }

    char peek() {
        skip_ws();
        return p_ < end_ ? *p_ : '\0';
    }

    bool parse_string(std::string& out) {
        out.clear();
        skip_ws();
        if (p_ >= end_ || *p_ != '"') return false;
        ++p_;
        while (p_ < end_) {
            char c = *p_++;
            if (c == '"') return true;
            if (c == '\\') {
                if (p_ >= end_) return false;
                char e = *p_++;
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!parse_hex4(p_, end_, cp)) return false;
                        p_ += 4;
                        if (cp >= 0xD800 && cp <= 0xDBFF && end_ - p_ >= 6 && p_[0] == '\\' && p_[1] == 'u') {
                            uint32_t lo = 0;
                            if (parse_hex4(p_ + 2, end_, lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                                p_ += 6;
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                            }
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool skip_value() {
        skip_ws();
        if (p_ >= end_) return false;
        char c = *p_;
        if (c == '"') {
            std::string dummy;
            return parse_string(dummy);
        }
        if (c == '{') {
            ++p_;
            if (consume('}')) return true;
            std::string k;
            while (true) {
                if (!parse_string(k)) return false;
                if (!consume(':')) return false;
                if (!skip_value()) return false;
                if (consume('}')) return true;
                if (!consume(',')) return false;
            }
        }
        if (c == '[') {
            ++p_;
            if (consume(']')) return true;
            while (true) {
                if (!skip_value()) return false;
                if (consume(']')) return true;
                if (!consume(',')) return false;
            }
        }
        while (p_ < end_) {
            char ch = *p_;
            if (ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                return true;
            }
            ++p_;
        }
        return true;
    }

private:
    const char* p_;
    const char* end_;
};

// Check whether text already contains CJK or is purely non-ASCII / non-letter symbols.
inline bool should_skip_translation(const char* text, size_t len) {
    if (!text || len == 0) return true;
    bool has_ascii_alnum = false;
    size_t i = 0;
    while (i < len) {
        uint8_t b = static_cast<uint8_t>(text[i]);
        if (b < 0x80) {
            if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')) {
                has_ascii_alnum = true;
            }
            ++i;
            continue;
        }
        uint32_t cp = 0;
        size_t adv = 1;
        if ((b & 0xE0) == 0xC0 && i + 1 < len) {
            cp = ((b & 0x1F) << 6) | (static_cast<uint8_t>(text[i + 1]) & 0x3F);
            adv = 2;
        } else if ((b & 0xF0) == 0xE0 && i + 2 < len) {
            cp = ((b & 0x0F) << 12) |
                 ((static_cast<uint8_t>(text[i + 1]) & 0x3F) << 6) |
                 (static_cast<uint8_t>(text[i + 2]) & 0x3F);
            adv = 3;
        } else if ((b & 0xF8) == 0xF0 && i + 3 < len) {
            cp = ((b & 0x07) << 18) |
                 ((static_cast<uint8_t>(text[i + 1]) & 0x3F) << 12) |
                 ((static_cast<uint8_t>(text[i + 2]) & 0x3F) << 6) |
                 (static_cast<uint8_t>(text[i + 3]) & 0x3F);
            adv = 4;
        }
        // Already contains CJK ideographs or CJK punctuation / fullwidth forms -> skip!
        if ((cp >= 0x2E80 && cp <= 0x9FFF) ||
            (cp >= 0xF900 && cp <= 0xFAFF) ||
            (cp >= 0xFF00 && cp <= 0xFFEF)) {
            return true;
        }
        // PUA icons (0xEA00..0xEAFF) followed by English label MUST NOT be skipped!
        i += adv;
    }
    return !has_ascii_alnum;
}

struct CaptureView {
    const char* ptr = nullptr;
    size_t len = 0;
    bool is_str = false;
};

inline bool is_digit(char c) { return c >= '0' && c <= '9'; }
inline bool is_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

} // namespace

bool TranslationDict::load_from_file(const wchar_t* path) {
    loaded_ = false;
    exact_count_ = 0;
    key_arena_.clear();
    val_arena_.clear();
    table_.clear();
    patterns_.clear();
    for (auto& b : bucket_by_char_) b.clear();
    wildcard_patterns_.clear();

    HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart <= 0 || fileSize.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(hFile);
        return false;
    }

    std::string raw(static_cast<size_t>(fileSize.QuadPart), '\0');
    DWORD bytesRead = 0;
    BOOL ok = ReadFile(hFile, raw.data(), static_cast<DWORD>(raw.size()), &bytesRead, nullptr);
    CloseHandle(hFile);
    if (!ok || bytesRead != raw.size()) {
        return false;
    }

    const char* p = raw.data();
    const char* end = p + raw.size();
    // Strip UTF-8 BOM if present
    if (raw.size() >= 3 &&
        static_cast<uint8_t>(p[0]) == 0xEF &&
        static_cast<uint8_t>(p[1]) == 0xBB &&
        static_cast<uint8_t>(p[2]) == 0xBF) {
        p += 3;
    }

    std::vector<std::pair<std::string, std::string>> exact_pairs;
    exact_pairs.reserve(1024);

    JsonCursor cur(p, end);
    if (!cur.consume('{')) return false;
    if (cur.peek() != '}') {
        std::string top_key;
        while (true) {
            if (!cur.parse_string(top_key)) return false;
            if (!cur.consume(':')) return false;

            if (top_key == "exact") {
                if (!cur.consume('{')) return false;
                if (cur.peek() != '}') {
                    std::string k, v;
                    while (true) {
                        if (!cur.parse_string(k)) return false;
                        if (!cur.consume(':')) return false;
                        if (!cur.parse_string(v)) return false;
                        if (!k.empty() && !v.empty()) {
                            exact_pairs.emplace_back(std::move(k), std::move(v));
                        }
                        if (cur.consume('}')) break;
                        if (!cur.consume(',')) return false;
                    }
                } else {
                    cur.consume('}');
                }
            } else if (top_key == "patterns") {
                if (!cur.consume('[')) return false;
                if (cur.peek() != ']') {
                    while (true) {
                        if (!cur.consume('{')) return false;
                        std::string pat, rep;
                        if (cur.peek() != '}') {
                            std::string pk, pv;
                            while (true) {
                                if (!cur.parse_string(pk)) return false;
                                if (!cur.consume(':')) return false;
                                if (!cur.parse_string(pv)) return false;
                                if (pk == "pattern") pat = std::move(pv);
                                else if (pk == "replace") rep = std::move(pv);
                                if (cur.consume('}')) break;
                                if (!cur.consume(',')) return false;
                            }
                        } else {
                            cur.consume('}');
                        }
                        if (!pat.empty() && !rep.empty()) {
                            compile_pattern(pat, rep);
                        }
                        if (cur.consume(']')) break;
                        if (!cur.consume(',')) return false;
                    }
                } else {
                    cur.consume(']');
                }
            } else {
                if (!cur.skip_value()) return false;
            }

            if (cur.consume('}')) break;
            if (!cur.consume(',')) return false;
        }
    }

    // Build power-of-2 hash table (~2.5x load capacity)
    size_t cap = 256;
    while (cap < exact_pairs.size() * 3) cap <<= 1;
    table_.assign(cap, HashSlot{});

    for (const auto& kv : exact_pairs) {
        insert_exact(kv.first, kv.second);
    }

    loaded_ = true;
    return true;
}

void TranslationDict::insert_exact(const std::string& key, const std::string& val) {
    uint64_t h = fnv1a_64(key.data(), key.size());
    size_t mask = table_.size() - 1;
    size_t idx = static_cast<size_t>(h) & mask;
    while (table_[idx].occupied) {
        if (table_[idx].hash == h &&
            table_[idx].key_len == key.size() &&
            std::memcmp(key_arena_.data() + table_[idx].key_off, key.data(), key.size()) == 0) {
            // Overwrite value
            uint32_t voff = static_cast<uint32_t>(val_arena_.size());
            val_arena_.append(val);
            val_arena_.push_back('\0');
            table_[idx].val_off = voff;
            return;
        }
        idx = (idx + 1) & mask;
    }

    uint32_t koff = static_cast<uint32_t>(key_arena_.size());
    key_arena_.append(key);
    key_arena_.push_back('\0');

    uint32_t voff = static_cast<uint32_t>(val_arena_.size());
    val_arena_.append(val);
    val_arena_.push_back('\0');

    table_[idx].hash = h;
    table_[idx].key_off = koff;
    table_[idx].key_len = static_cast<uint32_t>(key.size());
    table_[idx].val_off = voff;
    table_[idx].occupied = true;
    ++exact_count_;
}

void TranslationDict::compile_pattern(const std::string& pat, const std::string& rep) {
    PatRule rule;
    rule.replacement = rep;

    std::string lit;
    for (size_t i = 0; i < pat.size(); ++i) {
        if (pat[i] == '%' && i + 1 < pat.size()) {
            char spec = pat[i + 1];
            TokKind kind;
            bool recognized = true;
            switch (spec) {
                case 's': kind = TokKind::Str; break;
                case 'd': kind = TokKind::Signed; break;
                case 'u': kind = TokKind::Unsigned; break;
                case 'x':
                case 'X': kind = TokKind::Hex; break;
                case 'f': kind = TokKind::Float; break;
                default: recognized = false; break;
            }
            if (recognized) {
                if (!lit.empty()) {
                    rule.segs.push_back({TokKind::Literal, std::move(lit)});
                    lit.clear();
                }
                rule.segs.push_back({kind, {}});
                ++i;
                continue;
            }
        }
        lit.push_back(pat[i]);
    }
    if (!lit.empty()) {
        rule.segs.push_back({TokKind::Literal, std::move(lit)});
    }
    if (rule.segs.empty()) return;

    size_t idx = patterns_.size();
    if (rule.segs[0].kind == TokKind::Literal && !rule.segs[0].lit.empty()) {
        uint8_t ch = static_cast<uint8_t>(rule.segs[0].lit[0]);
        rule.first_char = static_cast<char>(ch);
        bucket_by_char_[ch].push_back(idx);
    } else {
        wildcard_patterns_.push_back(idx);
    }
    patterns_.push_back(std::move(rule));
}

const char* TranslationDict::lookup_exact(const char* text, size_t len) const {
    if (!loaded_ || table_.empty() || !text || len == 0) return nullptr;
    uint64_t h = fnv1a_64(text, len);
    size_t mask = table_.size() - 1;
    size_t idx = static_cast<size_t>(h) & mask;
    while (table_[idx].occupied) {
        if (table_[idx].hash == h &&
            table_[idx].key_len == len &&
            std::memcmp(key_arena_.data() + table_[idx].key_off, text, len) == 0) {
            return val_arena_.data() + table_[idx].val_off;
        }
        idx = (idx + 1) & mask;
    }
    return nullptr;
}

const char* TranslationDict::match_patterns(const char* text, size_t len, int depth) const {
    if (!loaded_ || !text || len == 0) return nullptr;

    auto match_impl = [&](auto& self, const PatRule& rule, size_t si, size_t pos, CaptureView* caps, size_t cap_cnt) -> bool {
        if (si == rule.segs.size()) {
            return pos == len;
        }
        const PatSeg& seg = rule.segs[si];
        switch (seg.kind) {
            case TokKind::Literal: {
                if (len - pos < seg.lit.size()) return false;
                if (std::memcmp(text + pos, seg.lit.data(), seg.lit.size()) != 0) return false;
                return self(self, rule, si + 1, pos + seg.lit.size(), caps, cap_cnt);
            }
            case TokKind::Unsigned: {
                size_t p = pos;
                while (p < len && is_digit(text[p])) ++p;
                if (p == pos || cap_cnt >= 9) return false;
                caps[cap_cnt] = {text + pos, p - pos, false};
                return self(self, rule, si + 1, p, caps, cap_cnt + 1);
            }
            case TokKind::Signed: {
                size_t p = pos;
                if (p < len && (text[p] == '-' || text[p] == '+')) ++p;
                size_t ds = p;
                while (p < len && is_digit(text[p])) ++p;
                if (p == ds || cap_cnt >= 9) return false;
                caps[cap_cnt] = {text + pos, p - pos, false};
                return self(self, rule, si + 1, p, caps, cap_cnt + 1);
            }
            case TokKind::Hex: {
                size_t p = pos;
                while (p < len && is_hex(text[p])) ++p;
                if (p == pos || cap_cnt >= 9) return false;
                caps[cap_cnt] = {text + pos, p - pos, false};
                return self(self, rule, si + 1, p, caps, cap_cnt + 1);
            }
            case TokKind::Float: {
                size_t p = pos;
                if (p < len && (text[p] == '-' || text[p] == '+')) ++p;
                size_t ds = p;
                while (p < len && is_digit(text[p])) ++p;
                if (p == ds) return false;
                if (p < len && text[p] == '.') {
                    ++p;
                    while (p < len && is_digit(text[p])) ++p;
                }
                if (cap_cnt >= 9) return false;
                caps[cap_cnt] = {text + pos, p - pos, false};
                return self(self, rule, si + 1, p, caps, cap_cnt + 1);
            }
            case TokKind::Str: {
                if (cap_cnt >= 9) return false;
                if (si + 1 == rule.segs.size()) {
                    caps[cap_cnt] = {text + pos, len - pos, true};
                    return true;
                }
                // Non-greedy scan forward up to end
                const PatSeg& next = rule.segs[si + 1];
                char hint = (next.kind == TokKind::Literal && !next.lit.empty()) ? next.lit[0] : '\0';
                for (size_t split = pos; split <= len; ++split) {
                    if (hint && (split >= len || text[split] != hint)) continue;
                    caps[cap_cnt] = {text + pos, split - pos, true};
                    if (self(self, rule, si + 1, split, caps, cap_cnt + 1)) {
                        return true;
                    }
                }
                return false;
            }
        }
        return false;
    };

    auto try_rule = [&](size_t rule_idx) -> const char* {
        const PatRule& rule = patterns_[rule_idx];
        CaptureView caps[9];
        if (!match_impl(match_impl, rule, 0, 0, caps, 0)) return nullptr;

        char* out = alloc_ring_slot();
        size_t opos = 0;
        const std::string& rep = rule.replacement;
        for (size_t i = 0; i < rep.size(); ++i) {
            if (rep[i] == '%' && i + 1 < rep.size() && rep[i + 1] >= '1' && rep[i + 1] <= '9') {
                size_t ci = static_cast<size_t>(rep[i + 1] - '1');
                const char* src = caps[ci].ptr;
                size_t slen = caps[ci].len;
                if (caps[ci].is_str && depth == 0 && slen > 0 && slen < 256) {
                    // Try exact or nested translation (e.g. "Host: Video Total" or "(Opus Audio, Stereo)")
                    const char* sub = translate(src, src + slen, 1);
                    if (sub) {
                        src = sub;
                        slen = std::strlen(sub);
                    } else {
                        // Check if tail contains " (Opus Audio, ...)" or " (RAW Audio, ...)"
                        const char* audio_p = nullptr;
                        for (size_t k = 0; k + 12 < slen; ++k) {
                            if (std::memcmp(src + k, "(Opus Audio, ", 13) == 0 ||
                                std::memcmp(src + k, "(RAW Audio, ", 12) == 0) {
                                audio_p = src + k;
                                break;
                            }
                        }
                        if (audio_p) {
                            size_t prefix_len = static_cast<size_t>(audio_p - src);
                            // Also replace " 10-bit", " Full Range", " ZC" in prefix if present
                            std::string pfx(src, prefix_len);
                            auto rep_substr = [&](const char* from, const char* to) {
                                size_t fl = std::strlen(from);
                                size_t pos2 = pfx.find(from);
                                if (pos2 != std::string::npos) pfx.replace(pos2, fl, to);
                            };
                            rep_substr(" 10-bit", " 10位");
                            rep_substr(" Full Range", " 全色彩范围");
                            rep_substr(" ZC", " 零拷贝");
                            if (opos + pfx.size() < kRingSlotSize) {
                                std::memcpy(out + opos, pfx.data(), pfx.size());
                                opos += pfx.size();
                            }
                            const char* sub_audio = translate(audio_p, src + slen, 1);
                            if (sub_audio) {
                                size_t al = std::strlen(sub_audio);
                                if (opos + al < kRingSlotSize) {
                                    std::memcpy(out + opos, sub_audio, al);
                                    opos += al;
                                }
                            } else {
                                size_t al = slen - prefix_len;
                                if (opos + al < kRingSlotSize) {
                                    std::memcpy(out + opos, audio_p, al);
                                    opos += al;
                                }
                            }
                            ++i;
                            continue;
                        }
                    }
                }
                size_t copy_len = std::min(slen, kRingSlotSize - 1 - opos);
                if (copy_len > 0) {
                    std::memcpy(out + opos, src, copy_len);
                    opos += copy_len;
                }
                ++i;
            } else {
                if (opos + 1 < kRingSlotSize) {
                    out[opos++] = rep[i];
                }
            }
        }
        out[opos] = '\0';
        return out;
    };

    const auto& bucket = bucket_by_char_[static_cast<uint8_t>(text[0])];
    for (size_t idx : bucket) {
        if (const char* res = try_rule(idx)) return res;
    }
    for (size_t idx : wildcard_patterns_) {
        if (const char* res = try_rule(idx)) return res;
    }
    return nullptr;
}

const char* TranslationDict::translate(const char* text_begin, const char* text_end, int depth) const {
    if (!loaded_ || !text_begin) return nullptr;
    size_t len = text_end ? static_cast<size_t>(text_end - text_begin) : std::strlen(text_begin);
    if (should_skip_translation(text_begin, len)) return nullptr;

    if (const char* exact = lookup_exact(text_begin, len)) {
        return exact;
    }
    return match_patterns(text_begin, len, depth);
}

std::vector<uint16_t> TranslationDict::build_cjk_glyph_ranges() const {
    std::vector<uint16_t> cps;
    cps.reserve(4096);

    auto collect_utf8 = [&](const std::string& s) {
        size_t i = 0;
        while (i < s.size()) {
            uint8_t b = static_cast<uint8_t>(s[i]);
            if (b < 0x80) {
                ++i;
                continue;
            }
            uint32_t cp = 0;
            size_t adv = 1;
            if ((b & 0xE0) == 0xC0 && i + 1 < s.size()) {
                cp = ((b & 0x1F) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3F);
                adv = 2;
            } else if ((b & 0xF0) == 0xE0 && i + 2 < s.size()) {
                cp = ((b & 0x0F) << 12) |
                     ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 6) |
                     (static_cast<uint8_t>(s[i + 2]) & 0x3F);
                adv = 3;
            } else if ((b & 0xF8) == 0xF0 && i + 3 < s.size()) {
                cp = ((b & 0x07) << 18) |
                     ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 12) |
                     ((static_cast<uint8_t>(s[i + 2]) & 0x3F) << 6) |
                     (static_cast<uint8_t>(s[i + 3]) & 0x3F);
                adv = 4;
            }
            if (cp >= 0x80 && cp <= 0xFFFF && !(cp >= 0xE000 && cp <= 0xF8FF)) {
                cps.push_back(static_cast<uint16_t>(cp));
            }
            i += adv;
        }
    };

    collect_utf8(val_arena_);
    for (const auto& rule : patterns_) {
        collect_utf8(rule.replacement);
    }

    // Add standard CJK punctuation & fullwidth symbols
    auto add_range = [&](uint16_t s, uint16_t e) {
        for (uint32_t c = s; c <= e; ++c) cps.push_back(static_cast<uint16_t>(c));
    };
    cps.push_back(0x00B7); // middle dot
    cps.push_back(0x00D7); // multiplication sign
    add_range(0x2014, 0x2026);
    add_range(0x3000, 0x303F);
    add_range(0xFF01, 0xFF5E);

    std::sort(cps.begin(), cps.end());
    cps.erase(std::unique(cps.begin(), cps.end()), cps.end());

    std::vector<uint16_t> ranges;
    if (cps.empty()) {
        ranges.push_back(0);
        return ranges;
    }
    uint16_t start = cps[0];
    uint16_t prev = cps[0];
    for (size_t i = 1; i < cps.size(); ++i) {
        if (cps[i] == prev + 1) {
            prev = cps[i];
        } else {
            ranges.push_back(start);
            ranges.push_back(prev);
            start = prev = cps[i];
        }
    }
    ranges.push_back(start);
    ranges.push_back(prev);
    ranges.push_back(0);
    return ranges;
}

} // namespace parsec_cn
