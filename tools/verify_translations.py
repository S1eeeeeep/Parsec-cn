"""Validate translations/zh_CN.json syntax, placeholders, and glyph count."""

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZH_PATH = os.path.join(ROOT, "translations", "zh_CN.json")

TOKEN_RE = re.compile(r"%(?:s|u|d|x|X|f)")
REF_RE = re.compile(r"%([1-9])")


def main():
    with open(ZH_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    exact = data.get("exact", {})
    patterns = data.get("patterns", [])
    assert isinstance(exact, dict) and exact, "exact must be a non-empty object"
    assert isinstance(patterns, list), "patterns must be an array"

    errors = []
    for k, v in exact.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k or not v:
            errors.append(f"Invalid exact entry: {k!r} -> {v!r}")

    for idx, item in enumerate(patterns):
        pat = item.get("pattern", "")
        rep = item.get("replace", "")
        if not pat or not rep:
            errors.append(f"Pattern[{idx}] empty pattern or replace")
            continue
        tokens = TOKEN_RE.findall(pat)
        if not tokens:
            errors.append(f"Pattern[{idx}] has no placeholders: {pat!r}")
        if len(tokens) > 9:
            errors.append(f"Pattern[{idx}] exceeds 9 placeholders: {pat!r}")
        # Check no unsupported % sequences
        cleaned = TOKEN_RE.sub("", pat)
        if "%" in cleaned:
            errors.append(f"Pattern[{idx}] has unsupported % token in {pat!r}")
        # Check replacement refs
        refs = [int(m.group(1)) for m in REF_RE.finditer(rep)]
        for r in refs:
            if r < 1 or r > len(tokens):
                errors.append(f"Pattern[{idx}] ref %{r} out of range [1..{len(tokens)}]: {rep!r}")
        # Check no ambiguous adjacent %s%s
        if re.search(r"%s%s", pat):
            errors.append(f"Pattern[{idx}] has adjacent %s%s: {pat!r}")

    if errors:
        print("VALIDATION FAILED:")
        for e in errors:
            print(" ", e)
        sys.exit(1)

    # Compute unique non-ASCII codepoints
    non_ascii = set()
    for v in exact.values():
        for ch in v:
            if ord(ch) >= 0x80:
                non_ascii.add(ch)
    for item in patterns:
        for ch in item["replace"]:
            if ord(ch) >= 0x80:
                non_ascii.add(ch)

    bmp_chars = [c for c in non_ascii if ord(c) <= 0xFFFF]
    non_bmp = [c for c in non_ascii if ord(c) > 0xFFFF]
    print(f"Validation OK!")
    print(f"  Exact entries:   {len(exact)}")
    print(f"  Pattern rules:   {len(patterns)}")
    print(f"  Unique non-ASCII BMP chars: {len(bmp_chars)} (non-BMP: {len(non_bmp)})")
    if non_bmp:
        print("  WARNING non-BMP chars:", [hex(ord(c)) for c in non_bmp])


if __name__ == "__main__":
    main()
