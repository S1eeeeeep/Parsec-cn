"""Extract UI candidate strings and font metadata from Parsec binaries."""

import json
import os
import re
import struct
import pefile


DLL_PATH = os.path.expandvars(r"%APPDATA%\Parsec\parsecd-150-105c.dll")
EXE_PATH = r"C:\Program Files\Parsec\parsecd.exe"
OUT_PATH = os.path.join(os.path.dirname(__file__), "extracted_candidates.json")


def read_cstr(data: bytes, off: int, max_len: int = 2000):
    if off is None or off < 0 or off >= len(data):
        return None
    end = data.find(b"\x00", off, min(len(data), off + max_len))
    if end == -1 or end == off:
        return None
    raw = data[off:end]
    # Check printable ASCII/UTF-8 with optional \n \t \r
    if any(b < 0x20 and b not in (0x09, 0x0a, 0x0d) for b in raw):
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def read_wstr(data: bytes, off: int, max_chars: int = 500):
    if off is None or off < 0 or off + 2 >= len(data):
        return None
    # Heuristic: first char printable ASCII and second byte 0
    if not (0x20 <= data[off] < 0x7f and data[off + 1] == 0):
        return None
    end = off
    limit = min(len(data) - 1, off + max_chars * 2)
    while end < limit:
        if data[end] == 0 and data[end + 1] == 0:
            break
        end += 2
    if end == off or end >= limit:
        return None
    raw = data[off:end]
    try:
        s = raw.decode("utf-16le")
    except UnicodeDecodeError:
        return None
    if any(ord(c) < 0x20 and c not in "\t\r\n" for c in s):
        return None
    return s


def extract_font_calls(pe, data: bytes):
    """Inspect all calls to AddFontFromMemoryCompressedTTF (0x1cc510) in 0x9320..0x98a8."""
    calls = []
    start_va, end_va = 0x9320, 0x98a8
    base_off = pe.get_offset_from_rva(start_va)
    size = end_va - start_va
    chunk = data[base_off : base_off + size]
    for idx in range(len(chunk) - 5):
        if chunk[idx] == 0xE8:
            rel = struct.unpack_from("<i", chunk, idx + 1)[0]
            va = start_va + idx
            if va + 5 + rel == 0x1cc510:
                font_va = None
                font_size = None
                # Look back up to 80 bytes for LEA rdx, [rip+disp] and mov r8d, imm32
                w = chunk[max(0, idx - 80) : idx]
                w_va = start_va + max(0, idx - 80)
                for j in range(len(w) - 7):
                    if w[j] in (0x48, 0x4c) and w[j + 1] == 0x8D and w[j + 2] == 0x15:
                        disp = struct.unpack_from("<i", w, j + 3)[0]
                        font_va = w_va + j + 7 + disp
                for j in range(len(w) - 6):
                    # 41 b8 imm32 = mov r8d, imm32
                    if w[j] == 0x41 and w[j + 1] == 0xB8:
                        font_size = struct.unpack_from("<I", w, j + 2)[0]
                calls.append({
                    "call_va": hex(va),
                    "font_va": hex(font_va) if font_va else None,
                    "compressed_size": font_size,
                    "compressed_size_hex": hex(font_size) if font_size else None,
                })
    return calls


def collect_refs(pe, data: bytes, code_end_rva: int = 0x1cb000):
    image_base = pe.OPTIONAL_HEADER.ImageBase
    rdata_sec = None
    data_sec = None
    text_sec = None
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1")
        if name == ".text":
            text_sec = s
        elif name == ".rdata":
            rdata_sec = s
        elif name == ".data":
            data_sec = s

    rdata_start = rdata_sec.VirtualAddress
    rdata_end = rdata_start + rdata_sec.Misc_VirtualSize

    def rva_to_off(rva):
        try:
            return pe.get_offset_from_rva(rva)
        except Exception:
            return None

    refs = {}  # rva -> {"text": str, "enc": "utf8"|"utf16", "sources": set}

    # 1. Scan .text for RIP-relative LEA into .rdata
    t_off = text_sec.PointerToRawData
    t_va = text_sec.VirtualAddress
    t_bytes = data[t_off : t_off + text_sec.SizeOfRawData]
    limit = min(len(t_bytes) - 7, code_end_rva - t_va)
    for i in range(limit):
        # REX.W/R/X/B (0x40..0x4f) + 0x8D + ModRM (mod=00, rm=101 -> & 0xC7 == 0x05)
        if 0x40 <= t_bytes[i] <= 0x4F and t_bytes[i + 1] == 0x8D and (t_bytes[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", t_bytes, i + 3)[0]
            target_rva = t_va + i + 7 + disp
            if rdata_start <= target_rva < rdata_end:
                off = rva_to_off(target_rva)
                s = read_cstr(data, off)
                enc = "utf8"
                if s is None:
                    s = read_wstr(data, off)
                    enc = "utf16"
                if s is not None:
                    entry = refs.setdefault(target_rva, {"text": s, "enc": enc, "sources": set()})
                    entry["sources"].add(f"lea:0x{t_va+i:x}")

    # 2. Scan .rdata and .data for 8-byte pointers (image_base + rva) into .rdata
    for sec in (rdata_sec, data_sec):
        if not sec:
            continue
        s_off = sec.PointerToRawData
        s_len = sec.SizeOfRawData
        for pos in range(s_off, s_off + s_len - 8, 8):
            ptr = struct.unpack_from("<Q", data, pos)[0]
            if image_base + rdata_start <= ptr < image_base + rdata_end:
                target_rva = ptr - image_base
                off = rva_to_off(target_rva)
                s = read_cstr(data, off)
                enc = "utf8"
                if s is None:
                    s = read_wstr(data, off)
                    enc = "utf16"
                if s is not None:
                    entry = refs.setdefault(target_rva, {"text": s, "enc": enc, "sources": set()})
                    sec_name = sec.Name.rstrip(b"\x00").decode("latin1")
                    entry["sources"].add(f"ptr:{sec_name}")

    # 3. Also scan ImGui/non-ImGui UI string block 0x355800..0x374000 directly for any missed C-strings
    #    and 0x0..0x1cb000 was already covered, let's check 0x1cb000..0x241000 only for UTF-16 or known UI
    return refs


def is_likely_internal(s: str) -> bool:
    if len(s) <= 1:
        return True
    # Config keys or snake_case identifiers without spaces
    if " " not in s and ("_" in s or s.startswith(("http://", "https://", "parsec://", "SOFTWARE\\", "Software\\", "Global\\", "PARSEC_", "\\\\"))):
        return True
    # Format-only or punctuation-only
    if re.fullmatch(r"[\s%0-9a-zA-Z_./\\:*#\-+=|()\[\]{}<>,;:'\"?!@$&^~`]+", s) and " " not in s:
        # Keep single-word UI labels like "Settings", "Computers", "Friends", "Host", "Client", "Network", "Gamepad", "Hotkeys", "Restart", "Quit", "Help", etc.
        if re.fullmatch(r"[A-Z][a-z]+", s):
            return False
        if re.fullmatch(r"[A-Z]{2,}", s) and s not in ("OK", "FPS", "USB", "LAN", "WAN", "NAT", "MFA", "SSO", "MTU", "GPU", "CPU", "PIN"):
            return True
        if s.islower() or "." in s or "/" in s or "\\" in s or "%" in s or "_" in s or "=" in s:
            return True
    # Log/debug prefixes
    if s.startswith(("MTY_", "MFX", "DXGI", "ID3D", "IDXGI", "PCVUD", "HOST:", "CANDEX", "BG:", "===== ", "* ", "'")):
        return True
    if any(k in s for k in ["failed with HRESULT", "failed with error", "failed with errno", "imgui/", "C:\\Users\\cdd"]):
        return True
    return False


def main():
    pe = pefile.PE(DLL_PATH, fast_load=True)
    with open(DLL_PATH, "rb") as f:
        dll_data = f.read()

    font_calls = extract_font_calls(pe, dll_data)
    refs = collect_refs(pe, dll_data, code_end_rva=0x241000)

    # Categorize into ui_candidates vs internal
    candidates = []
    for rva in sorted(refs.keys()):
        info = refs[rva]
        s = info["text"]
        if not is_likely_internal(s):
            candidates.append({
                "rva": hex(rva),
                "enc": info["enc"],
                "text": s,
                "sources": sorted(list(info["sources"]))[:5],
            })

    # Also grab parsecd.exe strings
    exe_pe = pefile.PE(EXE_PATH, fast_load=True)
    with open(EXE_PATH, "rb") as f:
        exe_data = f.read()
    exe_refs = collect_refs(exe_pe, exe_data, code_end_rva=0x30000)
    exe_candidates = [
        {"rva": hex(rva), "enc": info["enc"], "text": info["text"]}
        for rva, info in sorted(exe_refs.items())
        if not is_likely_internal(info["text"])
    ]

    out = {
        "dll_path": DLL_PATH,
        "font_calls": font_calls,
        "total_refs": len(refs),
        "ui_candidate_count": len(candidates),
        "ui_candidates": candidates,
        "exe_candidates": exe_candidates,
    }
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)

    print(f"Font calls: {len(font_calls)}")
    for fc in font_calls:
        print(" ", fc)
    print(f"Total refs: {len(refs)}, UI candidates: {len(candidates)}, EXE candidates: {len(exe_candidates)}")
    print(f"Written to {OUT_PATH}")


if __name__ == "__main__":
    main()
