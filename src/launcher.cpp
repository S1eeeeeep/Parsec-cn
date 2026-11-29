#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

void show_error(const wchar_t* msg) {
    MessageBoxW(nullptr, msg, L"Parsec 中文启动器", MB_OK | MB_ICONERROR);
}

bool file_exists(const wchar_t* path) {
    DWORD attr = GetFileAttributesW(path);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring trim_ws_and_quotes(std::wstring s) {
    auto trim_ws = [](std::wstring& str) {
        while (!str.empty() && (str.front() == L' ' || str.front() == L'\t' || str.front() == L'\r' || str.front() == L'\n')) {
            str.erase(str.begin());
        }
        while (!str.empty() && (str.back() == L' ' || str.back() == L'\t' || str.back() == L'\r' || str.back() == L'\n')) {
            str.pop_back();
        }
    };
    trim_ws(s);
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
        s = s.substr(1, s.size() - 2);
        trim_ws(s);
    }
    return s;
}

std::wstring strip_trailing_sep(std::wstring s) {
    while (!s.empty() && (s.back() == L'\\' || s.back() == L'/')) {
        s.pop_back();
    }
    return s;
}

std::wstring parent_dir(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? std::wstring() : path.substr(0, pos);
}

bool ends_with_icase(const std::wstring& s, const std::wstring& suffix) {
    if (s.size() < suffix.size()) return false;
    return _wcsicmp(s.c_str() + (s.size() - suffix.size()), suffix.c_str()) == 0;
}

std::wstring expand_env(const std::wstring& raw) {
    if (raw.empty()) return {};
    DWORD needed = ExpandEnvironmentStringsW(raw.c_str(), nullptr, 0);
    if (needed == 0) return raw;
    std::wstring out(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(raw.c_str(), out.data(), needed);
    if (written == 0) return raw;
    if (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

bool query_reg_string(HKEY root, const wchar_t* subkey, const wchar_t* value_name, std::wstring& out) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    wchar_t buf[1024] = {};
    DWORD sz = sizeof(buf);
    DWORD type = 0;
    LONG rc = RegQueryValueExW(hKey, value_name, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &sz);
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        return false;
    }
    std::wstring val(buf);
    if (type == REG_EXPAND_SZ) {
        val = expand_env(val);
    }
    out = val;
    return true;
}

std::wstring resolve_parsec_from_path_hint(std::wstring hint) {
    hint = trim_ws_and_quotes(hint);
    if (hint.empty()) return {};
    // Extract first quoted executable if command line contains arguments (e.g. Service ImagePath)
    if (hint.front() == L'"') {
        size_t end_q = hint.find(L'"', 1);
        if (end_q != std::wstring::npos) {
            hint = hint.substr(1, end_q - 1);
        }
    }
    // Strip trailing ",0" icon index if present
    size_t comma = hint.rfind(L',');
    if (comma != std::wstring::npos) {
        bool digits = comma + 1 < hint.size();
        for (size_t i = comma + 1; i < hint.size(); ++i) {
            if (hint[i] < L'0' || hint[i] > L'9') {
                digits = false;
                break;
            }
        }
        if (digits) {
            hint = trim_ws_and_quotes(hint.substr(0, comma));
        }
    }
    if (ends_with_icase(hint, L"\\parsecd.exe") || ends_with_icase(hint, L"/parsecd.exe") || _wcsicmp(hint.c_str(), L"parsecd.exe") == 0) {
        if (file_exists(hint.c_str())) return hint;
    }
    std::wstring dir = parent_dir(hint);
    if (!dir.empty()) {
        std::wstring cand = strip_trailing_sep(dir) + L"\\parsecd.exe";
        if (file_exists(cand.c_str())) return cand;
    }
    return {};
}

std::wstring find_parsec_exe() {
    // 1. Optional environment variable override
    wchar_t env_buf[1024] = {};
    DWORD env_len = GetEnvironmentVariableW(L"PARSEC_EXE", env_buf, 1024);
    if (env_len > 0 && env_len < 1024) {
        std::wstring custom = trim_ws_and_quotes(env_buf);
        if (!custom.empty() && file_exists(custom.c_str())) {
            return custom;
        }
    }

    // 2. Windows Registry uninstall entries (HKLM 32/64 + HKCU)
    struct RegTarget {
        HKEY root;
        const wchar_t* subkey;
    };
    const RegTarget reg_keys[] = {
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Parsec" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Parsec" },
        { HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Parsec" },
    };
    for (const auto& rk : reg_keys) {
        std::wstring loc;
        if (query_reg_string(rk.root, rk.subkey, L"InstallLocation", loc)) {
            loc = strip_trailing_sep(trim_ws_and_quotes(loc));
            if (!loc.empty()) {
                std::wstring p = loc + L"\\parsecd.exe";
                if (file_exists(p.c_str())) return p;
            }
        }
        std::wstring icon;
        if (query_reg_string(rk.root, rk.subkey, L"DisplayIcon", icon)) {
            std::wstring p = resolve_parsec_from_path_hint(icon);
            if (!p.empty()) return p;
        }
    }

    // 3. Windows Service ImagePath
    std::wstring svc_img;
    if (query_reg_string(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Parsec", L"ImagePath", svc_img)) {
        std::wstring p = resolve_parsec_from_path_hint(svc_img);
        if (!p.empty()) return p;
    }

    // 4. Standard environment-expanded fallback locations
    const wchar_t* env_candidates[] = {
        L"%ProgramFiles%\\Parsec\\parsecd.exe",
        L"%ProgramFiles(x86)%\\Parsec\\parsecd.exe",
        L"%LOCALAPPDATA%\\Parsec\\parsecd.exe",
    };
    for (const wchar_t* raw : env_candidates) {
        std::wstring expanded = expand_env(raw);
        if (!expanded.empty() && file_exists(expanded.c_str())) {
            return expanded;
        }
    }
    return {};
}

// Wait briefly until the process's PEB loader list is initialized (avoids ERROR_BAD_LENGTH).
bool wait_process_ldr_ready(DWORD pid, DWORD max_ms = 600) {
    DWORD start = GetTickCount();
    while (GetTickCount() - start < max_ms) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap != INVALID_HANDLE_VALUE) {
            CloseHandle(snap);
            return true;
        }
        if (GetLastError() != ERROR_BAD_LENGTH) {
            Sleep(5);
        } else {
            Sleep(5);
        }
    }
    return false;
}

bool process_has_module(DWORD pid, const wchar_t* module_name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, module_name) == 0) {
                found = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

// Enumerates all parsecd.exe processes accessible by the current user (filters out SYSTEM host).
std::vector<DWORD> find_accessible_parsecd_pids() {
    std::vector<DWORD> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"parsecd.exe") == 0 && pe.th32ProcessID != GetCurrentProcessId()) {
                HANDLE hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pe.th32ProcessID);
                if (hp) {
                    CloseHandle(hp);
                    pids.push_back(pe.th32ProcessID);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pids;
}

bool contains_pid(const std::vector<DWORD>& list, DWORD pid) {
    return std::find(list.begin(), list.end(), pid) != list.end();
}

bool inject_dll(HANDLE hProcess, const std::wstring& dll_path) {
    size_t bytes = (dll_path.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(hProcess, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) return false;

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProcess, remote, dll_path.c_str(), bytes, &written) || written != bytes) {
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
    DWORD exit_code = 0;
    GetExitCodeThread(hThread, &exit_code);
    CloseHandle(hThread);
    VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
    return exit_code != 0;
}

// Polls every 10ms for a newly spawned accessible parsecd.exe not in exclude_pids.
// Injects parsec_cn.dll if not already present, and returns an open HANDLE (SYNCHRONIZE | PROCESS_ALL_ACCESS).
HANDLE wait_and_inject_gui(const std::vector<DWORD>& exclude_pids, const std::wstring& dll_path, DWORD timeout_ms, DWORD* out_pid = nullptr) {
    DWORD start = GetTickCount();
    while (GetTickCount() - start < timeout_ms) {
        auto pids = find_accessible_parsecd_pids();
        for (DWORD pid : pids) {
            if (contains_pid(exclude_pids, pid)) continue;

            wait_process_ldr_ready(pid, 500);
            HANDLE hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
            if (!hp) continue;

            // Skip processes that already exited while we tried to open them
            if (WaitForSingleObject(hp, 0) == WAIT_OBJECT_0) {
                CloseHandle(hp);
                continue;
            }

            if (!process_has_module(pid, L"parsec_cn.dll")) {
                if (!inject_dll(hp, dll_path)) {
                    CloseHandle(hp);
                    continue;
                }
            }
            if (out_pid) *out_pid = pid;
            return hp;
        }
        Sleep(10);
    }
    return nullptr;
}

std::wstring extract_args_after_exe(bool& out_no_watch) {
    out_no_watch = false;
    const wchar_t* cmd = GetCommandLineW();
    if (!cmd) return {};
    const wchar_t* p = cmd;
    while (*p == L' ' || *p == L'\t') ++p;
    if (*p == L'"') {
        ++p;
        while (*p && *p != L'"') ++p;
        if (*p == L'"') ++p;
    } else {
        while (*p && *p != L' ' && *p != L'\t') ++p;
    }
    while (*p == L' ' || *p == L'\t') ++p;

    std::wstring rest(p);
    size_t nw = rest.find(L"--no-watch");
    if (nw != std::wstring::npos) {
        out_no_watch = true;
        rest.erase(nw, 10);
        // Trim leading/trailing whitespace
        while (!rest.empty() && (rest.front() == L' ' || rest.front() == L'\t')) rest.erase(rest.begin());
        while (!rest.empty() && (rest.back() == L' ' || rest.back() == L'\t')) rest.pop_back();
    }
    return rest;
}

HANDLE launch_suspended_and_inject(
    const std::wstring& parsec_exe,
    const std::wstring& parsec_dir,
    const std::wstring& args,
    const std::wstring& dll_path,
    DWORD* out_pid) {

    std::wstring cmdline = L"\"" + parsec_exe + L"\"";
    if (!args.empty()) {
        cmdline += L" " + args;
    }
    std::vector<wchar_t> cmd_buf(cmdline.begin(), cmdline.end());
    cmd_buf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!CreateProcessW(
            parsec_exe.c_str(),
            cmd_buf.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_SUSPENDED,
            nullptr,
            parsec_dir.c_str(),
            &si,
            &pi)) {
        return nullptr;
    }

    if (!inject_dll(pi.hProcess, dll_path)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return nullptr;
    }

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    if (out_pid) *out_pid = pi.dwProcessId;
    return pi.hProcess;
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    wchar_t self_path[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, self_path, MAX_PATH);
    std::wstring self_dir(self_path);
    size_t pos = self_dir.find_last_of(L"\\/");
    if (pos != std::wstring::npos) {
        self_dir.resize(pos);
    }

    std::wstring dll_path = self_dir + L"\\parsec_cn.dll";
    if (!file_exists(dll_path.c_str())) {
        show_error(L"未找到汉化核心组件 parsec_cn.dll，请确认文件完整。");
        return 1;
    }

    std::wstring parsec_exe = find_parsec_exe();
    if (parsec_exe.empty()) {
        show_error(L"未检测到已安装的 Parsec。\n请确认已正确安装 Parsec，或设置环境变量 PARSEC_EXE 指定 parsecd.exe 完整路径。");
        return 1;
    }

    std::wstring parsec_dir = parsec_exe;
    size_t ppos = parsec_dir.find_last_of(L"\\/");
    if (ppos != std::wstring::npos) {
        parsec_dir.resize(ppos);
    }

    bool no_watch = false;
    std::wstring args = extract_args_after_exe(no_watch);
    wchar_t env_nw[16] = {};
    if (GetEnvironmentVariableW(L"PARSEC_CN_NO_WATCH", env_nw, 16) > 0 && env_nw[0] == L'1') {
        no_watch = true;
    }

    // Check existing accessible parsecd.exe processes
    std::vector<DWORD> existing = find_accessible_parsecd_pids();
    if (!existing.empty()) {
        bool all_injected = true;
        for (DWORD pid : existing) {
            if (!process_has_module(pid, L"parsec_cn.dll")) {
                all_injected = false;
                break;
            }
        }
        if (all_injected) {
            // Case A: Already localized -> launch parsecd.exe normally to raise window or handle URL
            std::wstring cmdline = L"\"" + parsec_exe + L"\"";
            if (!args.empty()) cmdline += L" " + args;
            std::vector<wchar_t> cmd_buf(cmdline.begin(), cmdline.end());
            cmd_buf.push_back(L'\0');
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(parsec_exe.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE, 0, nullptr, parsec_dir.c_str(), &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            return 0;
        }
    }

    HANDLE hGui = nullptr;
    DWORD gui_pid = 0;
    std::vector<DWORD> exclude_pids = existing;

    if (!existing.empty()) {
        // Case B: Unlocalized GUI parsecd.exe is running -> terminate with non-zero code so SYSTEM host respawns GUI
        for (DWORD pid : existing) {
            HANDLE hp = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
            if (hp) {
                TerminateProcess(hp, 1);
                WaitForSingleObject(hp, 2000);
                CloseHandle(hp);
            }
        }
        // Poll 3500ms for SYSTEM host to respawn the GUI parsecd.exe child
        hGui = wait_and_inject_gui(exclude_pids, dll_path, 3500, &gui_pid);
    }

    if (!hGui) {
        // Case C (or fallback if host did not respawn in Case B):
        // Launch parsecd.exe suspended, inject parsec_cn.dll, resume.
        DWORD init_pid = 0;
        HANDLE hInit = launch_suspended_and_inject(parsec_exe, parsec_dir, args, dll_path, &init_pid);
        if (!hInit) {
            wchar_t err[256];
            _snwprintf_s(err, 256, _TRUNCATE, L"无法启动或注入 Parsec（错误码：%lu）。", GetLastError());
            show_error(err);
            return 1;
        }

        // If pservice.exe handles startup, hInit exits quickly and service/host spawns a new GUI child.
        // In standalone mode, hInit stays alive (or spawns its own child already hooked by CreateProcessW).
        DWORD start = GetTickCount();
        while (GetTickCount() - start < 15000) {
            auto cur = find_accessible_parsecd_pids();
            for (DWORD pid : cur) {
                if (pid == init_pid || contains_pid(exclude_pids, pid)) continue;
                wait_process_ldr_ready(pid, 500);
                HANDLE hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
                if (!hp) continue;
                if (WaitForSingleObject(hp, 0) == WAIT_OBJECT_0) {
                    CloseHandle(hp);
                    continue;
                }
                if (!process_has_module(pid, L"parsec_cn.dll")) {
                    if (!inject_dll(hp, dll_path)) {
                        CloseHandle(hp);
                        continue;
                    }
                }
                hGui = hp;
                gui_pid = pid;
                break;
            }
            if (hGui) break;

            // If initial process exited and we still haven't seen GUI, wait a little longer inside loop;
            // if initial process is still alive after 4000ms and no separate GUI appeared, keep initial process!
            if (WaitForSingleObject(hInit, 0) == WAIT_TIMEOUT && (GetTickCount() - start) >= 4000) {
                hGui = hInit;
                gui_pid = init_pid;
                hInit = nullptr;
                break;
            }
            Sleep(10);
        }
        if (hInit) CloseHandle(hInit);
    }

    if (!hGui || no_watch) {
        if (hGui) CloseHandle(hGui);
        return hGui ? 0 : 1;
    }

    // Zero-CPU Watchdog: keep single instance and re-inject if Parsec restarts via in-app Restart button.
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\ParsecCN_Watchdog");
    if (!hMutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (hMutex) CloseHandle(hMutex);
        CloseHandle(hGui);
        return 0;
    }

    std::vector<DWORD> dead_pids = exclude_pids;
    while (hGui) {
        WaitForSingleObject(hGui, INFINITE);
        dead_pids.push_back(gui_pid);
        CloseHandle(hGui);
        hGui = nullptr;
        gui_pid = 0;

        // Wait up to 8s for GUI restart; if none appears, user exited Parsec.
        hGui = wait_and_inject_gui(dead_pids, dll_path, 8000, &gui_pid);
    }

    ReleaseMutex(hMutex);
    CloseHandle(hMutex);
    return 0;
}
