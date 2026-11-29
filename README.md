# Parsec-cn — Parsec Windows 非侵入式简体中文汉化

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-blue.svg)](#)
[![Target](https://img.shields.io/badge/Parsec-150--105c-informational.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

面向 **Windows x64 版 Parsec（已实测适配 `150-105c`）** 的非侵入式、运行时简体中文全量本地汉化工具。无需修改 Parsec 官方安装目录中的任何二进制文件，完整保留官方数字签名与 Windows 服务托管功能。

---

## 核心特性

- **零文件改动，保留官方签名**：不修改 `parsecd.exe`、`pservice.exe` 与 `%APPDATA%\Parsec\parsecd-*.dll`，完全兼容 `WinVerifyTrust` 签名校验与自动更新。
- **无需管理员权限，完整保留服务托管**：智能适配 `pservice.exe`（`LocalSystem`）双进程服务模型，自动捕获并注入用户态 GUI 进程，保留锁屏与 UAC 安全桌面托管能力。
- **原汁原味的高清中文字体渲染**：Hook Dear ImGui 1.73 字体加载接口，为全部 12 组常规/粗体/等宽文字字体自动合并系统微软雅黑（`msyh.ttc` / `msyhbd.ttc`，回退等线/黑体），同时跳过原版图标字体（PUA 图标 `0xEA02..0xEA6E`），图标与中文混排清晰锐利。
- **中文自动断行与排版对齐**：重写 `ImFont::CalcWordWrapPositionA` 支持中日韩字符级自动换行与避头尾标点规则；Hook `ImFont::CalcTextSizeA`（精准匹配 MSVC x64 `sret` ABI）确保按钮、卡片与悬浮菜单布局宽度自适应。
- **全面覆盖与输入保护**：内置 **620** 条精确词条与 **49** 条动态占位符模板，覆盖登录/注册/MFA/SAML、电脑/好友/审批弹窗、全部设置分页、串流悬浮菜单与性能图表、系统托盘菜单及弹窗提示；自动识别 `InputTextEx` 区域，**翻译占位提示但不改写用户输入内容**。
- **零 CPU 驻留守护**：启动器 `ParsecCN.exe`（纯 GUI 无黑框）通过 `WaitForSingleObject` 零负载守候，当在应用内点击“重启”或意外重建 GUI 进程时自动重新注入保持中文界面；用户退出 Parsec 后自动退出。

---

## 快速开始

### 方式一：下载预编译包（推荐）

1. 前往 [Releases](https://github.com/S1eeep-milet/Parsec-cn/releases) 下载最新的 `Parsec-CN-vX.Y.Z-win64.zip` 并解压到任意文件夹。
2. 右键使用 PowerShell 运行 `install.ps1`（或在解压目录打开终端执行）：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```
3. 脚本会将汉化程序部署至 `%LOCALAPPDATA%\Parsec-CN\`，并自动备份和更新桌面 **Parsec** 快捷方式（图标保持官方原样）。之后直接双击桌面 **Parsec** 快捷方式即可启动简体中文版。

> **免安装临时体验**：也可直接双击解压目录中的 `ParsecCN.exe` 启动；如果后台已有英文版 `parsecd.exe` 在运行，启动器会自动重启 GUI 子进程完成汉化接管。

### 方式二：从源码构建

**前置要求**：
- Windows 10 / 11 (x64)
- [Zig](https://ziglang.org/)（用于编译无第三方 MinGW DLL 依赖的纯 Windows 原生二进制，可通过 `pip install ziglang` 或 `winget install zig.zig` 安装）
- Python 3.8+（建议安装 `pefile` 用于构建期导入表与 PE 子系统自检：`pip install pefile`）

**构建与安装**：
```powershell
git clone https://github.com/S1eeep-milet/Parsec-cn.git
cd Parsec-cn

# 1. 校验词典并编译输出到 dist\
powershell -ExecutionPolicy Bypass -File .\build.ps1

# 2. 部署到 %LOCALAPPDATA%\Parsec-CN\ 并更新桌面快捷方式
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

> 若系统 `PATH` 中未直接包含 `zig`，`build.ps1` 会自动搜索常见安装路径及已安装的 Python/Conda `ziglang` 包，也可通过环境变量 `$env:ZIG_EXE = "path\to\zig.exe"` 手动指定。

---

## 使用说明与参数

- **日常启动**：双击桌面 **Parsec** 快捷方式，或运行 `%LOCALAPPDATA%\Parsec-CN\ParsecCN.exe`。
- **自动识别安装路径 / 自定义路径**：启动器与安装脚本会自动通过 Windows 注册表、系统服务配置及常见安装目录查找官方 `parsecd.exe`（不限默认安装路径）；如需手动指定，可设置环境变量 `PARSEC_EXE` 指向 `parsecd.exe` 的完整路径。
- **单次注入模式（不驻留守护）**：
  - 命令行传入 `--no-watch`：`ParsecCN.exe --no-watch`
  - 或设置环境变量：`PARSEC_CN_NO_WATCH=1`
  - 开启后，`ParsecCN.exe` 会在完成注入后立即退出，不再驻留后台监听应用内重启。
- **透传参数与协议链接**：传递给 `ParsecCN.exe` 的其他参数（例如 `parsec://` 邀请链接）会自动原样转发给官方 `parsecd.exe`。
- **已汉化状态下再次启动**：若当前已处于汉化运行状态，再次运行 `ParsecCN.exe` 会直接唤出已有窗口而不会重复重启进程。

---

## 卸载与完全还原

运行安装目录或仓库根目录下的 `uninstall.ps1` 即可一键卸载：

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

脚本会：
1. 优雅关闭运行中的 `ParsecCN.exe` 与用户态 `parsecd.exe`；
2. 根据 `%LOCALAPPDATA%\Parsec-CN\shortcut_backup.json` 将桌面 `Parsec.lnk` 完整还原为原始官方目标；
3. 删除 `%LOCALAPPDATA%\Parsec-CN\` 部署目录。

---

## 技术实现原理

```mermaid
flowchart TD
    A["用户启动 ParsecCN.exe"] --> B{"已有用户态 GUI 进程?"}
    B -- "是且已注入" --> C["直接拉起 parsecd.exe 唤出窗口并退出"]
    B -- "是但为英文原版" --> D["终止旧 GUI 触发宿主自动重启"]
    B -- "否" --> E["挂起启动 parsecd.exe 注入 DLL 后恢复"]
    D --> F["10ms 轮询捕获新用户态 GUI parsecd.exe"]
    E --> F
    F --> G["注入 parsec_cn.dll"]
    G --> H["LdrRegisterDllNotification + LdrEnumerateLoadedModules"]
    H --> I["定位 parsecd-*.dll 并安装 Hook"]
    I --> J["ImGui 1.73: 字体合并 / 文本翻译 / 尺寸计算 / 中文断行"]
    I --> K["Win32 IAT: 托盘菜单 / 气泡通知 / MessageBox / 子进程链式注入"]
    G --> L["WaitForSingleObject 零 CPU 守护 (应用内重启自动重注)"]
```

### 核心组件说明

| 模块路径 | 职责 |
| :--- | :--- |
| `src/launcher.cpp` | 无黑框 GUI 启动器与零 CPU 驻留守护，适配 `pservice.exe` 双进程模型并支持 `CreateProcessW` 挂起注入与热重启接管 |
| `src/parsec_cn.cpp` | 核心注入 DLL：捕获 `parsecd-*.dll` 加载，安装 5 处 Inline Hook 与 5 处 Win32 IAT Hook |
| `src/hook_utils.hpp` | 64 位绝对跳转 Inline Hook、PE IAT Hook 及 `.text` 特征码回退定位工具 |
| `src/json_dict.hpp` / `src/json_dict.cpp` | 零外部依赖 UTF-8 JSON 解析器、FNV-1a O(1) 哈希精确匹配表、占位符模板引擎及 CJK 字形区间生成器 |
| `translations/zh_CN.json` | 简体中文翻译词典（精确匹配表 + 动态模板规则） |
| `tools/extract_strings.py` | 基于 `pefile` 从官方二进制提取候选 UI 字符串与内置字体参数 |
| `tools/verify_translations.py` | 校验 `zh_CN.json` JSON 语法、占位符一致性与唯一起始字形预算 |

---

## 自定义词典与版本维护

### 1. 自定义或补充翻译
部署后的词典位于 `%LOCALAPPDATA%\Parsec-CN\zh_CN.json`，可直接使用 UTF-8 编辑器修改并重启 `ParsecCN.exe` 生效。词典分为两部分：
- `exact`：精确字符串映射（保留原句前后空格，确保 ImGui `SameLine()` 内联链接对齐）。
- `patterns`：支持 `%s`、`%d`、`%u`、`%x`/`%X`、`%f` 占位符捕获与 `%1`..`%9` 中文语序重排；且支持对捕获到的子串进行 1 层精确匹配复用。

### 2. 开启未翻译词条日志（查漏补缺）
设置环境变量后重启 `ParsecCN.exe`：
```powershell
$env:PARSEC_CN_LOG_MISSING = "1"
& "$env:LOCALAPPDATA\Parsec-CN\ParsecCN.exe"
```
- 运行状态与字体合并核验日志：`%LOCALAPPDATA%\Parsec-CN\parsec_cn.log`
- 去重后的未命中英文 UI 串：`%LOCALAPPDATA%\Parsec-CN\missing.log`

### 3. Parsec 官方版本更新后
- `src/hook_utils.hpp` 对全部核心 ImGui 函数均实现了**已知 RVA + `.text` 特征码自动扫描双保险**；若 Parsec 小版本更新仅偏移变化，DLL 会自动通过特征码重新定位 Hook 点。
- 若未来遇到大版本界面重构或新增大量文案，可重新运行提取与校验脚本：
  ```powershell
  python .\tools\extract_strings.py
  python .\tools\verify_translations.py
  ```

---

## 常见问题 FAQ

1. **为什么不直接修改 Parsec 官方安装目录或本地缓存中的文件？**  
   `parsecd.exe` 启动时会调用 `WinVerifyTrust` 验证 `"Parsec Cloud, Inc."` 代码签名，并校验 `appdata.json` 中记录的 SHA-256 哈希；直接二进制修改会导致签名失效无法启动，且每次官方自动更新都会覆盖还原。
2. **杀毒软件或 Windows Defender 提示拦截怎么办？**  
   由于本项目采用 `CreateRemoteThread(LoadLibraryW)` 运行时注入技术实现非侵入式汉化，部分安全软件可能产生启发式误报。仓库已完全开源且仅依赖 Windows 系统 DLL，您可随时审阅源码并通过 `build.ps1` 本地自编译验证；或在安全软件中将 `%LOCALAPPDATA%\Parsec-CN\` 添加为信任区。
3. **开启了实验性 WebView2 新版界面（`New UI Preview`）是否受影响？**  
   本方案针对 Parsec 默认原生 Dear ImGui 界面实现全面汉化（默认 `enable_webview=0`）。若在实验性设置中手动启用了 WebView2 网页新版界面，需切回经典界面（`Revert to Old UI`）以获得完整汉化效果。

---

## 免责声明与开源协议

- 本项目仅供个人学习、交流与本地化辅助使用，与 Parsec / Unity 官方无任何从属或合作关系；Parsec 商标及原程序版权归其各自所有者所有。
- 本项目基于 [MIT License](LICENSE) 开源。
