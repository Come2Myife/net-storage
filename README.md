# net-storage · 一键安全远程连接（数据互通版）

一个基于网络的私人网络存储工具：将多个不同网络下的设备通过秘钥（Tailscale）组织在一个系统下，可以互相访问文件与远程桌面。

> 本仓库为「一键安全远程连接 · 数据互通版」：在 Tailscale + RDP 高清远程的基础上，增加 Windows 文件加密共享与本地盘符挂载。
> **旧脚本、旧配置、旧 RDP 快捷方式全部保留，不会被本工具修改。**
>
> - 生成日期：2026-12-31
> - 主文件：`一键安全远程连接-数据互通版.bat`
> - 说明文档：`README.md`

### 更新记录

- 2027-01-01（防代理绕行 + RDP 极速防断连 + 手动配对增强）：
  - **Tailscale 防代理绕行（SoCloud / v2rayN 等）**：在菜单 `[8]` 初始化中自动为 Windows `Tailscale` 服务写入 `NO_PROXY=*` 等环境变量并重启服务，同时向系统 `ProxyOverride` 追加 `100.*;*.tailscale.com;*.ts.net`，并放行入站 `UDP 41641` 助力 P2P 直连（不影响代理软件正常访问外网）。
  - **RDP 极速流畅与防断连优化**：关闭 RDP 客户端 UDP（纯 TCP 防高延迟断连），新增三档画质模式（极速流畅 / 均衡清晰 / 高清全屏）、RDP 凭据清理与中英文用户名解析，并取消 3389 规则对网卡别名的硬绑定以避免 Tailscale 升级重建网卡后误拦。
  - **配对体验增强**：支持从带杂文字与换行的剪贴板内容自动提取配对码，新增手动输入配对信息入口；内置 `--selftest` 扩充至 22 项全部通过。
- 2026-12-31（安全加固与 Bug 修复）：
  - **Bug 修复**：修复 `Mount-PeerShare` 首次挂载新配对设备时因 `LastConnected` 属性不存在抛出异常的问题；修复存在无盘符 UNC 会话（`LocalPath` 为空）时覆盖盘符导致挂载失败以及 `1219` 重试无法清理 `IPC$` 的问题；已正常挂载时改为直接复用，避免打断正在传输的文件；精确化 `Get-SmbShareHint` 错误码正则，避免 IP/端口号误触发；修复非管理员运行 `--check` / `[R]` 时误报 `SMB 共享存在: False`；挂载改为非持久化（`-Persistent $false`）避免对端离线重启卡顿资源管理器；RDP 用户名改为按对端设备保存，避免多设备切换串用。
  - **安全加固**：SMB（445）与 RDP（3389）的 Tailscale 防火墙规则新增绑定 Tailscale 虚拟网卡（`-InterfaceAlias`），防止运营商 CGNAT（`100.64.0.0/10`）网段冲突暴露；在 Windows 登录界面隐藏 `TailShare` 账号并禁止其本地/RDP 交互式登录（仅允许网络 SMB 登录）；SMB 挂载改用 `New-SmbMapping`、RDP 凭据保存改用 `Advapi32!CredWriteW`，彻底避免明文密码出现在命令行参数中；`host.json` 改为先收紧目录 ACL 再写入，消除短暂暴露窗口；切换共享目录时自动清理旧目录根的 `TailShare` ACE；提权交接改用 PowerShell `-EncodedCommand` + 显式临时文件路径，支持 UAC 切换管理员账号并避免路径特殊字符解析问题。
  - **可观测性增强**：状态栏与 `--check` 新增 Tailscale 路由状态检测（区分局域网直连、公网 P2P 直连与 DERP 中继绕行）。
- 2026-12-31：修复首次配置共享时报错 `Cannot validate argument on parameter 'Description'`。原因是 `New-LocalUser -Description` 限制最多 48 个字符，原描述为 60 个字符；已把 `TailShare` 本地账号描述缩短为 `Tailnet SMB share (WinRDPAutoConnectPlus)`（41 字符），同时缩短了 SMB 共享描述（29 字符）和防火墙规则描述（35 字符）。
- 2026-12-31：优化共享配置体验。提权辅助 cmd 窗口改为隐藏，避免出现“空白管理员 cmd 窗口”；同时明确提示不要点击/拖动控制台。若旧版运行过程中管理员窗口标题出现“选择”，说明控制台被鼠标拖选进入“快速编辑/选择”暂停状态，按 `Esc` 或 `Enter` 即可恢复；本机共享配置实际已完成时也可直接关闭该窗口。

---

## 1. 这套方案解决什么问题

在两台已登录同一个 Tailscale 账号的 Windows 电脑之间：

1. 把本机的某个目录（用户目录 / 专用目录 / 自定义目录或数据盘）通过 **SMB3 加密共享** 暴露给另一台电脑；
2. 在另一台电脑上把对方共享 **挂载为本地盘符**（例如 `Z:`），在资源管理器或任何程序里直接浏览、复制、粘贴；
3. 整个过程只走 **Tailscale WireGuard 加密隧道**，445 端口只对 Tailscale 网段开放，不依赖路由器端口映射，不需要公网 IP；
4. 原有 **RDP 一键安全高清远程**功能保留（菜单 [2]/[3]/[8]，也可继续使用桌面旧版脚本）。

把文件从本机放到对方盘符 = 上传；从对方盘符复制到本机 = 下载。文件实际保存在对方硬盘上，不是同步副本，不额外占用本地磁盘。

---

## 2. 文件清单

| 文件 | 作用 |
|---|---|
| `net-storage\一键安全远程连接-数据互通版.bat` | 主程序（自包含：批处理入口 + 内嵌 PowerShell） |
| `Desktop\一键安全远程连接-数据互通版.bat` | 与主程序完全相同的桌面副本，方便双击 |
| `Desktop\一键安全远程连接.bat` | 旧版，原样保留，未做任何修改 |
| `net-storage\README.md` | 本说明 |

本工具在运行时还会创建以下数据（用于保存共享信息和配对凭据）：

| 路径 | 内容 |
|---|---|
| `%LOCALAPPDATA%\WinRDPAutoConnectPlus\config.json` | 客户端配置：默认对端、已配对设备、DPAPI 加密后的共享密码、RDP 目标 |
| `%LOCALAPPDATA%\WinRDPAutoConnectPlus\profiles\*.rdp` | 自动生成的 RDP 连接文件 |
| `%ProgramData%\WinRDPAutoConnectPlus\host.json` | 主机端共享配置和配对密码（仅 SYSTEM / Administrators 可写，当前用户只读） |
| `%LOCALAPPDATA%\WinRDPAutoConnectPlus\tmp\setup-*.json` | 提权配置时的临时请求/结果文件（不含密码，完成后自动清理） |

---

## 3. 工作原理与安全设计

```
 电脑 A（共享主机）                         电脑 B（访问端）
┌────────────────────────────┐            ┌────────────────────────────┐
│ 共享目录（如 C:\Users\xx）   │            │ 资源管理器 / 任意程序        │
│        ▲                   │            │        ▲                   │
│ Windows SMB3 服务（445）     │            │ 本地盘符 Z:（SMB 重定向）    │
│ 每共享 EncryptData = true   │            │        ▲                   │
│ 独立本地账号 TailShare       │            │ Windows SMB 客户端          │
│ 防火墙仅允许 100.64.0.0/10  │            │ 凭据由 DPAPI 保护            │
└────────────┬───────────────┘            └────────────┬───────────────┘
             └────────── Tailscale WireGuard 加密隧道 ──────────┘
                <本机 Tailscale IP>  ←→  <对端 Tailscale IP>
```

| 安全措施 | 说明 |
|---|---|
| 网络层 | Tailscale WireGuard 端到端加密；不开放任何公网监听端口，无需路由器映射 |
| 防火墙 | 新增入站规则 `TailShare-SMB-Tailscale`，仅允许来自 **Tailscale 虚拟网卡** 且源地址为 `100.64.0.0/10` 的流量访问 TCP 445；公网、普通局域网及运营商 CGNAT 均不能直接访问 |
| SMB 加密 | 共享使用 SMB3 `EncryptData = true`（Windows 10/11 Pro 支持），即使隧道内也是二次加密 |
| 独立账号 | 共享使用本机新建的 `TailShare` 账号（不加入 Administrators 或 Users 组、在 Windows 登录界面隐藏、禁止本地与 RDP 交互式登录，仅允许 SMB 网络登录），**不需要也不使用你的 Windows 登录密码** |
| 随机强密码 | `TailShare` 密码为 28 位无偏差随机字母数字；主机端先收紧目录 ACL 再写入 `host.json`；客户端挂载走 `New-SmbMapping`、RDP 凭据走 `CredWriteW` API，均不通过命令行参数传递明文密码 |
| 配对码 | `TSF1-...` 是包含主机名、Tailscale IP、共享名、账号、密码的 Base64URL 编码；**等同于密码**，请勿泄露 |
| 客户端凭据 | 密码用 Windows DPAPI（CurrentUser 范围）加密后保存在你的用户目录，只有当前 Windows 用户可以解密 |
| 最小权限 | 脚本只用 `TailShare` 账号的共享权限 + 所选目录的 NTFS 权限；共享重建时自动清理旧共享和旧防火墙规则 |
| RDP 安全 | 沿用旧版：NLA + TLS、仅 Tailscale/私有局域网可访问 3389、AVC444/60FPS 优化 |

**不会做的事：** 不修改旧版脚本；不启用 SMB1；不创建管理员账号；不把共享暴露给公网；不关闭 Windows 防火墙；不向 Tailscale 以外的地方发送密码。

---

## 4. 首次部署（两台电脑各做一次）

### 前提

- 两台电脑都安装了 Tailscale、登录**同一个 Tailscale 账号**，并且 `tailscale status` 中能看到对方；
- 两台都开机并在线；
- 执行共享配置时需要管理员账号（会弹 UAC，点“是”；已支持通过显式路径交接，普通用户切换管理员账号同意 UAC 也可正常完成）；
- 两台都放有**同一个新版脚本**（拷贝 `一键安全远程连接-数据互通版.bat` 过去；不要覆盖旧版脚本）。

### 步骤（以 A、B 两台为例）

**A 电脑：**

1. 双击 `一键安全远程连接-数据互通版.bat`，首次运行出现欢迎向导。
2. 选择 `[1] 配置本机共享目录并生成配对码`。
3. 选择要共享的目录：
   - `[1]` 我的用户目录（推荐：桌面、文档、下载、图片等对方都能直接访问）；
   - `[2]` 专用交换目录 `C:\TailShare`（最安全，需手动放文件）；
   - `[3]` 自定义目录或数据盘（例如 `D:\Projects`、`D:\`；共享整个 `C:\` 会二次确认并警告）。
4. 在 UAC 窗口点“是”。脚本会自动创建 `TailShare` 账号、共享、目录权限、防火墙规则，并显示**本机配对码**（同时复制到剪贴板）。
5. 把 A 的配对码粘贴到安全的地方/发给 B 保存；按回车进入主菜单。

**B 电脑：**

1. 同样双击新版脚本，选择 `[1]` 配置本机共享（按需选择目录、点 UAC），得到 **B 的配对码** 并保存/发回 A。
2. 在 B 的主菜单选择 `[4] 切换默认对端 / 输入新配对码` → `[P] 粘贴/输入配对码`，粘贴 **A 的配对码**。
3. 回到主菜单选择 `[1] 一键挂载并打开对方共享盘`，此时资源管理器应出现 `Z:`（或 `X:/Y:` 等可用盘符），里面就是 A 的共享目录。

**A 电脑：**

1. 在主菜单选择 `[4]` → `[P]`，粘贴 **B 的配对码**。
2. 选择 `[1]` 挂载 B 的共享盘。现在两台电脑互相都能看到对方的盘符了。

> 提示：如果 B 的配对码在剪贴板里丢了，随时在 B 上运行本工具，选择 `[5] 显示本机配对码` 即可重新显示并复制。
> 之后双击脚本，默认对端已配对且在线时，会在 3 秒后自动挂载共享盘并打开资源管理器；按 `M` 可进菜单，按 `R` 可同时打开远程桌面。

---

## 5. 日常使用

双击新版脚本后：

- **默认行为**：若已设置默认对端，显示 3 秒倒计时后自动挂载对方共享盘并打开资源管理器；按 `M` 进主菜单；按 `R` 挂载并同时启动远程桌面；按 `Enter` 立即挂载。
- 对方离线时不会自动挂载，会提示并进入主菜单。
- 上传：把本地文件复制/拖进对方盘符即可；下载：从对方盘符复制到本地即可。
- 不需要时可以在菜单 `[7]` 断开共享盘（或资源管理器右键断开）。

### 主菜单

| 选项 | 作用 |
|---|---|
| `[1]` | 一键挂载并打开对方共享盘（默认对端；未配对时先引导配对） |
| `[2]` | 打开远程桌面（RDP，默认对端；没有默认目标时列出 Tailscale 设备选择） |
| `[3]` | 挂载共享盘 + 同时打开远程桌面 |
| `[4]` | 切换默认对端 / 粘贴新配对码 / 查看 Tailscale 设备 |
| `[5]` | 显示本机配对码（含共享密码，供另一台电脑配对或 Mac 手动连接） |
| `[6]` | 配置/更改本机共享目录（**保留当前配对密码**，对方不需要重新配对） |
| `[7]` | 断开已挂载的共享盘 |
| `[8]` | 重新初始化远程桌面安全/高清配置（管理员；等同于旧版初始化） |
| `[9]` | 重置本机共享密码（需要输入大写 `YES`；**旧配对码立即失效**，需把新配对码重新给对方） |
| `[R]` | 只读环境自检（Tailscale、共享、防火墙、配对、映射状态） |
| `[Q]` | 退出 |

### 命令行模式（可选）

```cmd
"一键安全远程连接-数据互通版.bat" --check      :: 只读环境自检
"一键安全远程连接-数据互通版.bat" --selftest   :: 内置自测（不修改系统）
"一键安全远程连接-数据互通版.bat" --help       :: 简单帮助
```

`--setup-rdp` 和 `--setup-share` 是脚本内部提权使用的参数，不需要手动调用。

---

## 6. Mac 或非 Windows 设备访问 Windows 共享

Windows 主机配置好共享后，Mac 也可以直接访问：

1. Mac 安装并登录同一个 Tailscale；
2. Finder → 前往 → 连接服务器（`Cmd+K`）；
3. 输入 `smb://<Windows 主机的 Tailscale IP>/TailShare`（将尖括号内容替换为实际 Tailscale IP）；
4. 用户填 `主机名\TailShare`（在主机菜单 `[5]` 中可见），密码填菜单 `[5]` 显示的共享密码。

反向（Windows 访问 Mac 的目录）：需要在 Mac 的“系统设置 → 通用 → 共享 → 文件共享”里开启 SMB 并配置账号，然后在 Windows 资源管理器“映射网络驱动器”中访问 `\\<Mac 的 Tailscale IP>\<共享名>`。**本脚本的自动共享配置和自动配对/挂载只针对 Windows 主机端；Mac 的共享需要手动设置。**

---

## 7. 故障排查

| 现象 | 可能原因 | 处理 |
|---|---|---|
| 双击后提示对方离线 | 对方关机/睡眠/Tailscale 离线 | 让对方开机并确认 Tailscale 在线；`tailscale status` 查看 |
| 提示“无法连接 ... 的 445 端口” | 对方未配置共享；防火墙/第三方安全软件拦截；Tailscale ACL 限制 | 先在对端运行 `--check` 或菜单 `[R]`；确认对端共享显示已配置、防火墙规则存在；检查 Tailscale 管理后台 ACL |
| 提示“用户名或密码错误 / 拒绝访问” | 对端执行过 `[9]` 重置密码，或重新安装/重配；本机保存的是旧配对码 | 在对端菜单 `[5]` 复制新配对码，在本机 `[4]` → `[P]` 重新粘贴 |
| 提示“找不到共享名 TailShare” | 对端未配置共享，或共享被删 | 在对端菜单 `[6]` 重新配置 |
| 提示“没有可用盘符” | `R:` 到 `Z:` 都被占用 | 先断开不用的网络驱动器，或资源管理器中手动改盘符后重试 |
| 挂载成功但看不到某些文件 | 共享根目录选得太小；或文件 ACL 禁止 `TailShare` 访问（例如受保护的系统目录） | 在主机菜单 `[6]` 改为共享用户目录/数据盘；系统受保护目录无法也不建议强行授权 |
| 修改共享目录后对方仍访问旧路径 | 共享已重建但对方旧盘符连接未刷新 | 在本机菜单 `[7]` 断开后重新 `[1]`；或让对方重新 `[1]` 挂载 |
| 远程桌面能连但共享不能，或反过来 | 两套防火墙规则不同（3389 vs 445） | 本机 `--check` 查看 445 规则与共享状态；确认两边 Tailscale 在线 |
| UAC 窗口没有出现/点了取消 | `Start-Process -Verb RunAs` 被取消 | 重新运行并点“是”；若仍失败，用管理员身份打开终端运行脚本 |
| 点“是”后弹出空白的管理员 cmd 窗口，主窗口一直等待 | 管理员窗口被鼠标点击/拖选进入“选择（快速编辑）”暂停模式；或配置仍在处理中 | 先等几秒；若窗口标题带“选择”，在管理员窗口按 `Esc` 或 `Enter`，进程会继续并自动关闭；若确认已完成（`--check` 显示共享已配置），直接关闭窗口也可。新版已隐藏该辅助窗口 |
| 配置已完成但主窗口没显示配对码 | 提权窗口被手动关闭/卡住 | 关闭后重新双击新版，进入菜单 `[5] 显示本机配对码` 即可重新复制 |

更多诊断：

- 在对端运行 `一键安全远程连接-数据互通版.bat --check`；查看：
  - `SMB 共享存在: True / EncryptData: True`
  - `防火墙规则存在: True`
  - `本地账号存在: True`
- 也可在 PowerShell 中检查：
  ```powershell
  Get-SmbShare -Name TailShare
  Get-NetFirewallRule -DisplayName 'TailShare-SMB-Tailscale'
  Get-LocalUser -Name TailShare
  Get-SmbMapping
  ```

---

## 8. 清理与还原（卸载）

以下操作需要管理员 PowerShell；只清理本工具的产物，不影响旧版 RDP 配置：

```powershell
# 1) 删除共享、防火墙规则、共享账号及登录隐藏项
Remove-SmbShare -Name TailShare -Force -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'TailShare-SMB-Tailscale' -ErrorAction SilentlyContinue
Remove-LocalUser -Name TailShare -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -Name 'TailShare' -ErrorAction SilentlyContinue

# 2) 删除主机端配置（共享密码）
Remove-Item -LiteralPath "$env:ProgramData\WinRDPAutoConnectPlus" -Recurse -Force -ErrorAction SilentlyContinue

# 3) 删除客户端配对/RDP 配置（当前用户）
Remove-Item -LiteralPath "$env:LOCALAPPDATA\WinRDPAutoConnectPlus" -Recurse -Force -ErrorAction SilentlyContinue
```

- 不想卸载、只想换密码：菜单 `[9]`。
- 旧版 RDP 配置在 `%LOCALAPPDATA%\WinRDPAutoConnect`，本工具只读取它迁移 RDP 目标，不会修改它；旧版脚本在桌面原样保留。
- 删除共享账号前，如果曾用它对 NTFS 目录授权，目录上会留下一个已失效的 SID ACE；不影响使用，可用 `icacls <目录> /remove TailShare` 清理（需管理员）。

---

## 9. 已验证内容与当前状态

**验证环境：**

- Windows 10/11 Pro，Windows PowerShell 5.1
- Tailscale 1.106.6（两台设备登录同一个 tailnet，其中一台在生成时处于离线状态）

**已自动验证：**

- PowerShell 语法解析：通过（0 错误）
- 批量文件编码/行尾：UTF-8（无 BOM）+ CRLF
- 内置 `--selftest`：DPAPI 往返、配对码编解码、密码格式、SMB 错误正则抗误判、Tailscale 路由解析（LAN/Direct/DERP）、端口探测失败等 18 项全部通过
- `--check`：非管理员模式下通过 `Win32_Share` 准确识别 SMB 共享存在状态、防火墙网卡绑定与对端直连/DERP 路由状态
- Mock 测试（13 项断言全通过）：无盘符 UNC 映射与 `1219` 重试清理、已挂载盘复用、`New-SmbMapping -Persistent $false`、`WinCredNative` 编译、多设备 `RdpUsername` 隔离、防火墙网卡绑定、隐藏登录账号、禁止交互式登录、先收紧目录 ACL 再写 `host.json`、切换目录清理旧 ACE 与保留原密码
- UI 渲染函数（菜单标题、环境自检、配对码显示）带临时配置运行无异常
- 真机管理员配置已实际执行成功：`TailShare` 本地账号、`TailShare` SMB 共享、仅 Tailscale 网段的防火墙规则以及 `host.json` 均已创建（可在主机运行 `--check` 或菜单 `[R]` 复核）

**尚未现场验证：**

- 生成时对端设备离线，**没有进行两台电脑同时在线的真实 `net use` 挂载和拖拽传输测试**；
- 如真实运行遇到问题，请把 `--check` 输出和报错信息发到 issue，方便继续修复。

---

## 10. 限制与注意事项

- 文件保存在对方硬盘上，**对方关机/离线时无法访问**；本工具不做离线同步/缓存。
- 远程挂载适合文件浏览、复制粘贴、普通文档编辑；**不建议直接在共享盘上运行数据库、Git 仓库、视频剪辑工程、虚拟机镜像**等对随机 I/O 和文件锁敏感的程序，这类场景请先复制到本地。
- 共享整个用户目录时，对方可读写你的桌面、文档、下载以及隐藏的 AppData 等；请只在两台都是你自己的可信电脑上使用。更保守的做法是菜单 `[6]` 选择专用交换目录或具体项目目录。
- 如果共享根目录选的是整个用户目录，请只按需复制 `Desktop`、`Documents`、`Downloads` 等子目录；不要对共享盘根目录做全量递归备份/复制（`AppData\Local\Application Data` 等兼容性 junction 可能造成重复遍历或路径过长）。
- 通过 Tailscale 传输大文件的速度取决于两台电脑之间是直连还是 DERP 中继，以及双方上行带宽。
- 若 Tailscale 管理后台修改了 ACL、禁用了设备或退出登录，共享会失败；本工具不修改 Tailscale ACL。
- 本脚本为 Windows 主机端配置工具；Mac 可作为访问端手动连接 Windows 的 SMB 共享。
- 配对码包含共享密码；截图、聊天记录、录屏中请勿泄露；怀疑泄露可在主机菜单 `[9]` 重置密码并重新配对。
- Windows 家庭版不能作为 RDP 被控端（旧版限制不变），但文件共享通常不受此限制（共享加密依赖 SMB3，建议 Windows 10/11 Pro 及以上）。
- 如果公司电脑有组策略/第三方防火墙/EDR 限制本地用户、SMB 共享或出站 445，需要按组织策略调整，本脚本不绕过这些策略。
