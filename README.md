<div align="center">

# Ai-MCP-Dump

**面向 Android ARM64 的 AI 驱动内存检查与 Dump 工具链。**

基于 Rust 构建，集成 MCP 工具、KernelSU 特权分离架构与多设备连接能力，让 AI 客户端能够辅助完成进程检查、内存读写、AOB 特征码扫描及模块 Dump。

[![GitHub Stars](https://img.shields.io/github/stars/vb103/Ai-MCP-Dump?style=flat&logo=github&label=Stars)](https://github.com/vb103/Ai-MCP-Dump/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/vb103/Ai-MCP-Dump?style=flat&logo=github&label=Forks)](https://github.com/vb103/Ai-MCP-Dump/forks)
[![GitHub Issues](https://img.shields.io/github/issues/vb103/Ai-MCP-Dump?style=flat&logo=github&label=Issues)](https://github.com/vb103/Ai-MCP-Dump/issues)
[![License](https://img.shields.io/github/license/vb103/Ai-MCP-Dump?style=flat&label=License)](https://github.com/vb103/Ai-MCP-Dump)

**Rust · Android ARM64 · KernelSU · MCP · ADB / AltDusB**

[功能与架构](#架构) · [构建指南](#构建) · [使用说明](#使用方式-a-pc-移动热点--局域网多设备自动发现推荐) · [MCP 工具](#mcp-工具清单)

</div>

<img width="1280" height="671" alt="image" src="https://github.com/user-attachments/assets/5aa148a9-a858-4f74-bd1b-501e9dcc2901" />
<img width="1280" height="670" alt="image" src="https://github.com/user-attachments/assets/26dd966d-0c14-4538-bc88-3f6db8c55310" />


基于 Rust 的双端 Android 内存检查与 Dump 工具，结合 [LSPosed/AltDusB](https://github.com/LSPosed/AltDusB) 的加密 ADB/KernelSU 架构与 [DreamFekk/Andriod_UnrealMemoryTools_Mcp](https://github.com/DreamFekk/Andriod_UnrealMemoryTools_Mcp) 的 MCP 工具链设计。

## 架构

```text
AI 客户端 (Claude / Cursor / 其他支持 stdio MCP 的客户端)
        │  MCP 2024-11-05 (stdio JSON Lines)
        ▼
crates/mcp-server (PC 端 ai-dump-mcp)
  - 18 个内存检查与 Dump 工具 + 本地 artifact/mapping.json 管理
  - 传输层: lan (PC 热点/局域网 UDP 自动发现 + 多设备切换) / adb-stdio (exec-out) / adb-forward / tcp
        │  局域网 TCP (可选 token) 或 AltDusB TLS 1.3 / vsock / Unix / USB 通道
        ▼
crates/agent (Android ARM64 ai-dump-agent, KernelSU 模块)
  - Supervisor (UID 0 / u:r:ksu:s0): 管理 Unix Socket / LAN TCP / UDP 发现应答与目标内存读写
  - Worker 子进程 (UID 2000 / aimcpdump_worker): DISABLE_ESCAPE_TO_ROOT + 清空 caps
    + PR_SET_NO_NEW_PRIVS + PR_SET_DUMPABLE=0，负责解析不可信 RPC 帧（Unix 与 TCP 均经过 worker）
  - 内存引擎: /proc 枚举、maps 解析、process_vm_readv/writev + /proc/<pid>/mem 回退、
    跨分片重叠 AOB 扫描、模块/区间 Dump（保留虚拟偏移对齐并生成 .meta.json）
```

共享协议位于 `crates/protocol`：4 字节小端长度前缀 + UTF-8 JSON（单帧上限 4 MiB）、`/proc/<pid>/maps` 解析、AOB 特征码匹配、十六进制地址与类型解码以及 base64 编解码。

## 目录结构

- `crates/protocol/` — 共享协议、线帧、maps 解析、AOB 匹配与测试
- `crates/agent/` — Android ARM64 守护进程、特权分离 worker、CLI 与 KernelSU 探测
- `crates/mcp-server/` — PC 端 stdio MCP 服务器与 AltDusB/ADB 传输适配
- `module/` — KernelSU 模块脚本（`post-fs-data.sh`、`watchdog.sh`、`action.sh`、`uninstall.sh`、`sepolicy.rule`）
- `scripts/build.ps1` — PC 端与 Android ARM64 交叉编译及模块打包脚本
- `scripts/generate_mcp_config.ps1` — 生成 AI 客户端可直接导入的 `mcpServers` 配置

## 构建

```powershell
# 仅构建 PC 端 MCP Server 并跑单元测试
cargo test --workspace
cargo build --release -p ai-dump-mcp

# 同时构建 Android ARM64 Agent 并打包 KernelSU 模块 ZIP
.\scripts\build.ps1 -PackageModule
```

如果未安装 `cargo-ndk`，`scripts/build.ps1` 会自动使用 `ANDROID_NDK_HOME` 下的 `aarch64-linux-android30-clang` 完成链接。

## PC 端 Web 工作台（无外链，内嵌单文件）

```powershell
# 一键启动并在浏览器打开 http://127.0.0.1:18788
.\scripts\start_web.ps1
# 或直接运行：
.\target\release\ai-dump-mcp.exe web --open
```

支持设备发现与卡片切换、进程附加、Maps / 模块汇总、Hex/ASCII 内存读取与类型解码、指针链与批量读取、内存写入、AOB 特征码扫描、数值扫描（首次扫描 + 逐次筛选）、模块/区间 Dump、设备端 Dump 管理与产物下载，以及一键复制当前设备对应的 MCP 配置 JSON。

## 使用方式 A：PC 移动热点 / 局域网多设备自动发现（推荐）

1. 将 `dist/Ai-MCP-Dump-v0.1.0-arm64.zip` 刷入 KernelSU。模块启动后会自动生成 `/data/adb/aimcpdump/config.json`：

```json
{
  "lan_tcp": true,
  "bind_addr": "0.0.0.0",
  "tcp_port": 18790,
  "discovery": true,
  "discovery_port": 18791,
  "device_name": null,
  "token": null
}
```

   - 如需在局域网启用简单认证，填入 `"token": "your-secret"` 并重启守护进程。
   - 如有多台同型号设备，可通过 `"device_name"` 指定别名以便区分。
   - 在 KernelSU Manager 点击模块 **Action** 按钮可直接查看本机局域网 IP、配置与运行状态。
2. 开启 Windows 移动热点（默认网段 `192.168.137.0/24`），将一台或多台刷入模块的 Android 设备连接到该热点。
3. 可先在 PC 终端验证设备发现：

```powershell
# UDP 广播自动发现（默认覆盖 255.255.255.255、192.168.137.255 与本机各网卡子网广播）
.\target\release\ai-dump-mcp.exe discover

# 若热点环境丢弃广播包，可加 --scan-subnet 主动扫描 /24 网段
.\target\release\ai-dump-mcp.exe discover --subnet 192.168.137.0/24
```

4. 生成默认 `lan` 模式 MCP 配置并导入 AI 客户端：

```powershell
.\scripts\generate_mcp_config.ps1 -Mode lan
# 若设备配置了 token：
.\scripts\generate_mcp_config.ps1 -Mode lan -Token your-secret
```

5. 在 AI 会话中调用 `discover_devices` 查看所有在线设备，再调用 `select_device`（支持 `device_id`、型号关键字、IP 或 `IP:PORT`）切换目标设备，之后所有内存检查与 Dump 工具都会作用于所选设备，可随时切换无需重启 MCP。

## 使用方式 B：通过 AltDusB 加密通道连接

1. 将 `dist/Ai-MCP-Dump-v0.1.0-arm64.zip` 安装到 KernelSU（或直接推送 `ai-dump-agent` 到 `/data/local/tmp/`）。
2. 通过 AltDusB 连接设备（例如 TCP 配对后 `adb connect <IP>:<PORT>`，或 vsock/Unix 转发后的 `adb connect 127.0.0.1:15555`）。
3. 生成 MCP 配置：

```powershell
# 方式 1：直接通过 AltDusB 的 exec-out 启动 agent stdio（无需在设备开端口）
.\scripts\generate_mcp_config.ps1 -Mode adb-stdio -Serial 127.0.0.1:15555

# 方式 2：通过 AltDusB 转发设备端 /data/adb/aimcpdump/agent.sock（启用特权分离守护进程）
.\scripts\generate_mcp_config.ps1 -Mode adb-forward -Serial 127.0.0.1:15555 -LocalPort 18790

# 方式 3：直连已转发或本地测试的 TCP 端口
.\scripts\generate_mcp_config.ps1 -Mode tcp -Tcp 127.0.0.1:18790
```

4. 将生成的 `mcp_config.local.json` 导入客户端 MCP 设置并新建会话，调用 `dump_status` 验证连通性。

## MCP 工具清单

| 工具 | 说明 |
|---|---|
| `discover_devices` | 在 PC 移动热点 / 局域网广播发现所有在线 Android 设备（支持 `--scan-subnet` / `subnet` 兜底） |
| `select_device` | 动态切换当前目标设备（接受 `device_id`、型号关键字、IP 或 `IP:PORT`） |
| `dump_status` | 查看传输状态、当前选中设备、已发现设备列表、ADB/AltDusB 设备与 KernelSU 信息 |
| `list_processes` | 枚举设备进程（支持 `filter` 子串、`package` 精确包名、`uid` 过滤） |
| `select_process` | 按 PID 或名称选中目标进程 |
| `list_maps` | 查询 `/proc/<pid>/maps`（支持权限/路径过滤、分页与 `summarize` 模块汇总） |
| `read_memory` | 读取原始内存字节（最多 64 KiB，返回 hex、ASCII 预览和 base64） |
| `read_value` | 按类型读取（`i8..i64`、`u8..u64`、`f32`、`f64`、`ptr`、`utf8`、`utf16`、`fvector3f`、`fvector3d`） |
| `read_values` | 一次按类型读取多个地址（最多 256 个），读不到的地址单独报错 |
| `read_pointer_chain` | 指针链读取：从模块基址（可加 `module_offset`）或绝对地址出发，逐级读指针加偏移，解码最终地址的值 |
| `write_memory` | 写入十六进制字节（最多 16 KiB） |
| `scan_aob` | 跨分片 AOB 特征码扫描（支持 `??` 通配符、模块/权限/区间过滤） |
| `scan_value` | 按类型扫描数值（`eq/ne/lt/le/gt/ge/between`）；首次扫描返回 `session`，后续传入 `session` 只重读候选并支持 `changed/unchanged` 筛选 |
| `dump_module` | Dump 模块或 `[start, end)` 区间到设备磁盘；`pull=true` 时分片拉回本地并生成 `mapping.json`，`fix_elf=true` 时修复拉回镜像的 ELF 程序头 |
| `fix_elf` | 修复本地 Dump 镜像的 ELF 程序头（就地重写） |
| `list_device_dumps` | 列出设备端 Dump 目录中的镜像及其元数据 |
| `delete_device_dump` | 删除设备端指定的 Dump 及其元数据 |
| `list_artifacts` | 查看本地保存的 Dump 会话与元数据 |

## Android CLI

```sh
ai-dump-agent doctor
ai-dump-agent ctl status
ai-dump-agent list-procs ue4
ai-dump-agent maps <PID> libUE4.so
ai-dump-agent dump <PID> libUE4.so /data/adb/aimcpdump/dumps
```

## 边界说明

- 内存读取不冻结目标进程，不保证原子快照。
- Dump 出来的运行时镜像保留虚拟地址偏移对齐（不可读页以零填充），不是磁盘原始 ELF，不保证可直接执行；`fix_elf` 会把程序头改写为该镜像的布局并清空节头表，段内数据仍按内存中的样子保留。
- 默认 `dump_module` 单次上限为 512 MiB；`read_memory` 上限为 64 KiB；`write_memory` 上限为 16 KiB；`read_values` 单次最多 256 个地址；`scan_value` 的候选集上限为 20 万个地址。
- `adb-stdio` 模式依赖 `exec-out` 保持二进制通道无 CRLF 改写；使用 `su -c` 时需在 KernelSU 授权 shell。若已启用 AltDusB `adb root`，可传入 `--no-su`。
- 当前实现聚焦通用内存读写、maps、AOB 扫描与模块/SO Dump，不含 UE4/UE5 反射 SDK 解析。
