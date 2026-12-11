# 🛡️ USBAV-Log —— 工厂 U 盘的「安检门」

<p align="center"><img src="assets/logo/png/mark-256.png" width="96" alt="USBAV-Log" /></p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.3.24--beta-orange" alt="version" />
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4" alt="platform" />
  <img src="https://img.shields.io/badge/stack-Tauri%202%20%2B%20Rust%20%2B%20SQLite-5c2d91" alt="stack" />
  <img src="https://img.shields.io/badge/license-Source--Available-lightgrey" alt="license" />
</p>

[English](README.en.md) · **简体中文（默认）**

---

## 🎯 这是什么

插在产线电脑上的 U 盘，是数据泄露与病毒入侵最常见的入口。**USBAV-Log** 是装在 U 盘接入口的一体化终端：

> **插盘自动识别 → 分配唯一编号 → 离线查毒 → 留档 → 可检索 → 可导出追溯**

它不是"一个杀毒软件"，而是一套**可追溯的接入口管控终端**：

- 每一支盘都有唯一编号（`USBAV-<工站>-<日期>-<流水>`）与卷标（`工站-编号`，如 `MOD-0001`）；
- 每一次插拔都有记录：谁、在哪台机、哪个工站、什么时候、结果如何；
- 每一次处置都有审批与审计：隔离、放行、删除、还原，全部留痕。

<p align="center"><img src="docs/assets/brand-sheet.png" width="100%" alt="USBAV-Log 品牌展示" /></p>

---

## ✨ 核心能力

| 能力 | 你能得到 |
|---|---|
| **插盘即扫** | 插入 1–2 秒出结果：启发式 + 离线哈希库 + ClamAV（可选 Defender 深扫） |
| **唯一编号** | 设备指纹绑定，同盘复用编号、跨工站不撞号；编号与卷标都可检索 |
| **一键命名** | 卷标 = `工站-编号`，支持「一键命名全部」；改工站后在线设备自动跟随 |
| **服务化** | Windows 服务常驻监测，**杀掉界面不影响记录**；GUI 只是客户端 |
| **离线可用** | 内置 54 万条官方哈希特征 + ClamAV 1.5.5 与病毒库，断网也能查毒 |
| **私有特征库** | 自建 SHA256 黑名单，导入即参与扫描，与官方库并存 |
| **实时在线表** | 1 秒刷新 + 盘符存在性校验：拔了盘立刻消失，绝不残留 |
| **威胁确认** | 发现病毒/木马/高危 → 窗口自动到前台 + 红色确认横幅，不点确认不放行 |
| **人工授权** | 扫描只检测；隔离、杀毒、删除、放行全部要人工点击 + 二次确认 |
| **审计追溯** | 每个动作写审计；证据包 = xlsx + HTML + SHA256 清单，可直接交审 |
| **隔离区** | AES-256-GCM 加密，DPAPI 保护密钥；支持还原、申请还原、彻底删除 |
| **权限模型** | 操作员 / 审核员 / 管理员；删除与还原走审批流 |

---

## 🖥️ 界面

| 设备流水 | 扫描与威胁确认 |
|---|---|
| ![设备流水](docs/assets/ui-main-v2.png) | ![扫描结果](docs/assets/app-scan-threat.png) |

- **在线卡片**：有威胁时整卡红边、红字、红色告警条，一眼可辨；
- **扫描弹窗**：进度条连续推进，威胁按等级红/黄标色；
- **历史查询**：关键词高亮，按卷标 / 编号 / 盘符 / 主机 / 时间 / 结论筛选。

---

## 🏗️ 架构

```text
┌──────────────────────────────┐        ┌────────────────────────────┐
│ Windows 服务（LocalSystem）   │        │ GUI（Tauri，普通用户）      │
│ usbav-log.exe --service      │        │ 只做界面 / 登录 / 展示       │
│                              │  同一个 │                            │
│ · 设备监测（1.5s 轮询）       │ SQLite  │ · 不启动自己的监测线程       │
│ · 插盘自动扫描                │ ◄────► │ · 写 control_commands       │
│ · 隔离 / 审计 / 清理          │ (WAL)   │ · 轮询 scan_jobs 进度        │
│ · 执行命令队列                │        │ · 退出不闭合会话             │
└──────────────────────────────┘        └────────────────────────────┘
```

没有引入 IPC：服务与 GUI 共用一个 SQLite，GUI 把动作写进 `control_commands` 表，
服务每 700ms 取一次执行并写回结果 —— 无管道 ACL 问题、断连自动恢复、命令天然留档。

**技术栈**：Tauri 2 · React 19 · TypeScript · Rust 2024 · sqlx/SQLite(WAL) · Win32 FFI

详细设计见 [docs/18 服务化](docs/18-v0.3.0-服务化.md)、[docs/33 黑屏排查](docs/33-v0.3.15-黑屏排查加固.md)。

---

## 🔍 查毒引擎

| 引擎 | 说明 | 默认 |
|---|---|---|
| `heuristic` | 内置规则：autorun、双扩展名、根目录可执行文件 | ✅ 始终 |
| `hashdb` | 离线哈希特征库（ClamAV 官方 hdb/hsb 提取，541,975 条） | ✅ 随包 |
| `hashlist` | 私有 SHA256 黑名单（自建），导入即用 | ✅ 空库跳过 |
| `clamav` | ClamAV 1.5.5 + 官方病毒库（开箱即用） | ✅ 随包 |
| `defender` | 系统 Defender；大盘默认跳过，管理员可手动深扫 | ✅ 系统 |

**扫描策略（不卡产线）**

| 盘/文件 | 行为 |
|---|---|
| 典型 U 盘（26,000 文件 / 56 GB） | 启发式 + 哈希库 + ClamAV 清单模式 ≈ **4 秒** |
| ClamAV 候选 | 只扫高风险扩展名、单文件 ≤32MB、总量默认 ≤2GB |
| Defender | 大盘默认跳过（写明原因），管理员可手动深扫 |

<p align="center"><img src="docs/assets/signature-workflow.png" width="100%" alt="特征库与扫描工作流" /></p>

---

## 🚀 快速开始

### 方式一：安装包（推荐）

```powershell
# 安装（会注册服务、启动监测、加固服务权限）
.\USBAV-Log_0.3.24_x64-setup.exe

# 确认服务
sc query USBAV-Log

# 打开界面：桌面图标 / 开始菜单
```

首次登录：`admin` / `123456`（可用环境变量 `USBAV_ADMIN_PIN` 指定）。

### 方式二：绿色版

```powershell
Expand-Archive .\USBAV-Log_0.3.24_portable.zip -DestinationPath .\usbav
.\usbav\USBAV-Log.exe
```

数据落 `<解压目录>\data\usbav.db`，特征库与 ClamAV 在 `<解压目录>\tools\`。

### 方式三：从源码构建

```powershell
# 需要 Node 20+ / pnpm / Rust stable / VS2022 Build Tools / WebView2
pnpm install
pnpm tauri build --bundles nsis
# 产物：src-tauri\target\release\bundle\nsis\*.exe
```

本地开发：

```powershell
scripts\build-env.bat pnpm tauri dev
scripts\build-env.bat cargo test --manifest-path src-tauri\Cargo.toml   # 20 项测试
scripts\package.ps1                                                    # 打包 + 校验清单
```

---

## 🧰 命令行

```powershell
usbav-log.exe --service              # 作为 Windows 服务运行（SCM）
usbav-log.exe --service-console      # 前台跑同一套后端（调试）
usbav-log.exe --install-service      # 注册服务
usbav-log.exe --remove-service       # 卸载服务
usbav-log.exe --harden-service       # 服务 DACL 加固（普通用户不可 stop）
usbav-log.exe --probe                # 打印所有卷信息（排查插拔识别）
usbav-log.exe --scan <目录>          # 无界面扫描
usbav-log.exe --query <关键词>       # 命令行查询流水
usbav-log.exe --rename <event_id>    # 命名单个在线盘
usbav-log.exe --evidence <event_id>  # 生成证据包
usbav-log.exe --export-xlsx <路径>   # 导出 Excel 台账
usbav-log.exe --watchdog [exe]       # 看护进程（被杀 3 秒拉起）
usbav-log.exe --kiosk-lock on|off    # 禁用/恢复任务管理器
```

---

## 📁 目录结构

```text
usbav-log/
├─ src/                    # 前端（React + TS）
│  ├─ pages/               # 设备流水 / 历史查询 / 隔离区 / 工站 / 环境自检 / 账号
│  ├─ components/          # 扫描弹窗、错误边界等
│  └─ api.ts               # Tauri 命令绑定
├─ src-tauri/
│  ├─ src/
│  │  ├─ device.rs         # 插拔监测、会话与在线表
│  │  ├─ scan/             # 引擎：heuristic/hashdb/hashlist/clamav/defender
│  │  ├─ service.rs        # Windows 服务 + 命令队列
│  │  ├─ quarantine.rs     # 隔离区（AES-GCM + DPAPI）
│  │  ├─ export.rs         # xlsx / 证据包
│  │  ├─ guard.rs          # 看护进程、计划任务、kiosk
│  │  └─ commands.rs       # 全部 Tauri 命令
│  ├─ migrations/          # 0016–0018 服务化 / 人工授权 / 离线库
│  └─ tools/               # 特征库与 ClamAV（构建时生成，不入库）
├─ scripts/                # 打包、构建、特征库生成、ClamAV 安装
├─ docs/                   # 设计、验收、版本记录（00–40）
└─ release/                # 打包产物（不入库）
```

> `src-tauri/tools/` 里的特征库（30MB）与 ClamAV（179MB）**不进仓库**，用脚本生成 / 下载：
> `python scripts/build-signatures.py`、`powershell scripts/install-clamav.ps1`。详见 [docs/40](docs/40-v0.3.24-ClamAV内置.md)。

---

## 📚 文档

| 文档 | 内容 |
|---|---|
| [00 方案](docs/00-功能与技术方案.md) | 总体设计与产品定位 |
| [01 引擎调研](docs/01-杀毒引擎开放性与选型调研.md) | Defender / ClamAV / 哈希库的取舍 |
| [05 演示](docs/05-演示脚本.md) | 现场演示脚本 |
| [10 命名与历史](docs/10-图标托盘命名历史.md) | 编号、卷标、查询的演进 |
| [11 权限审批](docs/11-权限审批.md) | 角色、审批、软删除 |
| [12 杀毒隔离](docs/12-杀毒隔离.md) | 隔离区设计与加解密 |
| [18 服务化](docs/18-v0.3.0-服务化.md) | 服务 + GUI 架构与命令通道 |
| [22 人工授权](docs/22-人工授权模式.md) | 为什么取消了自动隔离 |
| [33 黑屏排查](docs/33-v0.3.15-黑屏排查加固.md) | 合成层与前端崩溃的两种黑屏 |
| [36 黑屏根因](docs/36-v0.3.19-黑屏根因.md) | 一次真实的类型不匹配崩溃复盘 |
| [40 ClamAV 内置](docs/40-v0.3.24-ClamAV内置.md) | 开箱即用的引擎与扫描策略 |

---

## 🔐 安全与边界（重要）

**我们做的**：插拔与扫描全留痕、隔离区加密、删除/还原走审批、退出需管理员 PIN、
服务化防止"关掉界面就没人管"、服务 DACL 限制普通用户停止。

**我们不做，也不假装做**：

| 项 | 现状 |
|---|---|
| **文件修复** | 不支持；只能隔离/删除，或交给 Defender 清除 |
| **写保护** | 不做块设备级写保护（需要过滤驱动 / ASR） |
| **绝对防杀** | 管理员在用户态总能结束进程；要更硬需服务 + 标准用户 + AppLocker/ASR 或签名驱动 |
| **100% 查杀** | 启发式 + 54 万哈希 + ClamAV 特征库，对加壳/免杀样本覆盖有限 |
| **磁盘取证** | 证据包是"接入证据 + 扫描结果"，不是镜像取证 |

**默认全部人工授权**：扫描只检测；隔离、杀毒、删除、放行都必须人工点击 + 二次确认。
自动隔离代码已删除，保留期/配额清理默认关闭。

---

## 🧪 测试与状态

- 测试：**20 项全绿**（命名/DPAPI/保留期/权限/导出/隔离流程/扫描/编号）
- 真机验证：aigo U397（232 GB，exFAT），插拔事件、扫描、编号、命名、证据包均实测
- 版本：**0.3.24-beta**（未经业主明文批准不作为正式版）

已知限制：

- 卷标写入需要管理员权限（普通用户运行时会提示失败）；
- 服务注册需要管理员令牌；安装包以 `perMachine` 方式安装会自动注册；
- 病毒库有有效期，需定期更新（内置为 2026-12-09 版本）。

---

## 📄 许可与第三方

- 本仓库**源码公开、但未授予开源许可**：可审阅/评估，商用与再分发需书面授权，详见 [LICENSE](LICENSE)；
- 仓库**不包含** ClamAV 可执行文件与病毒库（用 `scripts/install-clamav.ps1` 生成），因此不随仓库分发 GPL 组件；
- 第三方组件：**ClamAV 1.5.5**（GPLv2，病毒库由 Cisco Talos 分发）、Tauri、React、sqlx 等，
  许可与署名见 `src-tauri/tools/clamav/NOTICE.txt` 与依赖清单；
- 对外分发前需确认 GPL 义务（提供对应源码）与病毒库使用条款。

---

<p align="center">
  <sub>Design by <b>梦神</b> · USBAV-Log · 让每一支 U 盘都有据可查</sub>
</p>
