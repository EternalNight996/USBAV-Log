# 🛡️ USBAV-Log — A Security Gate for Factory USB Drives

<p align="center"><img src="assets/logo/png/mark-256.png" width="96" alt="USBAV-Log" /></p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.3.24--beta-orange" alt="version" />
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4" alt="platform" />
  <img src="https://img.shields.io/badge/stack-Tauri%202%20%2B%20Rust%20%2B%20SQLite-5c2d91" alt="stack" />
  <img src="https://img.shields.io/badge/license-Source--Available-lightgrey" alt="license" />
</p>

**简体中文（默认）** · [English](README.en.md) ← you are here

---

## 🎯 What it is

USB drives are the most common entry point for data leaks and malware on a factory floor.
**USBAV-Log** is an all-in-one terminal for the USB port:

> **plug in → auto scan → assign unique ID → archive → searchable → exportable for audit**

It is not "another antivirus". It is a **traceable access-control terminal**:

- every drive gets a unique ID (`USBAV-<station>-<date>-<seq>`) and volume label (`STATION-SEQ`, e.g. `MOD-0001`);
- every plug/unplug is recorded (who, which PC, which station, when, verdict);
- every action is approved and audited (quarantine, release, delete, restore).

<p align="center"><img src="docs/assets/brand-sheet.png" width="100%" alt="USBAV-Log brand" /></p>

---

## ✨ Features

| Feature | What you get |
|---|---|
| **Scan on insert** | 1–2 s verdict: heuristics + offline hash DB + ClamAV (optional Defender deep scan) |
| **Unique IDs** | Bound to device fingerprint; reused per drive, never collides across stations |
| **One-click naming** | Volume label `STATION-SEQ`, batch rename, follows current station |
| **Windows service** | Monitoring runs as a service — **killing the GUI does not stop recording** |
| **Offline-first** | 541,975 ClamAV hash signatures + ClamAV 1.5.5 + DB bundled, works without network |
| **Private signature DB** | Import your own SHA256 blacklist; runs alongside official signatures |
| **Live online list** | 1 s refresh + drive-letter validation: unplugged drives disappear immediately |
| **Threat confirmation** | Virus/trojan/high-risk → window comes to front + red confirm banner; no silent release |
| **Human-in-the-loop** | Scans only detect; quarantine / clean / delete / release all require explicit clicks |
| **Audit trail** | Every action audited; evidence package = xlsx + HTML + SHA256 manifest |
| **Quarantine** | AES-256-GCM encrypted, DPAPI-protected key; restore / request restore / purge |
| **RBAC** | Operator / Auditor / Admin; delete and restore go through approval flow |

---

## 🖥️ UI

| Device stream | Scan & threat confirmation |
|---|---|
| ![devices](docs/assets/ui-main-v2.png) | ![scan](docs/assets/app-scan-threat.png) |

---

## 🏗️ Architecture

```text
┌──────────────────────────────┐        ┌────────────────────────────┐
│ Windows Service (LocalSystem)│        │ GUI (Tauri, normal user)   │
│ usbav-log.exe --service      │        │ UI / login / display only   │
│                              │  same  │                             │
│ · device watcher (1.5s)      │ SQLite │ · no watcher of its own     │
│ · scan on insert             │ ◄────► │ · writes control_commands   │
│ · quarantine / audit         │ (WAL)  │ · polls scan_jobs progress  │
│ · command queue executor     │        │ · does not close sessions   │
└──────────────────────────────┘        └────────────────────────────┘
```

No IPC: both processes share one SQLite file. The GUI writes commands to `control_commands`,
the service executes them every 700 ms and writes results back — no pipe ACL issues, auto-recovery,
and commands are audited by construction.

**Stack**: Tauri 2 · React 19 · TypeScript · Rust 2024 · sqlx/SQLite (WAL) · Win32 FFI

---

## 🔍 Scanning engines

| Engine | Description | Default |
|---|---|---|
| `heuristic` | autorun, double extension, root-level executables | ✅ always |
| `hashdb` | 541,975 ClamAV hash signatures, bundled offline | ✅ bundled |
| `hashlist` | private SHA256 blacklist (import your own) | ✅ skipped when empty |
| `clamav` | ClamAV 1.5.5 + official DB, out of the box | ✅ bundled |
| `defender` | Windows Defender; big disks skipped, manual deep scan available | ✅ system |

**Why scans stay fast**

| Case | Behaviour |
|---|---|
| Typical drive (26k files / 56 GB) | heuristics + hash DB + ClamAV list mode ≈ **4 s** |
| ClamAV candidates | risky extensions only, ≤32 MB per file, ≤2 GB total by default |
| Defender | skipped on big disks (reason recorded); admin can trigger deep scan |

<p align="center"><img src="docs/assets/signature-workflow.png" width="100%" alt="signature workflow" /></p>

---

## 🚀 Quick start

### Installer (recommended)

```powershell
.\USBAV-Log_0.3.24_x64-setup.exe    # registers service, starts monitoring
sc query USBAV-Log

# first login: admin / 123456  (override with USBAV_ADMIN_PIN)
```

### Portable

```powershell
Expand-Archive .\USBAV-Log_0.3.24_portable.zip -DestinationPath .\usbav
.\usbav\USBAV-Log.exe
```

### Build from source

```powershell
# Node 20+ / pnpm / Rust stable / VS2022 Build Tools / WebView2
pnpm install
pnpm tauri build --bundles nsis

scripts\build-env.bat cargo test --manifest-path src-tauri\Cargo.toml   # 20 tests
scripts\package.ps1                                                    # package + checksums
```

---

## 🧰 CLI

```powershell
usbav-log.exe --service | --service-console | --install-service | --remove-service
usbav-log.exe --probe                # dump volumes (troubleshoot detection)
usbav-log.exe --scan <dir>           # headless scan
usbav-log.exe --query <keyword>      # query history
usbav-log.exe --rename <event_id>    # rename one online drive
usbav-log.exe --evidence <event_id>  # build evidence package
usbav-log.exe --export-xlsx <path>   # export Excel ledger
usbav-log.exe --watchdog | --kiosk-lock on|off
```

---

## 📚 Docs

Start with [docs/00 方案](docs/00-功能与技术方案.md), [docs/18 服务化](docs/18-v0.3.0-服务化.md),
[docs/22 人工授权](docs/22-人工授权模式.md), [docs/40 ClamAV 内置](docs/40-v0.3.24-ClamAV内置.md).

---

## 🔐 Security boundaries (honest)

**We do**: audit everything, encrypt quarantine, approval-gated delete/restore,
admin PIN on exit, service-based monitoring, service DACL hardening.

**We do not**:

| Item | Status |
|---|---|
| File repair | not supported — quarantine/delete or hand to Defender |
| Write blocking | not implemented (needs filter driver / ASR) |
| Absolute anti-kill | a local admin can always kill user-mode processes; needs service + AppLocker/ASR or a signed driver |
| 100% detection | heuristic + hash DB + ClamAV signatures; packed/evasive samples are not fully covered |
| Disk forensics | evidence package = access evidence + scan results, not an image |

**All actions are human-approved by default**: scans only detect; quarantine, clean, delete and
release require explicit confirmation. Auto-quarantine code was removed; retention/quota cleanup is off by default.

---

## 🧪 Status

- Tests: **20 passing**
- Real hardware verified: aigo U397 (232 GB, exFAT) — plug/unplug, scan, numbering, rename, evidence
- Version: **0.3.24-beta** (not a stable release without owner approval)

---

## 📄 License & third parties

- Source is public for review/evaluation only; no open-source license is granted (see [LICENSE](LICENSE)).
- The repository does **not** include ClamAV binaries or virus databases (generated by `scripts/install-clamav.ps1`).
- Third parties: **ClamAV 1.5.5** (GPLv2, DB by Cisco Talos), Tauri, React, sqlx.
  See `src-tauri/tools/clamav/NOTICE.txt`. Confirm GPL obligations before public distribution.

---

<p align="center"><sub>Design by <b>梦神</b> · every USB drive leaves a trace</sub></p>
