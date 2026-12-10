//! ClamAV 批处理适配（可选引擎，装了才启用）
//!
//! 调用 `clamscan -r --infected --no-summary <root>`，解析 `<path>: <sig> FOUND` 行。
//! ClamAV 不提供逐文件进度，由编排器在结束时统一推进度。

use std::path::{Path, PathBuf};
use std::process::Command;

use super::engine::{Engine, EngineResult, Hit, ScanFile, Severity};

pub struct ClamAvEngine {
    exe: PathBuf,
    version: String,
    root: PathBuf,
    /// 病毒库目录（随包放在 exe 同级 database/ 或 tools/clamav/database/）
    database: Option<PathBuf>,
}

impl ClamAvEngine {
    pub fn locate(root: &Path) -> Option<Self> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(p) = std::env::var("USBAV_CLAMSCAN") {
            if !p.trim().is_empty() {
                candidates.push(PathBuf::from(p));
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("tools").join("clamav").join("clamscan.exe"));
                candidates.push(dir.join("clamav").join("clamscan.exe"));
            }
        }
        if let Ok(path) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path) {
                candidates.push(dir.join("clamscan.exe"));
            }
        }
        candidates.push(PathBuf::from("clamscan"));
        let exe = candidates.into_iter().find(|p| p.is_file())?;
        let version = Command::new(&exe)
            .arg("--version")
            .output()
            .ok()
            .and_then(|o| {
                let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                s.lines().next().map(|l| l.trim().to_string())
            })
            .unwrap_or_else(|| "ClamAV".to_string());
        // 病毒库目录：USBAV_CLAMAV_DB > 同级 database > tools/clamav/database
        let db = std::env::var("USBAV_CLAMAV_DB")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .or_else(|| {
                exe.parent()
                    .map(|d| d.join("database"))
                    .filter(|p| p.is_dir())
            })
            .or_else(|| {
                exe.parent()
                    .and_then(|d| d.parent())
                    .map(|d| d.join("database"))
                    .filter(|p| p.is_dir())
            });
        Some(Self {
            exe,
            version,
            root: root.to_path_buf(),
            database: db,
        })
    }
}

impl Engine for ClamAvEngine {
    fn id(&self) -> &'static str {
        "clamav"
    }

    fn label(&self) -> String {
        if self.version.is_empty() {
            "ClamAV".to_string()
        } else {
            self.version.clone()
        }
    }

    fn available(&self) -> bool {
        true
    }

    fn is_batch(&self) -> bool {
        true
    }

    fn scan(&self, files: &[ScanFile], tick: &mut dyn FnMut(&ScanFile)) -> EngineResult {
        // 不做整盘递归：ClamAV 扫整盘非常慢（54GB 要十几分钟）。
        // 只把"高风险扩展名且 ≤64MB"的文件列成清单交给 clamscan，通常几百个，几秒完成。
        const RISKY: &[&str] = &[
            "exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jar", "msi",
            "lnk", "pdf", "doc", "docm", "docx", "xls", "xlsm", "xlsx", "ppt", "pptm", "pptx",
            "apk", "zip", "rar", "7z", "iso", "img", "hta", "wsf",
        ];
        // 候选文件总字节预算：默认 2GB。超过就跳过 ClamAV，避免插盘扫描卡半分钟以上。
        // 可用 USBAV_CLAMAV_MAX_BYTES 调整（单位字节）。
        let budget: u64 = std::env::var("USBAV_CLAMAV_MAX_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2 * 1024 * 1024 * 1024);
        let mut list = String::new();
        let mut count = 0usize;
        let mut bytes: u64 = 0;
        for f in files {
            let ext = f
                .rel
                .rsplit_once('.')
                .map(|(_, e)| e.to_ascii_lowercase())
                .unwrap_or_default();
            if !RISKY.contains(&ext.as_str()) {
                continue;
            }
            let abs = self.root.join(&f.rel);
            if let Ok(meta) = std::fs::metadata(&abs) {
                if meta.len() > 32 * 1024 * 1024 {
                    continue;
                }
                bytes += meta.len();
                if bytes > budget {
                    return Err(format!(
                        "候选文件 {:.1} GB 超过上限 {:.1} GB，已跳过（可调 USBAV_CLAMAV_MAX_BYTES）",
                        bytes as f64 / 1024.0 / 1024.0 / 1024.0,
                        budget as f64 / 1024.0 / 1024.0 / 1024.0
                    ));
                }
                list.push_str(&abs.to_string_lossy());
                list.push('\n');
                count += 1;
                if count >= 5000 {
                    break;
                }
            }
        }
        if count == 0 {
            for f in files {
                tick(f);
            }
            return Ok(Vec::new());
        }

        let tmp = std::env::temp_dir().join(format!(
            "usbav-clam-{}.txt",
            std::process::id()
        ));
        std::fs::write(&tmp, list.as_bytes())
            .map_err(|e| format!("写 clamscan 文件清单失败: {e}"))?;

        let mut cmd = Command::new(&self.exe);
        cmd.arg("-f").arg(&tmp).arg("--infected").arg("--no-summary");
        if let Some(db) = &self.database {
            cmd.arg(format!("--database={}", db.display()));
        }
        cmd.arg("--max-filesize=64M").arg("--max-scansize=512M");
        let output = cmd
            .output()
            .map_err(|e| format!("clamscan 启动失败: {e}"))?;
        let _ = std::fs::remove_file(&tmp);

        // ClamAV 结束后统一推进度（无逐文件回调）
        for f in files {
            tick(f);
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut hits = Vec::new();
        for line in stdout.lines() {
            let line = line.trim();
            let Some(rest) = line.strip_suffix(" FOUND") else {
                continue;
            };
            let Some((path, sig)) = rest.rsplit_once(": ") else {
                continue;
            };
            let rel = Path::new(path)
                .strip_prefix(&self.root)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| path.to_string());
            hits.push(
                Hit::new(rel, sig.trim(), Severity::High)
                    .with_note(format!("ClamAV 检出（{}）", self.version)),
            );
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        if hits.is_empty() && !output.status.success() && stderr.to_lowercase().contains("error") {
            return Err(format!(
                "clamscan 执行失败: {}",
                stderr.lines().next().unwrap_or_default()
            ));
        }
        Ok(hits)
    }
}
