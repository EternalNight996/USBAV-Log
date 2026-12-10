//! 扫描引擎抽象层

use std::path::PathBuf;

use serde::Serialize;

/// 待扫文件
#[derive(Debug, Clone)]
pub struct ScanFile {
    pub abs: PathBuf,
    /// 相对 U 盘根的路径（留档用）
    pub rel: String,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// 一条命中
#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub rel: String,
    pub name: String,
    pub severity: Severity,
    pub action: String,
    pub note: String,
}

impl Hit {
    pub fn new(rel: impl Into<String>, name: impl Into<String>, severity: Severity) -> Self {
        Self {
            rel: rel.into(),
            name: name.into(),
            severity,
            action: "detect".to_string(),
            note: String::new(),
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = note.into();
        self
    }
}

/// 引擎执行结果：Ok(命中列表) / Err(引擎不可用或执行失败的原因)
pub type EngineResult = Result<Vec<Hit>, String>;

pub trait Engine: Send + Sync {
    /// 稳定 id，用于策略与落库
    fn id(&self) -> &'static str;
    /// 展示名
    fn label(&self) -> String;
    /// 当前是否可用（未安装 / 被禁用时返回 false，编排器会跳过并记录）
    fn available(&self) -> bool;
    /// 是否为「批处理」引擎：整盘一次调用、无逐文件回调
    /// （编排器不会给它逐文件进度，避免进度条回退）
    fn is_batch(&self) -> bool {
        false
    }
    /// 执行扫描；`tick` 每处理一个文件调用一次，用于推进进度
    fn scan(&self, files: &[ScanFile], tick: &mut dyn FnMut(&ScanFile)) -> EngineResult;
}

/// 取小写扩展名（不含点）
pub fn ext_of(path: &str) -> String {
    match path.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// 判断是否为「双扩展名伪装」：invoice.pdf.exe 这类
pub fn double_extension(path: &str) -> Option<(String, String)> {
    const EXEC_EXTS: &[&str] = &[
        "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "cpl",
        "jar", "msi",
    ];
    const BAIT_EXTS: &[&str] = &[
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif",
        "mp4", "avi", "zip", "rar", "7z", "csv", "rtf", "wps",
    ];
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let (stem, outer) = file.rsplit_once('.')?;
    let outer = outer.to_ascii_lowercase();
    if !EXEC_EXTS.contains(&outer.as_str()) {
        return None;
    }
    let (_, inner) = stem.rsplit_once('.')?;
    let inner = inner.to_ascii_lowercase();
    if BAIT_EXTS.contains(&inner.as_str()) {
        Some((inner, outer))
    } else {
        None
    }
}

/// 是否根目录下的散文件（U 盘根目录直接放可执行文件是高危特征）
pub fn is_root_level(rel: &str) -> bool {
    !rel.contains(['\\', '/'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_extension_detection() {
        assert!(double_extension("发票.pdf.exe").is_some());
        assert!(double_extension("dir\\photo.JPG.SCR").is_some());
        assert!(double_extension("normal.exe").is_none());
        assert!(double_extension("archive.zip").is_none());
    }

    #[test]
    fn ext_and_root() {
        assert_eq!(ext_of("a\\b\\C.EXE"), "exe");
        assert_eq!(ext_of("noext"), "");
        assert!(is_root_level("autorun.inf"));
        assert!(!is_root_level("sub\\autorun.inf"));
    }
}
