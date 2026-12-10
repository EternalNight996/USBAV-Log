//! U 盘高危特征引擎（启发式，无需病毒库，离线可用）
//!
//! 覆盖工厂 U 盘最常见的摆渡/蠕虫特征：
//! - `autorun.inf`（U 盘自启动，典型蠕虫入口）
//! - 双扩展名伪装（`发票.pdf.exe`、`照片.jpg.scr`）
//! - 根目录散落的可执行文件（正常资料盘极少出现）
//! - 根目录快捷方式（常被做成指向 cmd/powershell 的钓鱼入口）

use super::engine::{
    double_extension, ext_of, is_root_level, Engine, EngineResult, Hit, ScanFile, Severity,
};

const ROOT_EXEC_EXTS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "cpl", "msi",
];

pub struct HeuristicEngine;

impl Engine for HeuristicEngine {
    fn id(&self) -> &'static str {
        "heuristic"
    }

    fn label(&self) -> String {
        "U盘高危特征".to_string()
    }

    fn available(&self) -> bool {
        true
    }

    fn scan(&self, files: &[ScanFile], tick: &mut dyn FnMut(&ScanFile)) -> EngineResult {
        let mut hits = Vec::new();
        for file in files {
            tick(file);
            let name = file
                .rel
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&file.rel)
                .to_ascii_lowercase();
            let ext = ext_of(&file.rel);

            if name == "autorun.inf" {
                hits.push(
                    Hit::new(&file.rel, "U盘自启动脚本 autorun.inf", Severity::High)
                        .with_note("U 盘蠕虫/摆渡病毒的经典入口，正常资料盘不应存在"),
                );
                continue;
            }

            if let Some((bait, exec)) = double_extension(&file.rel) {
                hits.push(
                    Hit::new(
                        &file.rel,
                        format!("双扩展名伪装 .{bait}.{exec}"),
                        Severity::High,
                    )
                    .with_note("用文档扩展名骗过肉眼，实际是可执行文件"),
                );
                continue;
            }

            if is_root_level(&file.rel) && ROOT_EXEC_EXTS.contains(&ext.as_str()) {
                hits.push(
                    Hit::new(&file.rel, format!("U盘根目录可执行文件 .{ext}"), Severity::Medium)
                        .with_note("正常资料盘不应在根目录直接放可执行文件，需人工确认"),
                );
                continue;
            }

            if is_root_level(&file.rel) && ext == "lnk" {
                hits.push(
                    Hit::new(&file.rel, "U盘根目录快捷方式 .lnk", Severity::Low)
                        .with_note("可能是指向 cmd/powershell 的钓鱼快捷方式"),
                );
            }
        }
        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn f(rel: &str) -> ScanFile {
        ScanFile {
            abs: PathBuf::from(rel),
            rel: rel.to_string(),
            size: 1,
        }
    }

    #[test]
    fn flags_autorun_and_spoofed_names() {
        let files = vec![
            f("autorun.inf"),
            f("发票.pdf.exe"),
            f("setup.exe"),
            f("doc\\report.pdf"),
            f("readme.txt"),
        ];
        let hits = HeuristicEngine.scan(&files, &mut |_| {}).unwrap();
        let names: Vec<String> = hits.iter().map(|h| h.name.clone()).collect();
        assert!(names.iter().any(|n| n.contains("autorun")));
        assert!(names.iter().any(|n| n.contains("双扩展名")));
        assert!(names.iter().any(|n| n.contains("根目录可执行")));
        assert_eq!(hits.len(), 3, "干净的 pdf/txt 不应命中: {names:?}");
    }
}
