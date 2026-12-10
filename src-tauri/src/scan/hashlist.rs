//! 离线哈希黑名单引擎
//!
//! 用途：工厂内网无法连云端时，用上级下发或本单位积累的 IOC 哈希做确定性判定。
//! 命中即「已知样本」，比启发式更硬。

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};

use super::engine::{Engine, EngineResult, Hit, ScanFile, Severity};

pub struct HashListEngine {
    /// sha256 -> (显示名, 级别)
    map: HashMap<String, (String, Severity)>,
    max_bytes: u64,
}

impl HashListEngine {
    pub async fn load(pool: &SqlitePool, max_bytes: u64) -> Result<Self> {
        let rows = sqlx::query("SELECT hash, name, severity FROM hash_lists")
            .fetch_all(pool)
            .await
            .context("读取哈希黑名单失败")?;
        let mut map = HashMap::new();
        for row in rows {
            let hash: String = row.get("hash");
            let name: String = row.get("name");
            let sev: String = row.get("severity");
            let severity = match sev.as_str() {
                "low" => Severity::Low,
                "medium" => Severity::Medium,
                "critical" => Severity::Critical,
                _ => Severity::High,
            };
            map.insert(hash.to_ascii_lowercase(), (name, severity));
        }
        Ok(Self { map, max_bytes })
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

impl Engine for HashListEngine {
    fn id(&self) -> &'static str {
        "hashlist"
    }

    fn label(&self) -> String {
        format!("离线哈希黑名单（{} 条）", self.map.len())
    }

    fn available(&self) -> bool {
        !self.map.is_empty()
    }

    fn scan(&self, files: &[ScanFile], tick: &mut dyn FnMut(&ScanFile)) -> EngineResult {
        let mut hits = Vec::new();
        for file in files {
            tick(file);
            if file.size > self.max_bytes {
                continue; // 超大文件跳过哈希，避免拖住产线
            }
            let digest = match sha256_file(&file.abs) {
                Ok(d) => d,
                Err(_) => continue, // 文件被占用/已拔出
            };
            if let Some((name, severity)) = self.map.get(&digest) {
                hits.push(
                    Hit::new(&file.rel, name.clone(), *severity)
                        .with_note(format!("SHA256 命中离线黑名单：{digest}")),
                );
            }
        }
        Ok(hits)
    }
}
