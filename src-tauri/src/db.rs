//! SQLite 连接池 + 迁移

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::SqlitePool;
use tracing::info;

#[derive(Clone)]
pub struct Db {
    pub pool: SqlitePool,
    pub path: PathBuf,
}

/// exe 所在目录（便携模式判定基准）
pub fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

/// 便携模式：exe 同级存在 `data` 目录 → 数据全部落在该目录
pub fn portable_dir() -> Option<PathBuf> {
    let dir = exe_dir()?;
    let data = dir.join("data");
    if data.is_dir() {
        Some(data)
    } else {
        None
    }
}

/// 数据库路径解析顺序（禁止写死绝对路径）
/// 1. 环境变量 `USBAV_DB_PATH`
/// 2. 便携模式：`<exe 目录>\data\usbav.db`
/// 3. 默认：`%APPDATA%\com.usbav.log\usbav.db`
pub fn resolve_db_path() -> PathBuf {
    // 1) 环境变量最高优先（测试/运维覆盖）
    if let Ok(p) = std::env::var("USBAV_DB_PATH") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }

    // 2) 服务模式（LocalSystem）没有用户 APPDATA，统一落 ProgramData
    if std::env::var("USBAV_SERVICE").map(|v| v == "1").unwrap_or(false) {
        if let Ok(pd) = std::env::var("PROGRAMDATA") {
            let dir = PathBuf::from(pd).join("USBAV-Log");
            let _ = std::fs::create_dir_all(&dir);
            return dir.join("usbav.db");
        }
    }

    // 3) 便携模式：<exe>\data
    if let Some(data) = portable_dir() {
        return data.join("usbav.db");
    }

    // 4) 服务已部署 → 共用 ProgramData 库（仅当可写，否则退回用户目录）
    if let Ok(pd) = std::env::var("PROGRAMDATA") {
        let shared = PathBuf::from(pd).join("USBAV-Log").join("usbav.db");
        if shared.exists() {
            let writable = std::fs::OpenOptions::new().write(true).open(&shared).is_ok();
            if writable {
                return shared;
            }
            tracing::warn!("ProgramData 库不可写，回退用户目录: {}", shared.display());
        }
    }

    // 5) 默认：用户 APPDATA
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let dir = base.join("com.usbav.log");
    let _ = std::fs::create_dir_all(&dir);
    dir.join("usbav.db")
}
pub fn resolve_webview_dir() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("USBAV_WEBVIEW_DATA") {
        if !p.trim().is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    if let Some(data) = portable_dir() {
        return Some(data.join("webview"));
    }
    std::env::var("LOCALAPPDATA")
        .ok()
        .map(|p| PathBuf::from(p).join("com.usbav.log").join("EBWebView"))
}

impl Db {
    pub async fn open(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建数据目录失败: {}", parent.display()))?;
        }

        let opts = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(opts)
            .await
            .with_context(|| format!("打开数据库失败: {}", path.display()))?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .context("执行数据库迁移失败")?;

        info!("数据库就绪: {}", path.display());
        Ok(Db { pool, path })
    }
}
