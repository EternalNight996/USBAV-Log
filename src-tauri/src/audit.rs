//! 审计日志（带哈希链）
//!
//! 所有"谁在什么时候对什么做了什么"都写这里；`self_hash` 串联上一条，
//! 便于发现中间被删改。

use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

pub async fn write(pool: &SqlitePool, actor: &str, action: &str, target: &str, detail: &str) -> Result<()> {
    let ts = crate::numbering::now_ts();
    let prev: Option<String> =
        sqlx::query_scalar("SELECT self_hash FROM audit_log ORDER BY id DESC LIMIT 1")
            .fetch_optional(pool)
            .await?;
    let mut h = Sha256::new();
    h.update(prev.as_deref().unwrap_or("").as_bytes());
    h.update(ts.as_bytes());
    h.update(action.as_bytes());
    h.update(target.as_bytes());
    h.update(detail.as_bytes());
    let self_hash = format!("{:x}", h.finalize());
    sqlx::query(
        "INSERT INTO audit_log(at, actor, action, target, detail, prev_hash, self_hash)
         VALUES(?,?,?,?,?,?,?)",
    )
    .bind(&ts)
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(detail)
    .bind(prev.as_deref().unwrap_or(""))
    .bind(&self_hash)
    .execute(pool)
    .await?;
    Ok(())
}

/// 读整数策略（不存在或解析失败时用默认值）
pub async fn policy_i64(pool: &SqlitePool, key: &str, default: i64) -> i64 {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM policies WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    raw.and_then(|v| v.trim_matches('"').trim().parse::<i64>().ok())
        .unwrap_or(default)
}
