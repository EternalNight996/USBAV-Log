//! 本地账号与角色（M3）
//!
//! - 三角色：operator（操作员）/ auditor（审核员）/ admin（管理员）
//! - PIN 用 SHA256(salt + ":" + pin) 存库，不存明文
//! - 登录态放内存（AppState.session），程序退出即失效
//! - 首次启动自动建 admin（默认 PIN 123456，可用 USBAV_ADMIN_PIN 覆盖）

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserView {
    pub username: String,
    pub display_name: String,
    pub role: String,
}

pub type Session = Arc<Mutex<Option<UserView>>>;

pub fn new_session() -> Session {
    Arc::new(Mutex::new(None))
}

pub fn hash_pin(pin: &str, salt: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(pin.as_bytes());
    format!("{:x}", h.finalize())
}

fn new_salt(seed: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    h.update(nanos.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let hex = format!("{:x}", h.finalize());
    hex[..16].to_string()
}

pub fn now_ts() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// 首次启动建管理员账号；返回是否新建
pub async fn bootstrap_admin(pool: &SqlitePool, default_pin: &str) -> anyhow::Result<bool> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    if count > 0 {
        return Ok(false);
    }
    let salt = new_salt("admin");
    let hash = hash_pin(default_pin, &salt);
    sqlx::query(
        "INSERT INTO users(username, display_name, role, pin_salt, pin_hash, enabled, created_at)
         VALUES('admin', '系统管理员', 'admin', ?, ?, 1, ?)",
    )
    .bind(&salt)
    .bind(&hash)
    .bind(now_ts())
    .execute(pool)
    .await?;
    Ok(true)
}

pub async fn login(
    pool: &SqlitePool,
    session: &Session,
    username: &str,
    pin: &str,
) -> Result<UserView, String> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT username, display_name, role, pin_salt, pin_hash, enabled
           FROM users WHERE username = ? COLLATE NOCASE",
    )
    .bind(username.trim())
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;

    let Some(row) = row else {
        return Err("账号或 PIN 不正确".into());
    };
    let enabled: i64 = row.get("enabled");
    if enabled == 0 {
        return Err("账号已停用".into());
    }
    let salt: String = row.get("pin_salt");
    let stored: String = row.get("pin_hash");
    if hash_pin(pin, &salt) != stored {
        return Err("账号或 PIN 不正确".into());
    }

    let view = UserView {
        username: row.get("username"),
        display_name: row.get("display_name"),
        role: row.get("role"),
    };
    *session.lock().unwrap() = Some(view.clone());

    let _ = sqlx::query("UPDATE users SET last_login_at = ? WHERE username = ?")
        .bind(now_ts())
        .bind(&view.username)
        .execute(pool)
        .await;
    Ok(view)
}

pub fn logout(session: &Session) {
    *session.lock().unwrap() = None;
}

pub fn current(session: &Session) -> Option<UserView> {
    session.lock().unwrap().clone()
}

/// 角色校验：roles 为空表示只要登录即可
pub fn require(session: &Session, roles: &[&str]) -> Result<UserView, String> {
    let guard = session.lock().unwrap();
    match guard.as_ref() {
        Some(u) if roles.is_empty() || roles.contains(&u.role.as_str()) => Ok(u.clone()),
        Some(_) => Err("权限不足：需要审核员或管理员".into()),
        None => Err("未登录".into()),
    }
}

pub async fn create_user(
    pool: &SqlitePool,
    username: &str,
    display_name: &str,
    role: &str,
    pin: &str,
) -> Result<(), String> {
    let username = username.trim();
    if username.is_empty() || pin.len() < 6 {
        return Err("账号不能为空，PIN 至少 6 位".into());
    }
    if !["operator", "auditor", "admin"].contains(&role) {
        return Err("角色不合法".into());
    }
    let salt = new_salt(username);
    let hash = hash_pin(pin, &salt);
    sqlx::query(
        "INSERT INTO users(username, display_name, role, pin_salt, pin_hash, enabled, created_at)
         VALUES(?,?,?,?,?,1,?)",
    )
    .bind(username)
    .bind(display_name)
    .bind(role)
    .bind(&salt)
    .bind(&hash)
    .bind(now_ts())
    .execute(pool)
    .await
    .map_err(|e| format!("创建失败（账号可能已存在）：{e}"))?;
    Ok(())
}

pub async fn reset_pin(pool: &SqlitePool, username: &str, new_pin: &str) -> Result<(), String> {
    if new_pin.len() < 6 {
        return Err("PIN 至少 6 位".into());
    }
    let salt = new_salt(username);
    let hash = hash_pin(new_pin, &salt);
    let res = sqlx::query("UPDATE users SET pin_salt = ?, pin_hash = ? WHERE username = ?")
        .bind(&salt)
        .bind(&hash)
        .bind(username)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    if res.rows_affected() == 0 {
        return Err("账号不存在".into());
    }
    Ok(())
}

pub async fn set_enabled(pool: &SqlitePool, username: &str, enabled: bool) -> Result<(), String> {
    let res = sqlx::query("UPDATE users SET enabled = ? WHERE username = ?")
        .bind(enabled as i64)
        .bind(username)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    if res.rows_affected() == 0 {
        return Err("账号不存在".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_hash_is_salted_and_stable() {
        let a = hash_pin("123456", "salt-a");
        let b = hash_pin("123456", "salt-a");
        let c = hash_pin("123456", "salt-b");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }
}
/// 校验任意启用状态管理员的 PIN（用于关闭程序等敏感操作）
pub async fn verify_admin_pin(pool: &SqlitePool, pin: &str) -> bool {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT pin_salt, pin_hash FROM users WHERE role = 'admin' AND enabled = 1",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    rows.into_iter().any(|r| {
        let salt: String = r.get("pin_salt");
        let stored: String = r.get("pin_hash");
        hash_pin(pin, &salt) == stored
    })
}