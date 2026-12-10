//! 隔离区（Quarantine Vault）
//!
//! 原则：
//! - **只隔离，不"修复"**：启发式命中没有可修复的字节，能做的只有把文件从盘上拿走并留档
//! - 隔离是**可恢复**的：内容 + SHA256 + 原始路径都留下，恢复前校验哈希
//! - 存放默认 **AES-256-GCM 加密**（密钥在隔离区 `.key`，首次使用生成）
//! - 彻底删除属不可逆操作，单独 admin 权限
//! - 每一步写审计，`threats.action` 标记为 `quarantined` / `restored`

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

/// 隔离区根目录：默认与数据库同级 `quarantine/`
pub fn quarantine_dir(db_path: &Path) -> PathBuf {
    if let Ok(dir) = std::env::var("USBAV_QUARANTINE_DIR") {
        let p = PathBuf::from(dir);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    db_path
        .parent()
        .map(|p| p.join("quarantine"))
        .unwrap_or_else(|| PathBuf::from("quarantine"))
}

/// 密钥存储位置：与隔离区**分离**，默认在用户 AppData 下，用 Windows DPAPI 保护。
/// 可用 USBAV_QUARANTINE_KEY_FILE 覆盖。
pub fn key_store_path() -> PathBuf {
    if let Ok(p) = std::env::var("USBAV_QUARANTINE_KEY_FILE") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    base.join("USBAV-Log").join("quarantine.key")
}

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        data_in: *const DataBlob,
        desc: *const u16,
        entropy: *const DataBlob,
        reserved: *mut std::ffi::c_void,
        prompt: *mut std::ffi::c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        data_in: *const DataBlob,
        desc: *mut *mut u16,
        entropy: *const DataBlob,
        reserved: *mut std::ffi::c_void,
        prompt: *mut std::ffi::c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(p: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
}

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>> {
    let input = DataBlob {
        cb_data: plain.len() as u32,
        pb_data: plain.as_ptr() as *mut u8,
    };
    let mut out = DataBlob { cb_data: 0, pb_data: std::ptr::null_mut() };
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        anyhow::bail!("DPAPI 加密密钥失败（{}）", std::io::Error::last_os_error());
    }
    let bytes = unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize).to_vec() };
    unsafe { LocalFree(out.pb_data as *mut std::ffi::c_void) };
    Ok(bytes)
}

fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>> {
    let input = DataBlob {
        cb_data: cipher.len() as u32,
        pb_data: cipher.as_ptr() as *mut u8,
    };
    let mut out = DataBlob { cb_data: 0, pb_data: std::ptr::null_mut() };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        anyhow::bail!("DPAPI 解密密钥失败（{}）", std::io::Error::last_os_error());
    }
    let bytes = unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize).to_vec() };
    unsafe { LocalFree(out.pb_data as *mut std::ffi::c_void) };
    Ok(bytes)
}

const KEY_MAGIC: &[u8; 4] = b"QKEY";

fn save_key_protected(key: &[u8; 32], vault: &Path) -> Result<()> {
    let blob = dpapi_protect(key)?;
    let mut payload = Vec::with_capacity(blob.len() + 4);
    payload.extend_from_slice(KEY_MAGIC);
    payload.extend_from_slice(&blob);

    let primary = key_store_path();
    if let Some(dir) = primary.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if std::fs::write(&primary, &payload).is_ok() {
        return Ok(());
    }
    // 主路径不可写（受限终端/服务账号）→ 退到隔离区内，但仍用 DPAPI 保护，不落明文
    std::fs::create_dir_all(vault).context("创建隔离区目录失败")?;
    let fallback = vault.join(".key.dpapi");
    std::fs::write(&fallback, &payload).context("写入密钥文件失败（主路径与回退路径都失败）")?;
    tracing::warn!("密钥文件回退到 {}（主路径不可写）", fallback.display());
    Ok(())
}

fn load_protected_key(vault: &Path) -> Result<Option<[u8; 32]>> {
    let primary = key_store_path();
    let fallback = vault.join(".key.dpapi");
    let path = if primary.is_file() {
        primary
    } else if fallback.is_file() {
        fallback
    } else {
        return Ok(None);
    };
    let payload = std::fs::read(&path).context("读取密钥文件失败")?;
    if payload.len() < 8 || &payload[..4] != KEY_MAGIC {
        anyhow::bail!("密钥文件格式不正确: {}", path.display());
    }
    let plain = dpapi_unprotect(&payload[4..])?;
    if plain.len() != 32 {
        anyhow::bail!("密钥长度错误（{} != 32）", plain.len());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&plain);
    Ok(Some(key))
}

/// 读取或生成隔离区密钥。优先级：
/// 1. DPAPI 保护的密钥文件（AppData，与隔离区分离）
/// 2. 旧版 `隔离区/.key`（自动导入并删除旧文件）
/// 3. 全新随机生成
fn load_or_create_key(vault: &Path) -> Result<[u8; 32]> {
    if let Ok(Some(key)) = load_protected_key(vault) {
        return Ok(key);
    }

    // 旧版密钥迁移
    let legacy = vault.join(".key");
    if legacy.is_file() {
        let bytes = std::fs::read(&legacy).context("读取旧版密钥失败")?;
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            save_key_protected(&key, vault)?;
            // 校验新密钥可用后再删旧文件
            if load_protected_key(vault).ok().flatten().as_ref() == Some(&key) {
                let _ = std::fs::remove_file(&legacy);
            }
            return Ok(key);
        }
        anyhow::bail!("旧版隔离区密钥损坏（长度 {} != 32）", bytes.len());
    }

    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|e| anyhow::anyhow!("生成随机密钥失败: {e}"))?;
    save_key_protected(&key, vault)?;
    Ok(key)
}
#[derive(Debug, Clone, serde::Serialize)]
pub struct QuarantineRow {
    pub id: i64,
    pub threat_id: Option<i64>,
    pub event_id: Option<i64>,
    pub usb_no: String,
    pub orig_path: String,
    pub orig_abs: String,
    pub stored_path: String,
    pub sha256: String,
    pub size: i64,
    pub at: String,
    pub actor: String,
    pub action: String,
    pub encrypted: bool,
    pub restored_at: Option<String>,
    pub restored_by: Option<String>,
    pub note: String,
}

/// 把一个文件搬进隔离区（加密），并删除原文件。
/// 返回 (隔离区路径, sha256, 大小, 是否加密, nonce_hex)。
pub fn quarantine_file(
    vault: &Path,
    src_abs: &Path,
    expected_hash: Option<&str>,
) -> Result<(PathBuf, String, u64, bool, String)> {
    let meta = std::fs::metadata(src_abs)
        .with_context(|| format!("读取文件信息失败: {}", src_abs.display()))?;
    if !meta.is_file() {
        anyhow::bail!("不是普通文件: {}", src_abs.display());
    }
    let size = meta.len();

    let mut input = std::fs::File::open(src_abs)
        .with_context(|| format!("打开失败（可能被占用）: {}", src_abs.display()))?;
    std::fs::create_dir_all(vault).context("创建隔离区目录失败")?;
    let tmp = vault.join(format!("incoming-{}.tmp", std::process::id()));
    let mut out = std::fs::File::create(&tmp).context("创建隔离区文件失败")?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = input.read(&mut buf).context("读取源文件失败")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n]).context("写入隔离区失败")?;
    }
    out.flush().ok();
    drop(out);
    drop(input);
    let hash = format!("{:x}", hasher.finalize());

    if let Some(expected) = expected_hash {
        if !expected.is_empty() && !expected.eq_ignore_ascii_case(&hash) {
            let _ = std::fs::remove_file(&tmp);
            anyhow::bail!("文件在隔离过程中被改动（哈希不一致），已放弃");
        }
    }

    // 加密落盘
    let key = load_or_create_key(vault)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|e| anyhow::anyhow!("生成 nonce 失败: {e}"))?;
    let plaintext = std::fs::read(&tmp).context("读取暂存文件失败")?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
        .map_err(|_| anyhow::anyhow!("加密失败"))?;

    let bucket = vault.join(&hash[..2]);
    std::fs::create_dir_all(&bucket).context("创建隔离分桶失败")?;
    let ext = src_abs
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();
    let dest = bucket.join(format!("{hash}{ext}.qenc"));
    let mut enc_file = std::fs::File::create(&dest).context("创建加密文件失败")?;
    enc_file.write_all(&ciphertext).context("写入加密文件失败")?;
    enc_file.flush().ok();
    drop(enc_file);
    let _ = std::fs::remove_file(&tmp);

    // 删除原文件
    std::fs::remove_file(src_abs).with_context(|| {
        format!(
            "隔离文件已保存到 {}，但删除原文件失败（可能被占用）: {}",
            dest.display(),
            src_abs.display()
        )
    })?;

    Ok((dest, hash, size, true, hex(&nonce_bytes)))
}

/// 从隔离区恢复：解密 → 校验哈希 → 写回原路径。
pub fn restore_file(
    vault: &Path,
    stored: &Path,
    orig_abs: &Path,
    expected_hash: &str,
    encrypted: bool,
    nonce_hex: &str,
) -> Result<()> {
    let bytes = std::fs::read(stored).context("读取隔离文件失败")?;
    let plain: Vec<u8> = if encrypted {
        let key = load_or_create_key(vault)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        let nonce_bytes = unhex(nonce_hex).ok_or_else(|| anyhow::anyhow!("nonce 损坏"))?;
        if nonce_bytes.len() != 12 {
            anyhow::bail!("nonce 长度错误");
        }
        cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), bytes.as_ref())
            .map_err(|_| anyhow::anyhow!("解密失败（密钥或文件损坏）"))?
    } else {
        bytes
    };

    let mut hasher = Sha256::new();
    hasher.update(&plain);
    let hash = format!("{:x}", hasher.finalize());
    if !hash.eq_ignore_ascii_case(expected_hash) {
        anyhow::bail!("隔离文件校验失败（哈希不一致），拒绝恢复");
    }
    if let Some(parent) = orig_abs.parent() {
        std::fs::create_dir_all(parent).context("创建原目录失败")?;
    }
    if orig_abs.exists() {
        anyhow::bail!("原位置已有同名文件，请先处理后再恢复: {}", orig_abs.display());
    }
    std::fs::write(orig_abs, &plain).context("写回原文件失败")?;
    std::fs::remove_file(stored).ok();
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub async fn insert_row(
    pool: &SqlitePool,
    threat_id: Option<i64>,
    event_id: Option<i64>,
    usb_no: &str,
    orig_path: &str,
    orig_abs: &str,
    stored_path: &str,
    sha256: &str,
    size: i64,
    encrypted: bool,
    nonce_hex: &str,
    actor: &str,
) -> Result<i64> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO quarantine(threat_id, event_id, usb_no, orig_path, orig_abs, stored_path,
                                sha256, size, at, actor, action, encrypted, nonce_hex)
         VALUES(?,?,?,?,?,?,?,?,?,?, 'quarantined', ?, ?) RETURNING id",
    )
    .bind(threat_id)
    .bind(event_id)
    .bind(usb_no)
    .bind(orig_path)
    .bind(orig_abs)
    .bind(stored_path)
    .bind(sha256)
    .bind(size)
    .bind(crate::numbering::now_ts())
    .bind(actor)
    .bind(encrypted as i64)
    .bind(nonce_hex)
    .fetch_one(pool)
    .await?;
    Ok(id)
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<QuarantineRow>> {
    let rows = sqlx::query(
        "SELECT id, threat_id, event_id, usb_no, orig_path, orig_abs, stored_path,
                sha256, size, at, actor, action, encrypted, restored_at, restored_by, note
           FROM quarantine ORDER BY id DESC LIMIT 500",
    )
    .fetch_all(pool)
    .await?;
    use sqlx::Row;
    Ok(rows
        .into_iter()
        .map(|r| QuarantineRow {
            id: r.get("id"),
            threat_id: r.try_get("threat_id").ok(),
            event_id: r.try_get("event_id").ok(),
            usb_no: r.get("usb_no"),
            orig_path: r.get("orig_path"),
            orig_abs: r.get("orig_abs"),
            stored_path: r.get("stored_path"),
            sha256: r.get("sha256"),
            size: r.get("size"),
            at: r.get("at"),
            actor: r.get("actor"),
            action: r.get("action"),
            encrypted: r.get::<i64, _>("encrypted") != 0,
            restored_at: r.try_get("restored_at").ok(),
            restored_by: r.try_get("restored_by").ok(),
            note: r.get("note"),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_of(tag: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-data")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn encrypt_restore_and_tamper_guard() {
        // 场景 1：加密 + 恢复
        let dir = dir_of("qenc");
        let src = dir.join("evil.exe");
        std::fs::write(&src, b"not-really-evil").unwrap();
        let vault = dir.join("vault");
        let (stored, hash, size, enc, nonce) = quarantine_file(&vault, &src, None).unwrap();
        assert!(!src.exists());
        assert!(enc, "默认应加密");
        assert_eq!(size, 15);
        let raw = std::fs::read(&stored).unwrap();
        assert!(!raw.windows(7).any(|w| w == b"not-rea"), "落盘内容不应是明文");
        restore_file(&vault, &stored, &src, &hash, enc, &nonce).unwrap();
        assert_eq!(std::fs::read(&src).unwrap(), b"not-really-evil");
        assert!(!stored.exists());

        // 场景 2：篡改密文后拒绝恢复
        let dir2 = dir_of("qbad");
        let src2 = dir2.join("a.bin");
        std::fs::write(&src2, b"data").unwrap();
        let vault2 = dir2.join("vault");
        let (stored2, hash2, _, enc2, nonce2) = quarantine_file(&vault2, &src2, None).unwrap();
        let mut raw2 = std::fs::read(&stored2).unwrap();
        let last = raw2.len() - 1;
        raw2[last] ^= 0xff;
        std::fs::write(&stored2, raw2).unwrap();
        assert!(restore_file(&vault2, &stored2, &src2, &hash2, enc2, &nonce2).is_err());
        assert!(!src2.exists());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }
}
// ================= 保留期与配额 =================

#[derive(Debug, Clone, serde::Serialize)]
pub struct QuarantineInfo {
    pub retained: i64,
    pub used_bytes: i64,
    pub retention_days: i64,
    pub max_bytes: i64,
}

pub async fn info(pool: &SqlitePool) -> Result<QuarantineInfo> {
    let retained: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM quarantine WHERE action = 'quarantined'")
            .fetch_one(pool)
            .await?;
    let used_bytes: i64 =
        sqlx::query_scalar("SELECT COALESCE(SUM(size), 0) FROM quarantine WHERE action = 'quarantined'")
            .fetch_one(pool)
            .await?;
    Ok(QuarantineInfo {
        retained,
        used_bytes,
        retention_days: crate::audit::policy_i64(pool, "quarantine.retention_days", 90).await,
        max_bytes: crate::audit::policy_i64(pool, "quarantine.max_bytes", 5 * 1024 * 1024 * 1024)
            .await,
    })
}

/// 按保留期与配额清理隔离文件；返回 (超期销毁数, 超额销毁数)
pub async fn enforce(pool: &SqlitePool, _vault: &Path) -> Result<(usize, usize)> {
    use sqlx::Row;

    let retention_days = crate::audit::policy_i64(pool, "quarantine.retention_days", 90).await;
    let max_bytes = crate::audit::policy_i64(pool, "quarantine.max_bytes", 5 * 1024 * 1024 * 1024)
        .await;

    let rows = sqlx::query(
        "SELECT id, stored_path, at, size FROM quarantine
          WHERE action = 'quarantined' ORDER BY at ASC",
    )
    .fetch_all(pool)
    .await?;

    let now = chrono::Utc::now();
    let mut alive: Vec<(i64, String, i64, bool)> = Vec::new();
    for r in rows {
        let id: i64 = r.get("id");
        let stored: String = r.get("stored_path");
        let at: String = r.get("at");
        let size: i64 = r.get("size");
        let expired = if retention_days > 0 {
            match chrono::DateTime::parse_from_rfc3339(&at) {
                Ok(ts) => (now - ts.with_timezone(&chrono::Utc)).num_days() >= retention_days,
                Err(_) => false,
            }
        } else {
            false
        };
        alive.push((id, stored, size.max(0), expired));
    }

    let mut expired_count = 0usize;
    let mut quota_count = 0usize;
    let mut remaining: Vec<(i64, String, i64)> = Vec::new();
    for (id, stored, size, expired) in alive {
        if expired {
            purge_one(pool, id, &stored, "retention").await?;
            expired_count += 1;
        } else {
            remaining.push((id, stored, size));
        }
    }

    if max_bytes > 0 {
        let mut total: i64 = remaining.iter().map(|(_, _, s)| *s).sum();
        for (id, stored, size) in remaining.into_iter() {
            if total <= max_bytes {
                break;
            }
            purge_one(pool, id, &stored, "quota").await?;
            total -= size;
            quota_count += 1;
        }
    }

    Ok((expired_count, quota_count))
}

async fn purge_one(pool: &SqlitePool, id: i64, stored: &str, reason: &str) -> Result<()> {
    let _ = std::fs::remove_file(stored);
    sqlx::query(
        "UPDATE quarantine SET action = 'purged', note = ? WHERE id = ? AND action = 'quarantined'",
    )
    .bind(format!("auto:{reason}"))
    .bind(id)
    .execute(pool)
    .await?;
    let _ = crate::audit::write(
        pool,
        "system",
        "quarantine.purge_auto",
        stored,
        &format!("reason={reason} id={id}"),
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod retention_tests {
    use super::*;

    async fn seed(pool: &SqlitePool, at: &str, size: i64, path: &str) {
        sqlx::query(
            "INSERT INTO quarantine(orig_path, orig_abs, stored_path, sha256, size, at, actor, action)
             VALUES(?,?,?,?,?,?, 'system', 'quarantined')",
        )
        .bind("x")
        .bind("y")
        .bind(path)
        .bind("h")
        .bind(size)
        .bind(at)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn retention_and_quota_purge_oldest() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-data")
            .join(format!("qret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::db::Db::open(dir.join("r.db")).await.unwrap();

        sqlx::query("UPDATE policies SET value='30' WHERE key='quarantine.retention_days'")
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE policies SET value='100' WHERE key='quarantine.max_bytes'")
            .execute(&db.pool)
            .await
            .unwrap();

        let old = "2020-01-01T00:00:00Z";
        let fresh = chrono::Utc::now().to_rfc3339();
        seed(&db.pool, old, 10, "/tmp/a").await;
        seed(&db.pool, old, 10, "/tmp/b").await;
        seed(&db.pool, &fresh, 40, "/tmp/c").await;
        seed(&db.pool, &fresh, 40, "/tmp/d").await;

        let (expired, quota) = enforce(&db.pool, &dir).await.unwrap();
        assert_eq!(expired, 2, "两条超期应被销毁");
        assert_eq!(quota, 0);

        seed(&db.pool, &chrono::Utc::now().to_rfc3339(), 200, "/tmp/e").await;
        let (expired2, quota2) = enforce(&db.pool, &dir).await.unwrap();
        assert_eq!(expired2, 0);
        assert!(quota2 >= 2, "超额时应销毁最旧的: {quota2}");

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}