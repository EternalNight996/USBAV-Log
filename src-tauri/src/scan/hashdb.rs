//! 离线特征库引擎：ClamAV 官方哈希特征（MD5 / SHA256）本地匹配
//!
//! 特征库随安装包分发（`tools/signatures/watchlist.bin`），完全离线，无需 ClamAV 二进制。
//! 匹配方式：文件大小先过滤 → MD5/SHA256 命中 → 报出特征名。

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use md5::Md5;
use sha2::{Digest, Sha256};

use super::engine::{Engine, EngineResult, Hit, ScanFile};

const MAGIC: &[u8; 8] = b"USBAVHS1";
const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;

struct Db {
    names: Vec<String>,
    md5: HashMap<u64, Vec<([u8; 16], u32)>>,
    sha: HashMap<u64, Vec<([u8; 32], u32)>>,
    path: PathBuf,
}

static DB: OnceLock<Option<Db>> = OnceLock::new();

pub fn db_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("USBAV_HASHDB") {
        if !p.trim().is_empty() {
            let p = PathBuf::from(p);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidates = [
        dir.join("tools").join("signatures").join("watchlist.bin"),
        dir.join("signatures").join("watchlist.bin"),
        dir.join("..").join("tools").join("signatures").join("watchlist.bin"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn read_u32(buf: &[u8], off: &mut usize) -> Option<u32> {
    if *off + 4 > buf.len() {
        return None;
    }
    let v = u32::from_le_bytes(buf[*off..*off + 4].try_into().ok()?);
    *off += 4;
    Some(v)
}

fn read_u64(buf: &[u8], off: &mut usize) -> Option<u64> {
    if *off + 8 > buf.len() {
        return None;
    }
    let v = u64::from_le_bytes(buf[*off..*off + 8].try_into().ok()?);
    *off += 8;
    Some(v)
}

fn load() -> Option<Db> {
    let path = db_path()?;
    let mut file = File::open(&path).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    if buf.len() < 20 || &buf[..8] != MAGIC {
        tracing::warn!("离线特征库格式不正确: {}", path.display());
        return None;
    }
    let mut off = 8usize;
    let n_names = read_u32(&buf, &mut off)? as usize;
    let n_idx = read_u32(&buf, &mut off)? as usize;
    let blob_len = read_u32(&buf, &mut off)? as usize;
    if off + blob_len + n_idx * 4 > buf.len() {
        return None;
    }
    let blob = &buf[off..off + blob_len];
    off += blob_len;
    let mut idx = Vec::with_capacity(n_idx);
    for _ in 0..n_idx {
        idx.push(read_u32(&buf, &mut off)? as usize);
    }
    off += 0; // idx 已读完
    let names = idx
        .iter()
        .map(|&start| {
            let end = blob[start..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|p| start + p)
                .unwrap_or(blob_len);
            String::from_utf8_lossy(&blob[start..end]).to_string()
        })
        .collect::<Vec<_>>();
    if names.len() != n_names {
        tracing::warn!("特征库名字数量不符: {} != {}", names.len(), n_names);
    }

    let n_md5 = read_u32(&buf, &mut off)? as usize;
    let mut md5: HashMap<u64, Vec<([u8; 16], u32)>> = HashMap::with_capacity(n_md5);
    for _ in 0..n_md5 {
        let size = read_u64(&buf, &mut off)?;
        if off + 16 + 4 > buf.len() {
            return None;
        }
        let mut d = [0u8; 16];
        d.copy_from_slice(&buf[off..off + 16]);
        off += 16;
        let nid = read_u32(&buf, &mut off)?;
        md5.entry(size).or_default().push((d, nid));
    }
    let n_sha = read_u32(&buf, &mut off)? as usize;
    let mut sha: HashMap<u64, Vec<([u8; 32], u32)>> = HashMap::with_capacity(n_sha);
    for _ in 0..n_sha {
        let size = read_u64(&buf, &mut off)?;
        if off + 32 + 4 > buf.len() {
            return None;
        }
        let mut d = [0u8; 32];
        d.copy_from_slice(&buf[off..off + 32]);
        off += 32;
        let nid = read_u32(&buf, &mut off)?;
        sha.entry(size).or_default().push((d, nid));
    }
    tracing::info!(
        "离线特征库已加载：{} 条（MD5 {} / SHA256 {}）",
        md5.values().map(|v| v.len()).sum::<usize>() + sha.values().map(|v| v.len()).sum::<usize>(),
        md5.values().map(|v| v.len()).sum::<usize>(),
        sha.values().map(|v| v.len()).sum::<usize>()
    );
    Some(Db { names, md5, sha, path })
}

fn db() -> Option<&'static Db> {
    DB.get_or_init(load).as_ref()
}

/// 供状态面板显示：返回 (MD5 条数, SHA256 条数, 文件路径)
pub fn summary() -> Option<(usize, usize, String)> {
    let d = db()?;
    Some((
        d.md5.values().map(|v| v.len()).sum(),
        d.sha.values().map(|v| v.len()).sum(),
        d.path.display().to_string(),
    ))
}

fn hash_file(path: &Path, need_md5: bool, need_sha: bool) -> Option<(u64, [u8; 16], [u8; 32])> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_HASH_BYTES {
        return None;
    }
    let f = File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(64 * 1024, f);
    let mut md5 = Md5::new();
    let mut sha = Sha256::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if need_md5 {
            md5.update(&chunk[..n]);
        }
        if need_sha {
            sha.update(&chunk[..n]);
        }
    }
    Some((
        total,
        md5.finalize().into(),
        sha.finalize().into(),
    ))
}

pub struct HashDbEngine {
    pub root: PathBuf,
}

impl HashDbEngine {
    pub fn locate(root: &Path) -> Option<Self> {
        db()?;
        Some(Self {
            root: root.to_path_buf(),
        })
    }
}

impl Engine for HashDbEngine {
    fn id(&self) -> &'static str {
        "hashdb"
    }

    fn label(&self) -> String {
        db()
            .map(|d| {
                let total = d.md5.values().map(|v| v.len()).sum::<usize>()
                    + d.sha.values().map(|v| v.len()).sum::<usize>();
                format!("离线特征库({total})")
            })
            .unwrap_or_else(|| "离线特征库".to_string())
    }

    fn available(&self) -> bool {
        db().is_some()
    }

    fn is_batch(&self) -> bool {
        false
    }

    fn scan(
        &self,
        files: &[ScanFile],
        tick: &mut dyn FnMut(&ScanFile),
    ) -> EngineResult {
        let Some(d) = db() else {
            return Err("离线特征库未加载".to_string());
        };

        // 性能取舍：哈希比对只对"可能有毒"的文件做，避免整盘 50GB 全量哈希。
        // - 只处理 ≤ MAX_HASH_BYTES 的文件（默认 32MB，可用环境变量覆盖）
        // - 跳过明确的多媒体/镜像/压缩大文件（哈希特征主要覆盖可执行体与文档）
        let max_bytes: u64 = std::env::var("USBAV_HASHDB_MAX_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(32 * 1024 * 1024);

        let candidates: Vec<&ScanFile> = files
            .iter()
            .filter(|f| {
                let ext = f
                    .rel
                    .rsplit_once('.')
                    .map(|(_, e)| e.to_ascii_lowercase())
                    .unwrap_or_default();
                !matches!(
                    ext.as_str(),
                    "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "mp3" | "flac" | "wav"
                        | "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "ico" | "iso"
                        | "vhd" | "vhdx" | "img" | "vmdk"
                )
            })
            .collect();

        // 先 tick 全部文件，让进度立刻动起来（大文件哈希前也先报进度）
        for f in files {
            tick(f);
        }

        let hits = std::sync::Mutex::new(Vec::new());
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8);

        std::thread::scope(|scope| {
            let chunk = (candidates.len() + threads - 1).max(1) / threads;
            for part in candidates.chunks(chunk.max(1)) {
                let hits_ref = &hits;
                scope.spawn(move || {
                    for f in part {
                        let abs = self.root.join(&f.rel);
                        let Ok(meta) = std::fs::metadata(&abs) else {
                            continue;
                        };
                        if meta.len() > max_bytes {
                            continue;
                        }
                        // 先按大小过滤：只有大小命中特征库的文件才值得读内容
                        let size = meta.len();
                        let need_md5 = d.md5.contains_key(&size);
                        let need_sha = d.sha.contains_key(&size);
                        if !need_md5 && !need_sha {
                            continue;
                        }
                        let Some((size, md5, sha)) = hash_file(&abs, need_md5, need_sha) else {
                            continue;
                        };
                        let mut local = Vec::new();
                        if let Some(list) = d.md5.get(&size) {
                            for (digest, nid) in list {
                                if digest == &md5 {
                                    local.push((f.rel.clone(), *nid, "MD5"));
                                }
                            }
                        }
                        if local.is_empty() {
                            if let Some(list) = d.sha.get(&size) {
                                for (digest, nid) in list {
                                    if digest == &sha {
                                        local.push((f.rel.clone(), *nid, "SHA256"));
                                    }
                                }
                            }
                        }
                        if !local.is_empty() {
                            let mut guard = hits_ref.lock().unwrap();
                            for (rel, nid, kind) in local {
                                let name = d
                                    .names
                                    .get(nid as usize)
                                    .cloned()
                                    .unwrap_or_else(|| "Offline.Signature".to_string());
                                guard.push(Hit {
                                    rel,
                                    name: format!("{name} ({kind})"),
                                    severity: crate::scan::engine::Severity::High,
                                    action: "detect".to_string(),
                                    note: "离线特征库命中".to_string(),
                                });
                            }
                        }
                    }
                });
            }
        });

        Ok(hits.into_inner().unwrap())
    }
}