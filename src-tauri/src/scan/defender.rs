//! Microsoft Defender 适配（批处理引擎）
//!
//! 设计要点：
//! 1. **健康检查**：`Get-MpComputerStatus` 取服务状态与病毒库版本/日期；
//!    服务被第三方 AV 接管时 `AMServiceEnabled=false`，引擎标记为不可用并给出原因。
//! 2. **扫描**：`MpCmdRun.exe -Scan -ScanType 3 -File <root> -DisableRemediation`
//!    （只检测不处置，保留现场）。
//! 3. **结果**：MpCmdRun 不输出结构化明细，扫描后取
//!    `Get-MpThreat`（ID→威胁名）与 `Get-MpThreatDetection`（ID/时间/路径）两份数据，
//!    在 Rust 侧关联，并按「时间窗口 + 路径在盘内」过滤。
//! 4. 若检出但明细不可用，退化为一条「整盘检出」聚合命中，不丢结论。

use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, FixedOffset, Utc};
use serde::Deserialize;

use super::engine::{Engine, EngineResult, Hit, ScanFile, Severity};

#[derive(Debug, Default, Clone)]
struct Health {
    am_service: bool,
    realtime: bool,
    signature_version: String,
    signature_date: String,
}

#[derive(Debug, Deserialize)]
struct HealthJson {
    #[serde(default)]
    am: bool,
    #[serde(default)]
    rtp: bool,
    #[serde(default)]
    ver: String,
    #[serde(default)]
    date: String,
}

pub struct DefenderEngine {
    exe: PathBuf,
    root: PathBuf,
    health: Health,
    /// 检出记录的时间下界（本次接入时间 - 60s）
    since: DateTime<Utc>,
}

fn run_powershell(script: &str) -> Option<String> {
    let output = Command::new("powershell")
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-Command")
        .arg(script)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn query_health() -> Health {
    let script = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
try {
  $s = Get-MpComputerStatus -ErrorAction Stop
  $o = [pscustomobject]@{
    am   = [bool]$s.AMServiceEnabled
    rtp  = [bool]$s.RealTimeProtectionEnabled
    ver  = [string]$s.AntivirusSignatureVersion
    date = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') } else { '' }
  }
  $o | ConvertTo-Json -Compress
} catch {
  '{"am":false,"rtp":false,"ver":"","date":""}'
}
"#;
    let Some(raw) = run_powershell(script) else {
        return Health::default();
    };
    match serde_json::from_str::<HealthJson>(&raw) {
        Ok(h) => Health {
            am_service: h.am,
            realtime: h.rtp,
            signature_version: h.ver,
            signature_date: h.date,
        },
        Err(_) => Health::default(),
    }
}

/// 一次性取回「威胁 ID → 名称」与「检测记录」两份数据，关联放在 Rust 侧做
/// （PowerShell 里用哈希表映射在嵌套调用下会丢键）。
pub(crate) fn query_detection_db() -> serde_json::Value {
    let script = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
$threats = @()
try { $threats = @(Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ id = [string]$_.ThreatID; name = [string]$_.ThreatName } }) } catch {}
$dets = @()
try { $dets = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ id = [string]$_.ThreatID; time = [string]$_.InitialDetectionTime.ToString('o'); resources = @($_.Resources) } }) } catch {}
[pscustomobject]@{ threats = $threats; detections = $dets } | ConvertTo-Json -Compress -Depth 5
"#;
    match run_powershell(script) {
        Some(raw) => serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null),
        None => serde_json::Value::Null,
    }
}

fn json_array<'a>(v: &'a serde_json::Value, key: &str) -> Vec<&'a serde_json::Value> {
    match v.get(key) {
        Some(serde_json::Value::Array(items)) => items.iter().collect(),
        Some(other @ serde_json::Value::Object(_)) => vec![other],
        _ => Vec::new(),
    }
}

fn parse_time(raw: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(raw).ok()
}

fn normalize_resource(resource: &str) -> Option<String> {
    let path = resource
        .strip_prefix("file:_")
        .or_else(|| resource.strip_prefix("file:"))
        .unwrap_or(resource)
        .trim()
        .trim_matches('"');
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

fn to_relative(root: &Path, path: &str) -> Option<String> {
    let p = Path::new(path);
    if let Ok(rel) = p.strip_prefix(root) {
        return Some(rel.to_string_lossy().to_string());
    }
    // 大小写/分隔符差异时退回字符串比较
    let root_s = root
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    let normalized = path.replace('/', "\\");
    if normalized.to_ascii_lowercase().starts_with(&root_s) {
        return Some(
            normalized[root_s.len()..]
                .trim_start_matches(['\\', '/'])
                .to_string(),
        );
    }
    None
}

/// 从检测库中筛出「时间在窗口内 + 路径在本盘根下」的命中
pub(crate) fn detections_to_hits(
    root: &Path,
    since: DateTime<Utc>,
    db: &serde_json::Value,
) -> Vec<Hit> {
    let mut names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for t in json_array(db, "threats") {
        let id = t.get("id").and_then(|v| v.as_str()).unwrap_or_default();
        let name = t.get("name").and_then(|v| v.as_str()).unwrap_or_default();
        if !id.is_empty() {
            names.insert(id.to_string(), name.to_string());
        }
    }

    let mut seen = std::collections::HashSet::new();
    let mut hits = Vec::new();
    for det in json_array(db, "detections") {
        let id = det.get("id").and_then(|v| v.as_str()).unwrap_or_default();
        let time = det.get("time").and_then(|v| v.as_str()).unwrap_or_default();
        let Some(ts) = parse_time(time) else { continue };
        if ts.with_timezone(&Utc) < since {
            continue;
        }
        let name = names
            .get(id)
            .cloned()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "Microsoft Defender 检出".to_string());

        for res in json_array(det, "resources") {
            let Some(raw) = res.as_str() else { continue };
            let Some(path) = normalize_resource(raw) else {
                continue;
            };
            let Some(rel) = to_relative(root, &path) else {
                continue; // 不属于本盘的历史检出
            };
            // 时间下界由「本次接入时间 - 60 秒」决定（见编排器 mounted_at_since），
            // 因此这里只需按窗口过滤，不需要再判断文件是否还在盘上：
            // 插入瞬间被实时防护隔离的文件，同样属于本次接入的检出。
            if seen.insert(rel.clone()) {
                hits.push(
                    Hit::new(rel, name.clone(), Severity::High)
                        .with_note("Microsoft Defender 检出（病毒库判定）"),
                );
            }
        }
    }
    hits
}

impl DefenderEngine {
    pub fn locate(root: &Path, since: DateTime<Utc>) -> Option<Self> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(p) = std::env::var("USBAV_MPCMDRUN") {
            if !p.trim().is_empty() {
                candidates.push(PathBuf::from(p));
            }
        }
        if let Ok(pd) = std::env::var("ProgramData") {
            let platform = PathBuf::from(pd)
                .join("Microsoft")
                .join("Windows Defender")
                .join("Platform");
            if let Ok(entries) = std::fs::read_dir(&platform) {
                let mut dirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                dirs.sort();
                dirs.reverse();
                for d in dirs {
                    candidates.push(d.join("MpCmdRun.exe"));
                }
            }
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join("Windows Defender").join("MpCmdRun.exe"));
        }
        let exe = candidates.into_iter().find(|p| p.is_file())?;
        Some(Self {
            exe,
            root: root.to_path_buf(),
            health: query_health(),
            since,
        })
    }
}

impl Engine for DefenderEngine {
    fn id(&self) -> &'static str {
        "defender"
    }

    fn label(&self) -> String {
        if self.health.signature_version.is_empty() {
            "Microsoft Defender".to_string()
        } else {
            format!(
                "Microsoft Defender（库 {} · {}）{}",
                self.health.signature_version,
                self.health.signature_date,
                if self.health.realtime {
                    ""
                } else {
                    "（实时防护关闭）"
                }
            )
        }
    }

    fn available(&self) -> bool {
        self.health.am_service
    }

    fn is_batch(&self) -> bool {
        true
    }

    fn scan(&self, files: &[ScanFile], tick: &mut dyn FnMut(&ScanFile)) -> EngineResult {
        if !self.health.am_service {
            return Err("Defender 服务未启用（可能被第三方 AV 接管）".to_string());
        }

        // 时间下界由编排器按「本次接入时间」传入（含 60 秒宽限）
        let since_utc = self.since;

        let output = Command::new(&self.exe)
            .arg("-Scan")
            .arg("-ScanType")
            .arg("3")
            .arg("-File")
            .arg(&self.root)
            .arg("-DisableRemediation")
            .arg("-Timeout")
            .arg("1")
            .output()
            .map_err(|e| format!("MpCmdRun 启动失败: {e}"))?;

        for f in files {
            tick(f);
        }

        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .to_lowercase();

        if combined.contains("0x800106ba") || combined.contains("0x80004005") {
            return Err("Defender 服务不可用（被策略/第三方 AV 接管）".to_string());
        }

        let exit_code = output.status.code();
        if exit_code == Some(0) {
            // 未检出：仍查一次检测记录，覆盖「实时防护刚拦下」的情况
            let db = query_detection_db();
            return Ok(detections_to_hits(&self.root, since_utc, &db));
        }

        if exit_code != Some(2) {
            return Err(format!(
                "MpCmdRun 异常退出: {exit_code:?} {}",
                combined.lines().next().unwrap_or_default()
            ));
        }

        // 检出：优先解析出具体文件与威胁名
        let db = query_detection_db();
                let mut hits = detections_to_hits(&self.root, since_utc, &db);
        if hits.is_empty() {
            hits.push(
                Hit::new("（整盘）", "Microsoft Defender 检出（未处置）", Severity::High)
                    .with_note("Defender 返回 2，但未能读取检测明细，请查看 Windows 安全中心"),
            );
        }
        Ok(hits)
    }
}
/// 交给 Defender 真正处置（-Remove）：让系统引擎自己隔离/删除命中项。
/// 这是「杀毒」里唯一不靠我们猜的部分——由 Defender 判定并处置。
pub fn clean_root(root: &Path) -> anyhow::Result<String> {
    use std::process::Command;
    let engine = DefenderEngine::locate(root, chrono::Utc::now())
        .ok_or_else(|| anyhow::anyhow!("未找到 MpCmdRun.exe（Defender 不可用）"))?;
    let output = Command::new(&engine.exe)
        .arg("-Scan")
        .arg("-ScanType")
        .arg("3")
        .arg("-File")
        .arg(root)
        .arg("-Remove")
        .arg("-Timeout")
        .arg("2")
        .output()
        .map_err(|e| anyhow::anyhow!("调用 Defender 失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        anyhow::bail!(
            "Defender 处置返回失败（code={:?}）：{}{}",
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        );
    }
    Ok(format!(
        "Defender 已处理（exit={:?}）：{}",
        output.status.code(),
        stdout.lines().last().unwrap_or("").trim()
    ))
}
/// 解析 MpCmdRun 路径（供深扫用）
pub fn mpcmd_exe() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("USBAV_MPCMDRUN") {
        if !p.trim().is_empty() {
            candidates.push(PathBuf::from(p));
        }
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        candidates.push(
            PathBuf::from(pd)
                .join("Microsoft")
                .join("Windows Defender")
                .join("Platform"),
        );
    }
    for base in [
        "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform",
        "C:\\Program Files\\Windows Defender",
    ] {
        let base = PathBuf::from(base);
        if base.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&base) {
                for e in rd.flatten() {
                    let c = e.path().join("MpCmdRun.exe");
                    if c.is_file() {
                        candidates.push(c);
                    }
                }
            }
            candidates.push(base.join("MpCmdRun.exe"));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}