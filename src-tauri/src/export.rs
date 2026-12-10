//! 导出与留档：Excel 报表 / 单次接入证据包
//!
//! - `export_events_xlsx`：全部/最近接入记录 → 三张表（接入明细、威胁清单、工站汇总）
//! - `export_evidence`：单次接入 → zip（meta.json + detail.xlsx + report.html + manifest.sha256）
//!
//! 生成物一律落到「数据库同级 exports 目录」，路径由数据库位置推导，不写死。

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rust_xlsxwriter::{Color, Format, FormatBorder, Workbook, Worksheet};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};

use crate::numbering::now_ts;

#[derive(Debug, Clone, Serialize)]
pub struct ExportOutcome {
    pub path: String,
    pub bytes: u64,
    pub rows: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceOutcome {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub threats: usize,
}

#[derive(Debug, Clone)]
struct EventRow {
    id: i64,
    event_no: String,
    usb_no: String,
    station_code: String,
    station_name: String,
    mounted_at: String,
    unmounted_at: String,
    unmount_reason: String,
    drive: String,
    fs_type: String,
    hostname: String,
    account: String,
    verdict: String,
    engines: String,
    threats: i64,
    root_path: String,
    simulated: bool,
    disk_serial: String,
    vendor: String,
    model: String,
    capacity_bytes: i64,
}

#[derive(Debug, Clone)]
struct UsbEventRow {
    at: String,
    event_type: String,
    drive: String,
    usb_no: String,
    event_no: String,
    reason: String,
    source: String,
}

#[derive(Debug, Clone)]
struct ThreatRow {
    event_no: String,
    usb_no: String,
    mounted_at: String,
    file_path: String,
    threat_name: String,
    severity: String,
    engine: String,
    note: String,
    detected_at: String,
}

const SEV_CN: &[( &str, &str)] = &[
    ("critical", "严重"),
    ("high", "高"),
    ("medium", "中"),
    ("low", "低"),
];

pub fn verdict_cn(v: &str) -> &'static str {
    match v {
        "clean" => "安全",
        "threat" => "发现威胁",
        "isolated" => "已隔离",
        "blocked" => "禁止使用",
        "released" => "已放行",
        "interrupted" => "中断",
        _ => "待处理",
    }
}

fn severity_cn(s: &str) -> &'static str {
    SEV_CN
        .iter()
        .find(|(k, _)| *k == s)
        .map(|(_, v)| *v)
        .unwrap_or("未知")
}

async fn load_events(pool: &SqlitePool, limit: i64) -> Result<Vec<EventRow>> {
    let rows = sqlx::query(
        "SELECT e.id, e.event_no, d.usb_no, e.station_code,
                COALESCE(s.name_zh, '') AS station_name,
                e.mounted_at, COALESCE(e.unmounted_at, '') AS unmounted_at,
                e.unmount_reason,
                e.drive_letter, e.fs_type, e.hostname, e.win_account, e.verdict,
                COALESCE(j.engine, '') AS engines, COALESCE(j.threats, 0) AS threats,
                e.root_path, COALESCE(d.simulated, 0) AS simulated,
                d.disk_serial, d.vendor, d.model, d.capacity_bytes
           FROM insert_events e
           JOIN devices d ON d.id = e.device_id
           LEFT JOIN stations s ON s.code = e.station_code
           LEFT JOIN scan_jobs j ON j.id = (
                SELECT id FROM scan_jobs WHERE insert_event_id = e.id ORDER BY id DESC LIMIT 1
           )
          ORDER BY e.id DESC
          LIMIT ?",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
    .context("读取接入流水失败")?;

    Ok(rows
        .into_iter()
        .map(|r| EventRow {
            id: r.get("id"),
            event_no: r.get("event_no"),
            usb_no: r.get("usb_no"),
            station_code: r.get("station_code"),
            station_name: r.get("station_name"),
            mounted_at: r.get("mounted_at"),
            unmounted_at: r.get("unmounted_at"),
            unmount_reason: r.get("unmount_reason"),
            drive: r.get("drive_letter"),
            fs_type: r.get("fs_type"),
            hostname: r.get("hostname"),
            account: r.get("win_account"),
            verdict: r.get("verdict"),
            engines: r.get("engines"),
            threats: r.get("threats"),
            root_path: r.get("root_path"),
            simulated: r.get::<i64, _>("simulated") != 0,
            disk_serial: r.get("disk_serial"),
            vendor: r.get("vendor"),
            model: r.get("model"),
            capacity_bytes: r.get("capacity_bytes"),
        })
        .collect())
}

async fn load_usb_events(pool: &SqlitePool, event_id: Option<i64>) -> Result<Vec<UsbEventRow>> {
    let sql = if event_id.is_some() {
        "SELECT u.at, u.event_type, u.drive_letter, COALESCE(d.usb_no, '') AS usb_no,
                COALESCE(e.event_no, '') AS event_no, u.reason, u.source
           FROM usb_events u
           LEFT JOIN insert_events e ON e.id = u.insert_event_id
           LEFT JOIN devices d ON d.id = COALESCE(u.device_id, e.device_id)
          WHERE u.insert_event_id = ?
          ORDER BY u.id"
    } else {
        "SELECT u.at, u.event_type, u.drive_letter, COALESCE(d.usb_no, '') AS usb_no,
                COALESCE(e.event_no, '') AS event_no, u.reason, u.source
           FROM usb_events u
           LEFT JOIN insert_events e ON e.id = u.insert_event_id
           LEFT JOIN devices d ON d.id = COALESCE(u.device_id, e.device_id)
          ORDER BY u.id DESC"
    };
    let mut q = sqlx::query(sql);
    if let Some(id) = event_id {
        q = q.bind(id);
    }
    let rows = q.fetch_all(pool).await.context("读取拔插事件失败")?;
    Ok(rows
        .into_iter()
        .map(|r| UsbEventRow {
            at: r.get("at"),
            event_type: r.get("event_type"),
            drive: r.get("drive_letter"),
            usb_no: r.get("usb_no"),
            event_no: r.get("event_no"),
            reason: r.get("reason"),
            source: r.get("source"),
        })
        .collect())
}

fn event_type_cn(t: &str) -> &'static str {
    match t {
        "insert" => "插入",
        "remove" => "拔出",
        _ => "未知",
    }
}

fn reason_cn(r: &str) -> &'static str {
    match r {
        "device_arrived" => "运行中插入",
        "device_removed" => "用户拔出",
        "startup_present" => "启动时已插着",
        "app_exit" => "程序退出闭合",
        "watch_end" => "监听结束闭合",
        "reconcile_missing" => "异常退出对账",
        "cli_scan" => "命令行扫描",
        _ => "",
    }
}

async fn load_threats(pool: &SqlitePool, event_id: Option<i64>) -> Result<Vec<ThreatRow>> {
    let sql = match event_id {
        Some(_) => {
            "SELECT e.event_no, d.usb_no, e.mounted_at, t.file_path, t.threat_name,
                     t.severity, COALESCE(t.engine, '') AS engine, COALESCE(t.note, '') AS note,
                     t.detected_at
                FROM threats t
                JOIN scan_jobs j ON j.id = t.scan_job_id
                JOIN insert_events e ON e.id = j.insert_event_id
                JOIN devices d ON d.id = e.device_id
               WHERE e.id = ?
               ORDER BY t.severity DESC, t.id"
        }
        None => {
            "SELECT e.event_no, d.usb_no, e.mounted_at, t.file_path, t.threat_name,
                     t.severity, COALESCE(t.engine, '') AS engine, COALESCE(t.note, '') AS note,
                     t.detected_at
                FROM threats t
                JOIN scan_jobs j ON j.id = t.scan_job_id
                JOIN insert_events e ON e.id = j.insert_event_id
                JOIN devices d ON d.id = e.device_id
               ORDER BY t.id DESC"
        }
    };
    let mut q = sqlx::query(sql);
    if let Some(id) = event_id {
        q = q.bind(id);
    }
    let rows = q.fetch_all(pool).await.context("读取威胁明细失败")?;
    Ok(rows
        .into_iter()
        .map(|r| ThreatRow {
            event_no: r.get("event_no"),
            usb_no: r.get("usb_no"),
            mounted_at: r.get("mounted_at"),
            file_path: r.get("file_path"),
            threat_name: r.get("threat_name"),
            severity: r.get("severity"),
            engine: r.get("engine"),
            note: r.get("note"),
            detected_at: r.get("detected_at"),
        })
        .collect())
}

fn header_format() -> Format {
    Format::new()
        .set_bold()
        .set_font_color(Color::White)
        .set_background_color(Color::RGB(0x1F_6F_EB))
        .set_border(FormatBorder::Thin)
        .set_align(rust_xlsxwriter::FormatAlign::Center)
}

fn body_format() -> Format {
    Format::new().set_border(FormatBorder::Thin)
}

fn danger_format() -> Format {
    Format::new()
        .set_border(FormatBorder::Thin)
        .set_font_color(Color::RGB(0xB4_23_18))
        .set_background_color(Color::RGB(0xFF_EB_E9))
}

fn ok_format() -> Format {
    Format::new()
        .set_border(FormatBorder::Thin)
        .set_font_color(Color::RGB(0x1E_7B_34))
        .set_background_color(Color::RGB(0xE6_FF_EA))
}

fn write_header(ws: &mut Worksheet, headers: &[&str]) -> Result<()> {
    let f = header_format();
    for (col, h) in headers.iter().enumerate() {
        ws.write_string_with_format(0, col as u16, *h, &f)?;
    }
    ws.set_row_height(0, 22.0)?;
    Ok(())
}

fn build_workbook(
    events: &[EventRow],
    threats: &[ThreatRow],
    usb_events: &[UsbEventRow],
    out: &Path,
) -> Result<()> {
    let mut workbook = Workbook::new();

    // ---------- Sheet 1：接入明细 ----------
    {
        let ws = workbook.add_worksheet();
        ws.set_name("接入明细")?;
        let headers = [
            "流水号", "U盘编号", "工站", "接入时间", "拔出时间", "拔出原因", "盘符", "文件系统",
            "主机名", "账号", "数据来源", "结论", "引擎", "威胁数",
        ];
        write_header(ws, &headers)?;
        let widths = [
            30.0, 26.0, 14.0, 22.0, 22.0, 18.0, 8.0, 10.0, 18.0, 16.0, 12.0, 14.0, 34.0, 10.0,
        ];
        for (i, w) in widths.iter().enumerate() {
            ws.set_column_width(i as u16, *w)?;
        }

        let body = body_format();
        let bad = danger_format();
        let good = ok_format();
        for (idx, e) in events.iter().enumerate() {
            let r = (idx + 1) as u32;
            let cells: [&str; 14] = [
                &e.event_no,
                &e.usb_no,
                &format!("{} ({})", e.station_name, e.station_code),
                &fmt_local(&e.mounted_at),
                &fmt_local(&e.unmounted_at),
                reason_cn(&e.unmount_reason),
                &e.drive,
                &e.fs_type,
                &e.hostname,
                &e.account,
                if e.simulated { "模拟数据" } else { "真实硬件" },
                verdict_cn(&e.verdict),
                &e.engines,
                &e.threats.to_string(),
            ];
            for (c, v) in cells.iter().enumerate() {
                let fmt = if c == 11 {
                    if e.verdict == "threat" || e.verdict == "blocked" {
                        &bad
                    } else if e.verdict == "clean" || e.verdict == "released" {
                        &good
                    } else {
                        &body
                    }
                } else {
                    &body
                };
                ws.write_string_with_format(r, c as u16, *v, fmt)?;
            }
        }
        ws.set_freeze_panes(1, 0)?;
        if !events.is_empty() {
            ws.autofilter(0, 0, events.len() as u32, 13)?;
        }
    }

    // ---------- Sheet 2：威胁清单 ----------
    {
        let ws = workbook.add_worksheet();
        ws.set_name("威胁清单")?;
        let headers = [
            "流水号", "U盘编号", "接入时间", "文件路径", "威胁名", "级别", "引擎", "说明",
        ];
        write_header(ws, &headers)?;
        let widths = [28.0, 24.0, 22.0, 40.0, 30.0, 8.0, 16.0, 46.0];
        for (i, w) in widths.iter().enumerate() {
            ws.set_column_width(i as u16, *w)?;
        }
        let body = body_format();
        let bad = danger_format();
        for (idx, t) in threats.iter().enumerate() {
            let r = (idx + 1) as u32;
            let cells = [
                t.event_no.clone(),
                t.usb_no.clone(),
                fmt_local(&t.mounted_at),
                t.file_path.clone(),
                t.threat_name.clone(),
                severity_cn(&t.severity).to_string(),
                t.engine.clone(),
                t.note.clone(),
            ];
            for (c, v) in cells.iter().enumerate() {
                let fmt = if c == 5 { &bad } else { &body };
                ws.write_string_with_format(r, c as u16, v, fmt)?;
            }
        }
        ws.set_freeze_panes(1, 0)?;
        if !threats.is_empty() {
            ws.autofilter(0, 0, threats.len() as u32, 7)?;
        }
    }

    // ---------- Sheet 3：工站汇总 ----------
    {
        let ws = workbook.add_worksheet();
        ws.set_name("工站汇总")?;
        let headers = ["工站", "接入次数", "发现威胁次数", "最近接入时间"];
        write_header(ws, &headers)?;
        ws.set_column_width(0, 20.0)?;
        ws.set_column_width(1, 14.0)?;
        ws.set_column_width(2, 16.0)?;
        ws.set_column_width(3, 24.0)?;

        use std::collections::BTreeMap;
        let mut stats: BTreeMap<String, (usize, usize, String)> = BTreeMap::new();
        for e in events {
            let key = format!("{} ({})", e.station_name, e.station_code);
            let entry = stats.entry(key).or_insert((0, 0, String::new()));
            entry.0 += 1;
            if e.verdict == "threat" || e.verdict == "blocked" {
                entry.1 += 1;
            }
            let local = fmt_local(&e.mounted_at);
            if entry.2.is_empty() || local > entry.2 {
                entry.2 = local;
            }
        }
        let body = body_format();
        for (idx, (station, (count, bad_count, last))) in stats.iter().enumerate() {
            let r = (idx + 1) as u32;
            ws.write_string_with_format(r, 0, station, &body)?;
            ws.write_number_with_format(r, 1, *count as f64, &body)?;
            ws.write_number_with_format(r, 2, *bad_count as f64, &body)?;
            ws.write_string_with_format(r, 3, last, &body)?;
        }
    }

    // ---------- Sheet 4：拔插记录（证明链原始事件） ----------
    {
        let ws = workbook.add_worksheet();
        ws.set_name("拔插记录")?;
        let headers = ["时间", "类型", "盘符", "U盘编号", "流水号", "原因", "来源"];
        write_header(ws, &headers)?;
        let widths = [22.0, 8.0, 8.0, 26.0, 30.0, 18.0, 10.0];
        for (i, w) in widths.iter().enumerate() {
            ws.set_column_width(i as u16, *w)?;
        }
        let body = body_format();
        let bad = danger_format();
        for (idx, ev) in usb_events.iter().enumerate() {
            let r = (idx + 1) as u32;
            let cells = [
                fmt_local(&ev.at),
                event_type_cn(&ev.event_type).to_string(),
                ev.drive.clone(),
                ev.usb_no.clone(),
                ev.event_no.clone(),
                reason_cn(&ev.reason).to_string(),
                ev.source.clone(),
            ];
            for (c, v) in cells.iter().enumerate() {
                let fmt = if c == 1 && ev.event_type == "remove" {
                    &bad
                } else {
                    &body
                };
                ws.write_string_with_format(r, c as u16, v, fmt)?;
            }
        }
        ws.set_freeze_panes(1, 0)?;
        if !usb_events.is_empty() {
            ws.autofilter(0, 0, usb_events.len() as u32, 6)?;
        }
    }

    workbook.save(out).context("保存 Excel 失败")?;
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn sha256_file(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("读取失败: {}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

/// 全量/最近接入记录导出为 Excel（三张表）
pub async fn export_events_xlsx(pool: &SqlitePool, out: &Path, limit: i64) -> Result<ExportOutcome> {
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let events = load_events(pool, limit).await?;
    let threats = load_threats(pool, None).await?;
    let usb_events = load_usb_events(pool, None).await?;
    build_workbook(&events, &threats, &usb_events, out)?;
    let bytes = std::fs::metadata(out)?.len();
    Ok(ExportOutcome {
        path: out.display().to_string(),
        bytes,
        rows: events.len(),
    })
}

fn render_report_html(
    e: &EventRow,
    threats: &[ThreatRow],
    usb_events: &[UsbEventRow],
    generated_at: &str,
    version: &str,
) -> String {
    let verdict = verdict_cn(&e.verdict);
    let verdict_class = if e.verdict == "threat" || e.verdict == "blocked" {
        "bad"
    } else if e.verdict == "clean" || e.verdict == "released" {
        "ok"
    } else {
        "warn"
    };
    let mut rows = String::new();
    for (i, t) in threats.iter().enumerate() {
        rows.push_str(&format!(
            "<tr><td>{}</td><td class='mono'>{}</td><td>{}</td><td>{}</td><td class='sev'>{}</td><td>{}</td></tr>",
            i + 1,
            html_escape(&t.file_path),
            html_escape(&t.threat_name),
            html_escape(severity_cn(&t.severity)),
            html_escape(&t.engine),
            html_escape(&t.note),
        ));
    }
    if threats.is_empty() {
        rows.push_str("<tr><td colspan='6' class='empty'>未发现威胁</td></tr>");
    }

    let mut event_rows = String::new();
    for ev in usb_events {
        event_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&fmt_local(&ev.at)),
            event_type_cn(&ev.event_type),
            html_escape(&ev.drive),
            reason_cn(&ev.reason),
            html_escape(&ev.source),
        ));
    }
    if usb_events.is_empty() {
        event_rows.push_str("<tr><td colspan='5' class='empty'>本次没有任何拔插事件</td></tr>");
    }

    format!(
        r#"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>USBAV-Log 证据报告 {usb_no}</title>
<style>
  @page {{ size: A4; margin: 16mm; }}
  body {{ font-family: "Microsoft YaHei UI","Segoe UI",sans-serif; color:#1f2328; margin:0; padding:24px; background:#fff; }}
  h1 {{ font-size:22px; margin:0 0 4px; }}
  .sub {{ color:#57606a; font-size:13px; margin-bottom:18px; }}
  .badge {{ display:inline-block; padding:4px 12px; border-radius:999px; font-weight:600; font-size:13px; }}
  .badge.bad {{ background:#ffebe9; color:#b42318; border:1px solid #ffc9c4; }}
  .badge.ok {{ background:#e6ffea; color:#1e7b34; border:1px solid #b7f0c2; }}
  .badge.warn {{ background:#fff8e1; color:#8a6d00; border:1px solid #f2e0a0; }}
  table {{ width:100%; border-collapse:collapse; margin-top:14px; font-size:12.5px; }}
  th {{ background:#1f6feb; color:#fff; text-align:left; padding:8px 10px; font-weight:600; }}
  td {{ border:1px solid #d8dee4; padding:7px 10px; vertical-align:top; }}
  .kv td:first-child {{ width:150px; color:#57606a; background:#f6f8fa; }}
  .mono {{ font-family: Consolas, "Cascadia Mono", monospace; word-break:break-all; }}
  .sev {{ font-weight:600; color:#b42318; }}
  .empty {{ text-align:center; color:#57606a; }}
  .sim {{ margin:10px 0 4px; padding:10px 12px; background:#fff4e5; border:1px solid #f0c36d; border-radius:8px; color:#8a5a00; font-size:13px; }}
  .foot {{ margin-top:22px; padding-top:10px; border-top:1px solid #d8dee4; color:#6e7b8a; font-size:11.5px; }}
</style></head><body>
  <h1>USBAV-Log · U盘安全归档与追溯</h1>
  <div class="sub">证据报告 · 生成时间 {generated_at} · 版本 v{version}</div>
  {sim_banner}

  <table class="kv">
    <tr><td>U 盘编号</td><td class="mono"><b>{usb_no}</b></td></tr>
    <tr><td>本次流水号</td><td class="mono">{event_no}</td></tr>
    <tr><td>工站</td><td>{station_name}（{station_code}）</td></tr>
    <tr><td>接入时间</td><td>{mounted_at}</td></tr>
    <tr><td>拔出时间</td><td>{unmounted_at}</td></tr>
    <tr><td>厂商 / 型号</td><td>{vendor} / {model}</td></tr>
    <tr><td>磁盘序列号</td><td class="mono">{serial}</td></tr>
    <tr><td>容量</td><td>{capacity}</td></tr>
    <tr><td>盘符 / 文件系统</td><td>{drive} / {fs_type}</td></tr>
    <tr><td>数据来源</td><td>{source_label}</td></tr>
    <tr><td>主机 / 账号</td><td>{hostname} / {account}</td></tr>
    <tr><td>扫描引擎</td><td>{engines}</td></tr>
    <tr><td>扫描根路径</td><td class="mono">{root_path}</td></tr>
    <tr><td>结论</td><td><span class="badge {verdict_class}">{verdict}</span></td></tr>
  </table>

  <h2 style="font-size:16px;margin:22px 0 6px;">拔插记录（{event_count} 条）</h2>
  <table>
    <thead><tr><th>时间</th><th>类型</th><th>盘符</th><th>原因</th><th>来源</th></tr></thead>
    <tbody>{event_rows}</tbody>
  </table>

  <h2 style="font-size:16px;margin:22px 0 6px;">威胁明细（{count} 项）</h2>
  <table>
    <thead><tr><th>#</th><th>文件路径</th><th>威胁名</th><th>级别</th><th>引擎</th><th>说明</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>

  <div class="foot">
    本报告由 USBAV-Log 自动生成，内容与同包 detail.xlsx、meta.json 一致；<br>
    manifest.sha256 记录包内文件摘要，可用于校验是否被篡改。<br>
    设计：梦神 · 品牌：USBAV-Log（USB Antivirus Log &amp; Archive System）
  </div>
</body></html>"#,
        usb_no = html_escape(&e.usb_no),
        event_no = html_escape(&e.event_no),
        station_name = html_escape(&e.station_name),
        station_code = html_escape(&e.station_code),
        mounted_at = html_escape(&fmt_local(&e.mounted_at)),
        unmounted_at = html_escape(&if e.unmounted_at.is_empty() {
            "（未拔出）".to_string()
        } else {
            fmt_local(&e.unmounted_at)
        }),
        drive = html_escape(&e.drive),
        vendor = html_escape(if e.vendor.is_empty() { "—" } else { &e.vendor }),
        model = html_escape(if e.model.is_empty() { "—" } else { &e.model }),
        serial = html_escape(if e.disk_serial.is_empty() { "—" } else { &e.disk_serial }),
        capacity = if e.capacity_bytes > 0 {
            format!("{:.1} GB", e.capacity_bytes as f64 / 1024.0 / 1024.0 / 1024.0)
        } else {
            "—".to_string()
        },
        source_label = if e.simulated { "模拟盘（演示/自检数据，非硬件验收）" } else { "真实硬件" },
        sim_banner = if e.simulated {
            "<div class='sim'>⚠ 本报告基于<b>模拟盘</b>生成，仅用于演示与自检，不能作为硬件验收证据。</div>"
        } else {
            ""
        },
        fs_type = html_escape(&e.fs_type),
        hostname = html_escape(&e.hostname),
        account = html_escape(&e.account),
        engines = html_escape(&e.engines),
        root_path = html_escape(&e.root_path),
        count = threats.len(),
        event_count = usb_events.len(),
        event_rows = event_rows,
        verdict_class = verdict_class,
        generated_at = generated_at,
        version = version,
        rows = rows,
    )
}

/// 存库是 UTC（RFC3339），导出给人和 Excel 看的一律转本地时间
fn fmt_local(iso: &str) -> String {
    if iso.trim().is_empty() {
        return String::new();
    }
    match chrono::DateTime::parse_from_rfc3339(iso) {
        Ok(ts) => ts
            .with_timezone(&chrono::Local)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string(),
        Err(_) => iso.to_string(),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// 单次接入证据包：zip(meta.json + detail.xlsx + report.html + manifest.sha256)
pub async fn export_evidence(
    pool: &SqlitePool,
    out_dir: &Path,
    event_id: i64,
) -> Result<EvidenceOutcome> {
    std::fs::create_dir_all(out_dir)?;

    let events = load_events(pool, 1000).await?;
    let event = events
        .iter()
        .find(|e| e.id == event_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("接入流水不存在: {event_id}"))?;
    let threats = load_threats(pool, Some(event_id)).await?;
    let usb_events = load_usb_events(pool, Some(event_id)).await?;

    let generated_at = now_ts();
    let version = env!("CARGO_PKG_VERSION");
    let stamp = generated_at.replace([':', '-'], "").replace('T', "-");
    let base = format!("{}", event.usb_no);
    let dir = out_dir.join(&stamp);
    std::fs::create_dir_all(&dir)?;

    // 1) detail.xlsx
    let xlsx_path = dir.join("detail.xlsx");
    build_workbook(
        std::slice::from_ref(&event),
        &threats,
        &usb_events,
        &xlsx_path,
    )?;

    // 2) report.html
    let html_path = dir.join("report.html");
    std::fs::write(
        &html_path,
        render_report_html(&event, &threats, &usb_events, &generated_at, version),
    )?;

    // 3) meta.json
    let meta = serde_json::json!({
        "schema": "usbav-log/evidence/v1",
        "generated_at": generated_at,
        "app_version": version,
        "author": "梦神",
        "device": {
            "usb_no": event.usb_no,
            "station_code": event.station_code,
            "station_name": event.station_name,
            "vendor": event.vendor,
            "model": event.model,
            "disk_serial": event.disk_serial,
            "capacity_bytes": event.capacity_bytes,
        },
        "event": {
            "event_no": event.event_no,
            "mounted_at": event.mounted_at,
            "unmounted_at": event.unmounted_at,
            "drive": event.drive,
            "fs_type": event.fs_type,
            "hostname": event.hostname,
            "account": event.account,
            "root_path": event.root_path,
            "verdict": event.verdict,
            "simulated": event.simulated,
            "engines": event.engines,
        },
        "events": usb_events.iter().map(|ev| serde_json::json!({
            "at": ev.at,
            "type": ev.event_type,
            "drive": ev.drive,
            "reason": ev.reason,
            "source": ev.source,
        })).collect::<Vec<_>>(),
        "threats": threats.iter().map(|t| serde_json::json!({
            "file_path": t.file_path,
            "threat_name": t.threat_name,
            "severity": t.severity,
            "engine": t.engine,
            "note": t.note,
            "detected_at": t.detected_at,
        })).collect::<Vec<_>>(),
    });
    let meta_path = dir.join("meta.json");
    std::fs::write(&meta_path, serde_json::to_vec_pretty(&meta)?)?;

    // 4) manifest.sha256
    let mut manifest = String::new();
    for f in ["detail.xlsx", "report.html", "meta.json"] {
        let p = dir.join(f);
        manifest.push_str(&format!("{}  {}\n", sha256_file(&p)?, f));
    }
    let manifest_path = dir.join("manifest.sha256");
    std::fs::write(&manifest_path, manifest.as_bytes())?;

    // 5) 打包 zip
    let zip_name = format!("{base}_{stamp}_EVIDENCE.zip");
    let zip_path = out_dir.join(&zip_name);
    {
        let file = std::fs::File::create(&zip_path)
            .with_context(|| format!("创建证据包失败: {}", zip_path.display()))?;
        let mut zip = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for f in ["meta.json", "detail.xlsx", "report.html", "manifest.sha256"] {
            let p = dir.join(f);
            let bytes = std::fs::read(&p)?;
            zip.start_file(f, opts)?;
            zip.write_all(&bytes)?;
        }
        zip.finish()?;
    }

    let zip_bytes = std::fs::read(&zip_path)?;
    let zip_sha = sha256_hex(&zip_bytes);
    let size = zip_bytes.len() as i64;

    // 6) 落库 + 审计
    let _ = sqlx::query(
        "INSERT INTO evidence_packages(insert_event_id, path, zip_sha256, bytes, created_at)
         VALUES(?, ?, ?, ?, ?)",
    )
    .bind(event_id)
    .bind(zip_path.display().to_string())
    .bind(&zip_sha)
    .bind(size)
    .bind(&generated_at)
    .execute(pool)
    .await;

    let _ = sqlx::query(
        "INSERT INTO audit_log(at, actor, action, target, detail, prev_hash, self_hash)
         VALUES(?, ?, 'evidence.export', ?, ?, NULL, ?)",
    )
    .bind(&generated_at)
    .bind(std::env::var("USERNAME").unwrap_or_else(|_| "system".into()))
    .bind(&event.usb_no)
    .bind(format!("zip={zip_name} sha256={zip_sha}"))
    .bind(sha256_hex(format!("{generated_at}{zip_sha}").as_bytes()))
    .execute(pool)
    .await;

    // 中间目录保留（便于人工查看），失败也不影响主流程
    let _ = std::fs::remove_dir_all(&dir);

    Ok(EvidenceOutcome {
        path: zip_path.display().to_string(),
        sha256: zip_sha,
        bytes: size as u64,
        threats: threats.len(),
    })
}

/// 导出目录：数据库同级 `exports/`
pub fn exports_dir(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .map(|p| p.join("exports"))
        .unwrap_or_else(|| PathBuf::from("exports"))
}
