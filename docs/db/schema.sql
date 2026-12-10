-- USBAV-Log 数据库结构草案 v0.1（SQLite 3.35+ / sqlx 0.8）
-- 约定：时间统一存 UTC ISO8601 文本（sqlx chrono DateTime<Utc>），展示层转本地时区
-- 约定：所有表不使用 SQLite 的 AUTOINCREMENT 语义依赖，主键用 INTEGER 内部 ID + 对外业务号

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

-- ========== 1. 用户与权限 ==========
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    pwd_hash      TEXT NOT NULL,              -- argon2id
    role          TEXT NOT NULL CHECK (role IN ('operator','reviewer','admin')),
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    last_login_at TEXT
);

-- ========== 2. 工站（编号必须携带的英文缩写来源） ==========
CREATE TABLE IF NOT EXISTS stations (
    code      TEXT PRIMARY KEY,               -- MOD / ICS / BRD ...，2-4 位大写字母数字
    name_zh   TEXT NOT NULL,                  -- 模块 / 工控 / 板卡
    name_en   TEXT NOT NULL DEFAULT '',       -- Module / Industrial Control / Board
    seq_prefix TEXT NOT NULL DEFAULT '',      -- 预留：跨站公用序号前缀
    enabled   INTEGER NOT NULL DEFAULT 1,
    sort      INTEGER NOT NULL DEFAULT 0,
    note      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ========== 3. 设备档案（一支盘一行） ==========
CREATE TABLE IF NOT EXISTS devices (
    id              INTEGER PRIMARY KEY,
    fingerprint     TEXT NOT NULL UNIQUE,     -- sha256(disk_serial|vid|pid|capacity)[:16]
    usb_no          TEXT NOT NULL UNIQUE,     -- USBAV-<STATION>-YYYYMMDD-NNNN
    station_code    TEXT NOT NULL DEFAULT 'GEN' REFERENCES stations(code),  -- 首次发现工站
    vendor          TEXT NOT NULL DEFAULT '',
    model           TEXT NOT NULL DEFAULT '',
    vid             TEXT NOT NULL DEFAULT '',
    pid             TEXT NOT NULL DEFAULT '',
    disk_serial     TEXT NOT NULL DEFAULT '',
    capacity_bytes  INTEGER NOT NULL DEFAULT 0,
    first_seen_at   TEXT NOT NULL,
    last_seen_at    TEXT NOT NULL,
    visit_count     INTEGER NOT NULL DEFAULT 0,
    clone_flag      INTEGER NOT NULL DEFAULT 0,  -- 1=疑似克隆盘（指纹冲突）
    status          TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active','blocked','retired')),
    note            TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_devices_serial ON devices(disk_serial);
CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen_at);

-- 编号发放器：按（工站, 日）流水，事务内递增，保证不重号
CREATE TABLE IF NOT EXISTS usb_no_seq (
    station_code TEXT NOT NULL,
    day          TEXT NOT NULL,               -- YYYYMMDD
    last_n       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (station_code, day)
);

-- ========== 4. 接入流水（一次插入一行） ==========
CREATE TABLE IF NOT EXISTS insert_events (
    id             INTEGER PRIMARY KEY,
    device_id      INTEGER NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    event_no       TEXT NOT NULL UNIQUE,      -- <usb_no>-V03
    visit_seq      INTEGER NOT NULL,
    station_code   TEXT NOT NULL DEFAULT 'GEN' REFERENCES stations(code),  -- 本次接入工站
    drive_letter   TEXT NOT NULL DEFAULT '',  -- "E:"
    volume_label   TEXT NOT NULL DEFAULT '',
    volume_serial  TEXT NOT NULL DEFAULT '',
    fs_type        TEXT NOT NULL DEFAULT '',  -- FAT32/exFAT/NTFS
    read_only      INTEGER NOT NULL DEFAULT 0,
    mounted_at     TEXT NOT NULL,
    unmounted_at   TEXT,
    workstation    TEXT NOT NULL DEFAULT '',  -- 工位号
    hostname       TEXT NOT NULL DEFAULT '',
    win_account    TEXT NOT NULL DEFAULT '',
    operator       TEXT NOT NULL DEFAULT '',
    verdict        TEXT NOT NULL DEFAULT 'pending'
                   CHECK (verdict IN ('pending','clean','threat','isolated','interrupted','blocked','released')),
    release_by     TEXT,
    release_at     TEXT,
    note           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ie_device ON insert_events(device_id, mounted_at DESC);
CREATE INDEX IF NOT EXISTS idx_ie_mounted ON insert_events(mounted_at);
CREATE INDEX IF NOT EXISTS idx_ie_verdict ON insert_events(verdict);

-- ========== 5. 扫描任务 ==========
CREATE TABLE IF NOT EXISTS scan_jobs (
    id           INTEGER PRIMARY KEY,
    insert_event_id INTEGER NOT NULL REFERENCES insert_events(id) ON DELETE CASCADE,
    engine       TEXT NOT NULL,               -- defender / clamav / <vendor>
    engine_ver   TEXT NOT NULL DEFAULT '',
    defs_ver     TEXT NOT NULL DEFAULT '',
    defs_date    TEXT,
    mode         TEXT NOT NULL DEFAULT 'quick'
                 CHECK (mode IN ('quick','full','custom')),
    status       TEXT NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued','enumerating','scanning','done','failed','interrupted','timeout')),
    files_total  INTEGER NOT NULL DEFAULT 0,
    files_done   INTEGER NOT NULL DEFAULT 0,
    bytes_total  INTEGER NOT NULL DEFAULT 0,
    bytes_done   INTEGER NOT NULL DEFAULT 0,
    threats      INTEGER NOT NULL DEFAULT 0,
    started_at   TEXT,
    finished_at  TEXT,
    exit_code    INTEGER,
    error        TEXT NOT NULL DEFAULT '',
    hash_prev    TEXT,
    hash_self    TEXT
);
CREATE INDEX IF NOT EXISTS idx_sj_event ON scan_jobs(insert_event_id);
CREATE INDEX IF NOT EXISTS idx_sj_status ON scan_jobs(status);

-- ========== 6. 威胁明细 ==========
CREATE TABLE IF NOT EXISTS threats (
    id          INTEGER PRIMARY KEY,
    scan_job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    file_path   TEXT NOT NULL,                -- 相对 U 盘根的路径
    file_size   INTEGER NOT NULL DEFAULT 0,
    threat_name TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT 'unknown',  -- low/medium/high/critical/unknown
    action      TEXT NOT NULL DEFAULT 'detect',   -- detect/isolate/clean/delete
    sha256      TEXT,
    detected_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_th_job ON threats(scan_job_id);
CREATE INDEX IF NOT EXISTS idx_th_sha ON threats(sha256);
CREATE INDEX IF NOT EXISTS idx_th_name ON threats(threat_name);

-- ========== 7. 文件清单（可选留档，策略控制） ==========
CREATE TABLE IF NOT EXISTS file_entries (
    id          INTEGER PRIMARY KEY,
    scan_job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    rel_path    TEXT NOT NULL,
    size_bytes  INTEGER NOT NULL DEFAULT 0,
    mtime       TEXT,
    ext         TEXT NOT NULL DEFAULT '',
    sha256      TEXT,
    risky_flag  INTEGER NOT NULL DEFAULT 0,    -- 1=高危扩展名/双扩展名/隐藏可执行
    note        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_fe_job ON file_entries(scan_job_id);
CREATE INDEX IF NOT EXISTS idx_fe_sha ON file_entries(sha256);
CREATE INDEX IF NOT EXISTS idx_fe_ext ON file_entries(ext);

-- ========== 8. 证据包 ==========
CREATE TABLE IF NOT EXISTS evidence_packages (
    id              INTEGER PRIMARY KEY,
    insert_event_id INTEGER NOT NULL REFERENCES insert_events(id) ON DELETE CASCADE,
    path            TEXT NOT NULL,            -- 相对存储根
    zip_sha256      TEXT NOT NULL,
    bytes           INTEGER NOT NULL DEFAULT 0,
    manifest_path   TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ep_event ON evidence_packages(insert_event_id);

-- ========== 9. 审计日志（链式防篡改） ==========
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY,
    at         TEXT NOT NULL,
    actor      TEXT NOT NULL DEFAULT '',      -- 账号 / SYSTEM
    action     TEXT NOT NULL,                 -- login/export/delete/release/policy_change/...
    target     TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT '',      -- JSON
    remote_ip  TEXT NOT NULL DEFAULT '',
    prev_hash  TEXT,
    self_hash  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);

-- ========== 10. 策略与设置 ==========
CREATE TABLE IF NOT EXISTS policies (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,                 -- JSON 值
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- ========== 11. 全文检索（FTS5） ==========
CREATE VIRTUAL TABLE IF NOT EXISTS fts_threats USING fts5(
    file_path, threat_name, content='threats', content_rowid='id',
    tokenize = "unicode61 remove_diacritics 2"
);

CREATE TRIGGER IF NOT EXISTS trg_threats_ai AFTER INSERT ON threats BEGIN
    INSERT INTO fts_threats(rowid, file_path, threat_name)
    VALUES (new.id, new.file_path, new.threat_name);
END;
CREATE TRIGGER IF NOT EXISTS trg_threats_ad AFTER DELETE ON threats BEGIN
    INSERT INTO fts_threats(fts_threats, rowid, file_path, threat_name)
    VALUES ('delete', old.id, old.file_path, old.threat_name);
END;
CREATE TRIGGER IF NOT EXISTS trg_threats_au AFTER UPDATE ON threats BEGIN
    INSERT INTO fts_threats(fts_threats, rowid, file_path, threat_name)
    VALUES ('delete', old.id, old.file_path, old.threat_name);
    INSERT INTO fts_threats(rowid, file_path, threat_name)
    VALUES (new.id, new.file_path, new.threat_name);
END;

-- ========== 12. 常用视图 ==========
-- 追溯视图：一个 U 盘的全部接入与结论
DROP VIEW IF EXISTS v_device_history;
CREATE VIEW v_device_history AS
SELECT d.usb_no, d.station_code AS issue_station, d.fingerprint,
       d.vendor, d.model, d.capacity_bytes,
       e.event_no, e.visit_seq, e.station_code, s.name_zh AS station_name,
       e.drive_letter, e.mounted_at, e.unmounted_at,
       e.workstation, e.operator, e.verdict,
       j.engine, j.mode, j.status AS scan_status, j.files_total, j.bytes_done, j.threats
FROM devices d
JOIN insert_events e ON e.device_id = d.id
LEFT JOIN stations s ON s.code = e.station_code
LEFT JOIN scan_jobs j ON j.insert_event_id = e.id;

-- 导出视图：扁平化明细，直接喂 Excel
DROP VIEW IF EXISTS v_export_detail;
CREATE VIEW v_export_detail AS
SELECT d.usb_no, d.station_code AS issue_station, d.vendor, d.model, d.disk_serial, d.capacity_bytes,
       e.event_no, e.station_code, s.name_zh AS station_name,
       e.drive_letter, e.fs_type, e.mounted_at, e.unmounted_at,
       e.workstation, e.hostname, e.win_account, e.operator, e.verdict,
       j.engine, j.defs_ver, j.mode, j.status AS scan_status, j.threats,
       t.file_path, t.threat_name, t.severity, t.action, t.sha256
FROM insert_events e
JOIN devices d ON d.id = e.device_id
LEFT JOIN stations s ON s.code = e.station_code
LEFT JOIN scan_jobs j ON j.insert_event_id = e.id
LEFT JOIN threats t ON t.scan_job_id = j.id;

-- ========== 13. 示例策略初始值 ==========
INSERT OR IGNORE INTO policies(key, value, updated_by, updated_at) VALUES
 ('scan.mode',              '"quick"',                                  'system', datetime('now')),
 ('scan.timeout_min',       '30',                                       'system', datetime('now')),
 ('scan.engine_priority',   '["defender","clamav"]',                    'system', datetime('now')),
 ('scan.hour_limit',        '{"per_hour":40}',                          'system', datetime('now')),
 ('scan.max_file_bytes',    '2147483648',                               'system', datetime('now')),
 ('archive.retain_days',    '365',                                      'system', datetime('now')),
 ('archive.hash_all_files', 'false',                                    'system', datetime('now')),
 ('ui.popup_on_insert',     'true',                                     'system', datetime('now')),
 ('defs.max_age_days',      '7',                                        'system', datetime('now')),
 ('naming.template',        '"USBAV-{station}-{yyyymmdd}-{nnnn}"',      'system', datetime('now')),
 ('naming.write_volume_label','false',                                   'system', datetime('now')),
 ('naming.print_label',     'false',                                     'system', datetime('now'));

-- ========== 14. 初始工站（编号里的 STATION 段来源） ==========
INSERT OR IGNORE INTO stations(code, name_zh, name_en, enabled, sort, note) VALUES
 ('MOD', '模块',       'Module',             1,  10, ''),
 ('ICS', '工控',       'Industrial Control', 1,  20, ''),
 ('BRD', '板卡',       'Board',              1,  30, ''),
 ('ASM', '组装',       'Assembly',           1,  40, ''),
 ('TST', '测试',       'Test',               1,  50, ''),
 ('IQC', '来料检验',   'Incoming QC',        1,  60, ''),
 ('OQC', '出货检验',   'Outgoing QC',        1,  70, ''),
 ('PKG', '包装',       'Packing',            1,  80, ''),
 ('WH',  '仓库',       'Warehouse',          1,  90, ''),
 ('RND', '研发',       'R&D',                1, 100, ''),
 ('ADM', '行政',       'Admin',              1, 110, ''),
 ('GEN', '公共/未分配','General',            1, 999, '兜底工站，未绑定工站的终端默认使用');

-- 本机绑定工站（单机试点时由管理员在设置页选择）
INSERT OR IGNORE INTO settings(key, value) VALUES ('station.code', 'GEN');
