-- USBAV-Log M0 初版结构
-- 约定：时间统一存 UTC ISO8601（RFC3339，秒级，Z 结尾），展示层转本地时区
-- 注意：PRAGMA 由 SqliteConnectOptions 设置，迁移文件内不得出现（事务内切换 journal_mode 会失败）

-- ========== 1. 用户与权限 ==========
CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    pwd_hash      TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL CHECK (role IN ('operator','reviewer','admin')),
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    last_login_at TEXT
);

-- ========== 2. 工站（编号 STATION 段来源） ==========
CREATE TABLE stations (
    code       TEXT PRIMARY KEY,
    name_zh    TEXT NOT NULL,
    name_en    TEXT NOT NULL DEFAULT '',
    seq_prefix TEXT NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    sort       INTEGER NOT NULL DEFAULT 0,
    note       TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ========== 3. 设备档案 ==========
CREATE TABLE devices (
    id             INTEGER PRIMARY KEY,
    fingerprint    TEXT NOT NULL UNIQUE,
    usb_no         TEXT NOT NULL UNIQUE,
    station_code   TEXT NOT NULL DEFAULT 'GEN' REFERENCES stations(code),
    vendor         TEXT NOT NULL DEFAULT '',
    model          TEXT NOT NULL DEFAULT '',
    vid            TEXT NOT NULL DEFAULT '',
    pid            TEXT NOT NULL DEFAULT '',
    disk_serial    TEXT NOT NULL DEFAULT '',
    capacity_bytes INTEGER NOT NULL DEFAULT 0,
    first_seen_at  TEXT NOT NULL,
    last_seen_at   TEXT NOT NULL,
    visit_count    INTEGER NOT NULL DEFAULT 0,
    clone_flag     INTEGER NOT NULL DEFAULT 0,
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','blocked','retired')),
    note           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_devices_serial ON devices(disk_serial);
CREATE INDEX idx_devices_last_seen ON devices(last_seen_at);

CREATE TABLE usb_no_seq (
    station_code TEXT NOT NULL,
    day          TEXT NOT NULL,
    last_n       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (station_code, day)
);

-- ========== 4. 接入流水 ==========
CREATE TABLE insert_events (
    id            INTEGER PRIMARY KEY,
    device_id     INTEGER NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    event_no      TEXT NOT NULL UNIQUE,
    visit_seq     INTEGER NOT NULL,
    station_code  TEXT NOT NULL DEFAULT 'GEN' REFERENCES stations(code),
    drive_letter  TEXT NOT NULL DEFAULT '',
    volume_label  TEXT NOT NULL DEFAULT '',
    volume_serial TEXT NOT NULL DEFAULT '',
    fs_type       TEXT NOT NULL DEFAULT '',
    read_only     INTEGER NOT NULL DEFAULT 0,
    mounted_at    TEXT NOT NULL,
    unmounted_at  TEXT,
    workstation   TEXT NOT NULL DEFAULT '',
    hostname      TEXT NOT NULL DEFAULT '',
    win_account   TEXT NOT NULL DEFAULT '',
    operator      TEXT NOT NULL DEFAULT '',
    verdict       TEXT NOT NULL DEFAULT 'pending'
                  CHECK (verdict IN ('pending','clean','threat','isolated','interrupted','blocked','released')),
    release_by    TEXT,
    release_at    TEXT,
    note          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_ie_device ON insert_events(device_id, mounted_at DESC);
CREATE INDEX idx_ie_mounted ON insert_events(mounted_at);
CREATE INDEX idx_ie_verdict ON insert_events(verdict);

-- ========== 5. 扫描任务（M1 启用） ==========
CREATE TABLE scan_jobs (
    id              INTEGER PRIMARY KEY,
    insert_event_id INTEGER NOT NULL REFERENCES insert_events(id) ON DELETE CASCADE,
    engine          TEXT NOT NULL,
    engine_ver      TEXT NOT NULL DEFAULT '',
    defs_ver        TEXT NOT NULL DEFAULT '',
    defs_date       TEXT,
    mode            TEXT NOT NULL DEFAULT 'quick' CHECK (mode IN ('quick','full','custom')),
    status          TEXT NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued','enumerating','scanning','done','failed','interrupted','timeout')),
    files_total     INTEGER NOT NULL DEFAULT 0,
    files_done      INTEGER NOT NULL DEFAULT 0,
    bytes_total     INTEGER NOT NULL DEFAULT 0,
    bytes_done      INTEGER NOT NULL DEFAULT 0,
    threats         INTEGER NOT NULL DEFAULT 0,
    started_at      TEXT,
    finished_at     TEXT,
    exit_code       INTEGER,
    error           TEXT NOT NULL DEFAULT '',
    hash_prev       TEXT,
    hash_self       TEXT
);
CREATE INDEX idx_sj_event ON scan_jobs(insert_event_id);

-- ========== 6. 威胁明细 ==========
CREATE TABLE threats (
    id          INTEGER PRIMARY KEY,
    scan_job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    file_path   TEXT NOT NULL,
    file_size   INTEGER NOT NULL DEFAULT 0,
    threat_name TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT 'unknown',
    action      TEXT NOT NULL DEFAULT 'detect',
    sha256      TEXT,
    detected_at TEXT NOT NULL
);
CREATE INDEX idx_th_job ON threats(scan_job_id);
CREATE INDEX idx_th_sha ON threats(sha256);

-- ========== 7. 文件清单 ==========
CREATE TABLE file_entries (
    id          INTEGER PRIMARY KEY,
    scan_job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    rel_path    TEXT NOT NULL,
    size_bytes  INTEGER NOT NULL DEFAULT 0,
    mtime       TEXT,
    ext         TEXT NOT NULL DEFAULT '',
    sha256      TEXT,
    risky_flag  INTEGER NOT NULL DEFAULT 0,
    note        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_fe_job ON file_entries(scan_job_id);
CREATE INDEX idx_fe_sha ON file_entries(sha256);

-- ========== 8. 证据包 ==========
CREATE TABLE evidence_packages (
    id              INTEGER PRIMARY KEY,
    insert_event_id INTEGER NOT NULL REFERENCES insert_events(id) ON DELETE CASCADE,
    path            TEXT NOT NULL,
    zip_sha256      TEXT NOT NULL,
    bytes           INTEGER NOT NULL DEFAULT 0,
    manifest_path   TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL
);

-- ========== 9. 审计日志（链式） ==========
CREATE TABLE audit_log (
    id        INTEGER PRIMARY KEY,
    at        TEXT NOT NULL,
    actor     TEXT NOT NULL DEFAULT '',
    action    TEXT NOT NULL,
    target    TEXT NOT NULL DEFAULT '',
    detail    TEXT NOT NULL DEFAULT '',
    remote_ip TEXT NOT NULL DEFAULT '',
    prev_hash TEXT,
    self_hash TEXT NOT NULL
);
CREATE INDEX idx_audit_at ON audit_log(at);

-- ========== 10. 策略与设置 ==========
CREATE TABLE policies (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- ========== 11. 视图 ==========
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

-- ========== 12. 初始数据 ==========
INSERT INTO stations(code, name_zh, name_en, enabled, sort, note) VALUES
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
 ('GEN', '公共/未分配','General',            1, 999, '兜底工站');

INSERT INTO settings(key, value) VALUES ('station.code', 'GEN');

INSERT INTO policies(key, value, updated_by, updated_at) VALUES
 ('scan.mode',               '"quick"',                              'system', datetime('now')),
 ('scan.timeout_min',        '30',                                   'system', datetime('now')),
 ('scan.engine_priority',    '["defender","clamav"]',                'system', datetime('now')),
 ('scan.max_file_bytes',     '2147483648',                           'system', datetime('now')),
 ('archive.retain_days',      '365',                                  'system', datetime('now')),
 ('archive.hash_all_files',   'false',                                'system', datetime('now')),
 ('ui.popup_on_insert',       'true',                                 'system', datetime('now')),
 ('defs.max_age_days',        '7',                                    'system', datetime('now')),
 ('naming.template',          '"USBAV-{station}-{yyyymmdd}-{nnnn}"',  'system', datetime('now')),
 ('naming.write_volume_label','false',                                'system', datetime('now')),
 ('naming.print_label',       'false',                                'system', datetime('now'));
