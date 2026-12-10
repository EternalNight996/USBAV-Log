-- 0010: 隔离区（Quarantine Vault）

CREATE TABLE quarantine (
    id          INTEGER PRIMARY KEY,
    threat_id   INTEGER,
    event_id    INTEGER,
    usb_no      TEXT NOT NULL DEFAULT '',
    orig_path   TEXT NOT NULL,              -- 盘内相对路径
    orig_abs    TEXT NOT NULL,              -- 原始绝对路径（恢复用）
    stored_path TEXT NOT NULL,              -- 隔离区文件路径
    sha256      TEXT NOT NULL,
    size        INTEGER NOT NULL,
    at          TEXT NOT NULL,
    actor       TEXT NOT NULL DEFAULT '',
    action      TEXT NOT NULL DEFAULT 'quarantined',  -- quarantined / restored / purged
    restored_at TEXT,
    restored_by TEXT,
    note        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_quarantine_at ON quarantine(at);
CREATE INDEX idx_quarantine_hash ON quarantine(sha256);

INSERT INTO policies(key, value, updated_by, updated_at) VALUES
 ('quarantine.enabled', 'true', 'system', datetime('now'))
ON CONFLICT(key) DO NOTHING;
