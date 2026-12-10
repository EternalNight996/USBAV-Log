-- 0002: 离线哈希黑名单 + 扫描策略

CREATE TABLE hash_lists (
    hash     TEXT PRIMARY KEY,          -- sha256 hex（小写）
    name     TEXT NOT NULL,             -- 命中显示名，例如 Win32/Worm.Autorun
    severity TEXT NOT NULL DEFAULT 'high',
    source   TEXT NOT NULL DEFAULT '',  -- 来源：客户导入 / 上级下发 / 手工
    added_at TEXT NOT NULL
);
CREATE INDEX idx_hash_lists_name ON hash_lists(name);

-- 威胁明细补充：引擎名与说明（0001 已建表，这里加列）
ALTER TABLE threats ADD COLUMN engine TEXT NOT NULL DEFAULT '';
ALTER TABLE threats ADD COLUMN note TEXT NOT NULL DEFAULT '';

-- 接入流水补充：本次扫描根路径（真实盘为 E:\，演示/文件夹模式为目录）
ALTER TABLE insert_events ADD COLUMN root_path TEXT NOT NULL DEFAULT '';

INSERT INTO policies(key, value, updated_by, updated_at) VALUES
 ('scan.autostart',        'true',                                  'system', datetime('now')),
 ('scan.engines',          '["heuristic","hashlist","clamav","defender"]', 'system', datetime('now')),
 ('scan.skip_system_dirs', 'true',                                  'system', datetime('now')),
 ('scan.max_hash_bytes',   '536870912',                             'system', datetime('now'))
ON CONFLICT(key) DO NOTHING;
