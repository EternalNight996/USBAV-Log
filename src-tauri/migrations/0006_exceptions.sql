-- 0006: 例外白名单（同名的合法安装包等，避免每次插盘都重复告警）

CREATE TABLE exceptions (
    id         INTEGER PRIMARY KEY,
    kind       TEXT NOT NULL CHECK (kind IN ('name', 'path')),
    value      TEXT NOT NULL,             -- kind=name: 文件名（如 ChromeSetup.exe）；kind=path: 盘内相对路径
    note       TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_exceptions_kind ON exceptions(kind);

-- 威胁处置动作补一个「已放行」，便于和 detect/isolate 区分
-- （threats.action 是文本列，无需改结构；这里只补一条策略默认值）
INSERT INTO policies(key, value, updated_by, updated_at) VALUES
 ('scan.exceptions_enabled', 'true', 'system', datetime('now'))
ON CONFLICT(key) DO NOTHING;
