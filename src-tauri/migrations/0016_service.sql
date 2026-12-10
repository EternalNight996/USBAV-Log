-- 0016: 服务化支撑
-- 1) 在线设备持久化（服务写、GUI 读）
CREATE TABLE active_drives (
    drive      TEXT PRIMARY KEY,
    event_id   INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

-- 2) 扫描进度可被 GUI 轮询（服务写）
ALTER TABLE scan_jobs ADD COLUMN progress_percent REAL NOT NULL DEFAULT 0;
ALTER TABLE scan_jobs ADD COLUMN current_path TEXT NOT NULL DEFAULT '';
ALTER TABLE scan_jobs ADD COLUMN updated_at TEXT;

-- 3) 命令通道：GUI 写、服务执行（无 IPC 依赖，复用同一 SQLite）
CREATE TABLE control_commands (
    id         INTEGER PRIMARY KEY,
    cmd        TEXT NOT NULL,
    arg        INTEGER,
    note       TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending', 'running', 'done', 'error')),
    result     TEXT NOT NULL DEFAULT '',
    done_at    TEXT
);
CREATE INDEX idx_control_status ON control_commands(status);

-- 4) 运行模式标记：service / gui
INSERT INTO policies(key, value, updated_by, updated_at) VALUES
 ('runtime.mode', '"gui"', 'system', datetime('now'))
ON CONFLICT(key) DO NOTHING;
