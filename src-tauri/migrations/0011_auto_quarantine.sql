-- 0011: 自动隔离策略（默认关闭，开启后按级别自动隔离）
INSERT INTO policies(key, value, updated_by, updated_at) VALUES
 ('quarantine.auto_enabled', 'false', 'system', datetime('now')),
 ('quarantine.auto_level', 'high', 'system', datetime('now'))
ON CONFLICT(key) DO NOTHING;
