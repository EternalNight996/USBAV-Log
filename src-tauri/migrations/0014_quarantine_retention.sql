-- 0014: 隔离区保留期与容量配额
INSERT INTO policies(key, value, updated_by, updated_at) VALUES
 ('quarantine.retention_days', '90', 'system', datetime('now')),
 ('quarantine.max_bytes', '5368709120', 'system', datetime('now'))
ON CONFLICT(key) DO NOTHING;
