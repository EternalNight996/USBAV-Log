-- 0017: 强制「人工授权」模式
-- 业主规则：所有涉及文件的动作都必须由用户点击授权，程序不得自动杀毒/删除。

UPDATE policies SET value = 'false', updated_by = 'system', updated_at = datetime('now')
 WHERE key = 'quarantine.auto_enabled';

UPDATE policies SET value = '0', updated_by = 'system', updated_at = datetime('now')
 WHERE key IN ('quarantine.retention_days', 'quarantine.max_bytes');

INSERT INTO policies(key, value, updated_by, updated_at) VALUES
 ('security.manual_actions_only', 'true', 'system', datetime('now'))
ON CONFLICT(key) DO UPDATE SET value = 'true', updated_by = 'system', updated_at = excluded.updated_at;
