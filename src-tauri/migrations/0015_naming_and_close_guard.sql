-- 0015: 卷标命名规则 + 关闭保护

INSERT INTO policies(key, value, updated_by, updated_at) VALUES
 ('naming.volume_template', '"{{station}}-{{seq}}"', 'system', datetime('now')),
 ('naming.auto_on_insert', 'false', 'system', datetime('now')),
 ('security.close_requires_admin', 'true', 'system', datetime('now'))
ON CONFLICT(key) DO NOTHING;
