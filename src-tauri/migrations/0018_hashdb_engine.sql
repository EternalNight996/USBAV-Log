-- 0018: 默认引擎列表加入离线特征库
UPDATE policies
   SET value = '["heuristic","hashdb","hashlist","clamav","defender"]',
       updated_by = 'system',
       updated_at = datetime('now')
 WHERE key = 'scan.engines'
   AND value NOT LIKE '%hashdb%';
