-- 0007: 记录本次扫描被例外白名单忽略的条数
ALTER TABLE scan_jobs ADD COLUMN suppressed INTEGER NOT NULL DEFAULT 0;
