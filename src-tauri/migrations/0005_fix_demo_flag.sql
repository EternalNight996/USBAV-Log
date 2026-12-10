-- 0005: 修正历史演示数据标记（早期模拟盘记录的 disk_serial 以 DEMO- 开头）
UPDATE devices SET simulated = 1 WHERE disk_serial LIKE 'DEMO-%' AND simulated = 0;
