-- 0004: 设备档案标记「模拟盘」（演示/自检数据），导出与报告里显式标注，避免被当作真实证据
ALTER TABLE devices ADD COLUMN simulated INTEGER NOT NULL DEFAULT 0;
