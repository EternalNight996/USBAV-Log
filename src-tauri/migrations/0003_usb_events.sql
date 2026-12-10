-- 0003: 拔插事件表（插/拔双向留痕），以及会话闭合原因

-- 会话（insert_events）补充：拔出原因，区分「用户拔盘」「程序退出」「崩溃对账」
ALTER TABLE insert_events ADD COLUMN unmount_reason TEXT NOT NULL DEFAULT '';

-- 独立事件流：一次插入、一次拔出各一条，append-only，作为"证明"的原始记录
CREATE TABLE usb_events (
    id              INTEGER PRIMARY KEY,
    insert_event_id INTEGER,              -- 关联的接入会话（可空：历史对账时可能没有会话）
    device_id       INTEGER,
    event_type      TEXT NOT NULL CHECK (event_type IN ('insert','remove')),
    drive_letter    TEXT NOT NULL DEFAULT '',
    at              TEXT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',  -- device_arrived / device_removed / startup_present / app_exit / reconcile_missing
    source          TEXT NOT NULL DEFAULT '',  -- watcher / startup / exit / manual / cli
    detail          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_usb_events_at ON usb_events(at);
CREATE INDEX idx_usb_events_session ON usb_events(insert_event_id);
CREATE INDEX idx_usb_events_device ON usb_events(device_id);
