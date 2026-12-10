-- 0008: 用户与角色、删除审批、软删除、威胁文件指纹
--
-- 说明：0001 里已有一张设计期的 users（pwd_hash / reviewer），从未启用；
-- 这里重建为真正的账号表（带 PIN 盐值），旧表备份为 users_legacy。

DROP TABLE IF EXISTS users_legacy;
ALTER TABLE users RENAME TO users_legacy;

CREATE TABLE users (
    id           INTEGER PRIMARY KEY,
    username     TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    role         TEXT NOT NULL CHECK (role IN ('operator', 'auditor', 'admin')),
    pin_salt     TEXT NOT NULL,
    pin_hash     TEXT NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   TEXT NOT NULL,
    last_login_at TEXT
);

-- 审批：目前只支持「删除接入记录」一种，后续可扩展
CREATE TABLE approvals (
    id           INTEGER PRIMARY KEY,
    kind         TEXT NOT NULL CHECK (kind IN ('delete_event')),
    target_id    INTEGER NOT NULL,
    requested_by TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    decided_by   TEXT,
    decided_at   TEXT,
    note         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_approvals_status ON approvals(status);

-- 软删除：证据不能真删，只标记并从默认查询里隐藏
ALTER TABLE insert_events ADD COLUMN deleted_at TEXT;
ALTER TABLE insert_events ADD COLUMN deleted_by TEXT;
ALTER TABLE insert_events ADD COLUMN delete_note TEXT NOT NULL DEFAULT '';

-- 威胁指纹：threats 表在 0001 里已有 sha256 / file_size 列，直接复用，无需新增
