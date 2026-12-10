-- 0013: 隔离区加密（AES-256-GCM，密钥在隔离区 .key）

ALTER TABLE quarantine ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE quarantine ADD COLUMN nonce_hex TEXT NOT NULL DEFAULT '';
