-- 0012: 审批类型增加「恢复隔离文件」

CREATE TABLE approvals_new (
    id           INTEGER PRIMARY KEY,
    kind         TEXT NOT NULL CHECK (kind IN ('delete_event', 'restore_quarantine')),
    target_id    INTEGER NOT NULL,
    requested_by TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    decided_by   TEXT,
    decided_at   TEXT,
    note         TEXT NOT NULL DEFAULT ''
);

INSERT INTO approvals_new (id, kind, target_id, requested_by, requested_at, status, decided_by, decided_at, note)
SELECT id, kind, target_id, requested_by, requested_at, status, decided_by, decided_at, note FROM approvals;

DROP TABLE approvals;
ALTER TABLE approvals_new RENAME TO approvals;
CREATE INDEX idx_approvals_status ON approvals(status);
