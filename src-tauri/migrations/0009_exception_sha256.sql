-- 0009: 例外白名单增加 sha256 类型（SQLite 不能改 CHECK，只能重建表）

CREATE TABLE exceptions_new (
    id         INTEGER PRIMARY KEY,
    kind       TEXT NOT NULL CHECK (kind IN ('name', 'path', 'sha256')),
    value      TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

INSERT INTO exceptions_new (id, kind, value, note, created_by, created_at)
SELECT id, kind, value, note, created_by, created_at FROM exceptions;

DROP TABLE exceptions;
ALTER TABLE exceptions_new RENAME TO exceptions;
CREATE INDEX idx_exceptions_kind ON exceptions(kind);
