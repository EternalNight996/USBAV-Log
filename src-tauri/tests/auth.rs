//! M3：账号、角色、审批与软删除

use usbav_log_lib::{auth, db, identity, numbering};

fn work_dir(tag: &str) -> std::path::PathBuf {
    let mut dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    dir.push("target");
    dir.push("test-data");
    dir.push(format!("{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn bootstrap_login_and_role_gate() {
    let dir = work_dir("auth");
    let db = db::Db::open(dir.join("auth.db")).await.expect("open db");

    // 首次启动建管理员
    assert!(auth::bootstrap_admin(&db.pool, "123456").await.unwrap());
    assert!(!auth::bootstrap_admin(&db.pool, "123456").await.unwrap());

    let session = auth::new_session();
    // 未登录不能放行
    assert!(auth::require(&session, &["auditor", "admin"]).is_err());

    // 错误 PIN
    assert!(auth::login(&db.pool, &session, "admin", "000000").await.is_err());

    // 正确 PIN
    let admin = auth::login(&db.pool, &session, "admin", "123456").await.unwrap();
    assert_eq!(admin.role, "admin");
    assert!(auth::require(&session, &["admin"]).is_ok());

    // 关闭保护：管理员 PIN 校验
    assert!(auth::verify_admin_pin(&db.pool, "123456").await);
    assert!(!auth::verify_admin_pin(&db.pool, "000000").await);

    // 操作员：可登录、不能放行/导出
    auth::create_user(&db.pool, "line01", "一线操作员", "operator", "654321")
        .await
        .unwrap();
    auth::logout(&session);
    let op = auth::login(&db.pool, &session, "line01", "654321").await.unwrap();
    assert_eq!(op.role, "operator");
    assert!(auth::require(&session, &[]).is_ok());
    assert!(auth::require(&session, &["auditor", "admin"]).is_err());

    // 操作员 PIN 不能当管理员 PIN 用
    assert!(!auth::verify_admin_pin(&db.pool, "654321").await);

    // 停用后不能登录
    auth::set_enabled(&db.pool, "line01", false).await.unwrap();
    auth::logout(&session);
    assert!(auth::login(&db.pool, &session, "line01", "654321").await.is_err());

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn soft_delete_hides_event_but_keeps_row() {
    let dir = work_dir("softdel");
    let usb = dir.join("usb");
    std::fs::create_dir_all(&usb).unwrap();
    std::fs::write(usb.join("readme.txt"), "hello").unwrap();

    let db = db::Db::open(dir.join("soft.db")).await.expect("open db");
    let info = identity::folder_drive_info(&usb);
    let session = numbering::open_session(&db.pool, "TST", &info)
        .await
        .expect("session");

    // 模拟管理员批准删除：只写 deleted_at
    let ts = numbering::now_ts();
    sqlx::query("UPDATE insert_events SET deleted_at = ?, deleted_by = 'admin' WHERE id = ?")
        .bind(&ts)
        .bind(session.event_id)
        .execute(&db.pool)
        .await
        .unwrap();

    // 默认查询看不到
    let visible: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM insert_events WHERE id = ? AND deleted_at IS NULL")
            .bind(session.event_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(visible, 0);

    // 但行还在（证据不丢）
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM insert_events WHERE id = ?")
        .bind(session.event_id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(total, 1);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
