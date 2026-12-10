fn main() {
    // sqlx::migrate! 在编译期读取 migrations 目录，但不会自动跟踪新增文件；
    // 不声明这条依赖时，新增迁移不会触发重新编译，会被"悄悄漏掉"。
    println!("cargo:rerun-if-changed=migrations");
    tauri_build::build()
}
