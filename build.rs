fn main() {
    println!("cargo:rerun-if-env-changed=LOOP_BUILD_REVISION");
    for file in [
        ".git/HEAD",
        ".git/index",
        "src",
        "skills/loop/scripts",
        "apps/console",
        "sdk/python",
        "Cargo.toml",
        "Cargo.lock",
    ] {
        if std::path::Path::new(file).exists() {
            println!("cargo:rerun-if-changed={file}");
        }
    }
    let version = env!("CARGO_PKG_VERSION");
    let revision = std::env::var("LOOP_BUILD_REVISION")
        .ok()
        .or_else(|| {
            let out = std::process::Command::new("git")
                .args(["describe", "--always", "--dirty", "--exclude", "*"])
                .output()
                .ok()?;
            out.status
                .success()
                .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        })
        .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    let suffix = revision.map(|r| format!("+{r}")).unwrap_or_default();
    println!("cargo:rustc-env=LOOP_BUILD_VERSION={version}{suffix}");
}
