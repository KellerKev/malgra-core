// The commit the build names (OAA 1.2 posture `build`): MALGRA_CORE_COMMIT when the build sets it
// (the reproducible build does), else the checkout's HEAD. Nothing else is read, so the output does
// not depend on the build machine.
fn main() {
    println!("cargo:rerun-if-env-changed=MALGRA_CORE_COMMIT");
    println!("cargo:rerun-if-env-changed=MALGRA_CORE_SOURCE");
    if std::env::var("MALGRA_CORE_COMMIT").map(|c| !c.is_empty()).unwrap_or(false) {
        return;
    }
    let out = std::process::Command::new("git").args(["rev-parse", "HEAD"]).output();
    if let Ok(o) = out {
        if o.status.success() {
            let c = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit()) {
                println!("cargo:rustc-env=MALGRA_CORE_COMMIT={c}");
            }
        }
    }
    // HEAD names the branch; a commit changes the branch's ref (or packed-refs), not HEAD. In a
    // worktree, HEAD is the worktree's and the refs are the common directory's.
    let git = |args: &[&str]| {
        std::process::Command::new("git").args(args).output().ok().filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    if let Some(dir) = git(&["rev-parse", "--git-dir"]) {
        println!("cargo:rerun-if-changed={dir}/HEAD");
    }
    if let Some(common) = git(&["rev-parse", "--git-common-dir"]) {
        if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
            println!("cargo:rerun-if-changed={common}/{r}");
        }
        println!("cargo:rerun-if-changed={common}/packed-refs");
    }
}
