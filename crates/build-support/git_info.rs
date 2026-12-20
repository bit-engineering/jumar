// Shared build-script logic (#84): capture git state at compile time and
// export it as JUMAR_GIT_* env vars for the compiling crate. Included by
// crates/server/build.rs and crates/client/build.rs via include! so the
// logic lives in exactly one place. (Plain comments, not //!: include!
// expands mid-file, where inner doc comments are invalid.)
//
// Lives under crates/ (not the workspace root) so build contexts that copy
// only crates/ + the manifests — like tests/e2e/Dockerfile — still work.
//
// Outside a git checkout (source tarball, docker build context without
// .git) every value degrades to "unknown" — the build never fails just
// because git is unavailable.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8(out.stdout).ok()?;
    let trimmed = stdout.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn emit_build_info() {
    let commit = git(&["rev-parse", "HEAD"]);
    let committed_at = git(&["log", "-1", "--format=%cI", "HEAD"]);
    // Dirty = uncommitted changes to TRACKED files; untracked files do not
    // affect the binary. None when git is unavailable.
    let dirty: Option<bool> = if commit.is_some() {
        git(&["status", "--porcelain", "--untracked-files=no"]).map(|s| !s.is_empty())
    } else {
        None
    };

    println!(
        "cargo:rustc-env=JUMAR_GIT_COMMIT={}",
        commit.as_deref().unwrap_or("unknown")
    );
    println!(
        "cargo:rustc-env=JUMAR_GIT_COMMITTED_AT={}",
        committed_at.as_deref().unwrap_or("unknown")
    );
    println!(
        "cargo:rustc-env=JUMAR_GIT_DIRTY={}",
        match dirty {
            Some(true) => "1",
            Some(false) => "0",
            None => "unknown",
        }
    );

    // Re-run triggers. .git/HEAD itself only changes on checkout; commits
    // update the ref file it points to (a detached HEAD contains the hash
    // directly). Source changes re-run too, keeping the dirty flag honest.
    println!("cargo:rerun-if-changed=../build-support/git_info.rs");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=Cargo.toml");
    if let Some(git_dir) = git(&["rev-parse", "--absolute-git-dir"]) {
        println!("cargo:rerun-if-changed={git_dir}/HEAD");
        if let Some(head_ref) = git(&["symbolic-ref", "-q", "HEAD"]) {
            println!("cargo:rerun-if-changed={git_dir}/{head_ref}");
        }
    }
}
