// Build-time git info (#84) — logic shared via include!, see the file.
include!("../build-support/git_info.rs");

fn main() {
    emit_build_info();
}
