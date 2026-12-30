// Build-time git info — logic shared via include!, see the file.
include!("../build-support/git_info.rs");

fn main() {
    emit_build_info();
}
