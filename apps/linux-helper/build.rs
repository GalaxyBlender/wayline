use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/resolve.bpf.c");
    println!("cargo:rerun-if-env-changed=BPF_CLANG");
    // The native resolver hook uses CO-RE and kernel functions, which the
    // current Aya object loader cannot relocate.
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("resolve.bpf.o");
    let compiler = env::var_os("BPF_CLANG").unwrap_or_else(|| "clang".into());
    let target = match env::var("CARGO_CFG_TARGET_ENDIAN").as_deref() {
        Ok("big") => "bpfeb",
        _ => "bpfel",
    };
    let status = Command::new(compiler)
        .args(["-target", target, "-O2", "-g", "-Wall", "-Werror", "-c"])
        .arg("src/resolve.bpf.c")
        .arg("-o")
        .arg(out)
        .status()
        .expect("Run Clang to build the native DNS hook");
    assert!(status.success(), "Compile the native DNS hook");
}
