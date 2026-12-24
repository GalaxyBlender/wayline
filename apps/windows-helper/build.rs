//! Puts the driver that WAYLINE_DRIVER names into the program, so that an
//! administrator who trusts the program installs that driver and no other.

use std::{env, fs, path::Path};

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=WAYLINE_DRIVER");
    let driver = env::var_os("WAYLINE_DRIVER").map_or(Vec::new(), |path| {
        println!("cargo::rerun-if-changed={}", Path::new(&path).display());
        fs::read(&path).expect("read the driver")
    });
    let output = env::var_os("OUT_DIR").expect("cargo sets the output directory");
    fs::write(Path::new(&output).join("wayline.sys"), driver).expect("write the driver");
}
