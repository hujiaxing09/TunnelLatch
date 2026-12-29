use std::{env, fs, path::PathBuf, process::Command};
use winreg::{RegKey, enums::HKEY_LOCAL_MACHINE};

fn resource_compiler() -> Option<PathBuf> {
    let kits = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows Kits\Installed Roots")
        .ok()?;
    let root: String = kits.get_value("KitsRoot10").ok()?;
    let host = match env::consts::ARCH {
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "x64",
    };
    fs::read_dir(PathBuf::from(root).join("bin"))
        .ok()?
        .flatten()
        .map(|dir| dir.path().join(host).join("rc.exe"))
        .filter(|rc| rc.is_file())
        .max()
}

fn main() {
    println!("cargo:rerun-if-changed=assets/TunnelLatch.ico");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let rc = out.join("logo.rc");
    let res = out.join("logo.res");
    fs::write(&rc, "1 ICON \"assets/TunnelLatch.ico\"\n").unwrap();
    let status = Command::new(resource_compiler().unwrap_or_else(|| "rc.exe".into()))
        .args(["/nologo", "/fo"])
        .arg(&res)
        .arg(rc)
        .status()
        .expect("Windows SDK rc.exe is required to embed TunnelLatch.ico");
    assert!(status.success(), "Failed to compile TunnelLatch.ico");
    println!("cargo:rustc-link-arg-bin=TunnelLatch={}", res.display());
    // Keep cargo test and the development preview runnable without elevation.
    if env::var("PROFILE").as_deref() == Ok("release") {
        println!("cargo:rustc-link-arg-bin=TunnelLatch=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=TunnelLatch=/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
        );
    }
}
