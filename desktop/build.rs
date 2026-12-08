use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn strip_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
}

fn find_rc_compiler() -> Option<PathBuf> {
    for candidate in ["rc.exe", "llvm-rc.exe"] {
        if Command::new(candidate).arg("/?").output().is_ok() {
            return Some(PathBuf::from(candidate));
        }
    }

    let llvm_default = PathBuf::from(r"C:\Program Files\LLVM\bin\llvm-rc.exe");
    if llvm_default.is_file() {
        return Some(llvm_default);
    }

    for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(base) = env::var(env_key) {
            let kits_bin = Path::new(&base).join(r"Windows Kits\10\bin");
            if let Ok(entries) = fs::read_dir(&kits_bin) {
                let mut versions: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                versions.sort();
                for ver in versions.into_iter().rev() {
                    let rc = ver.join("x64").join("rc.exe");
                    if rc.is_file() {
                        return Some(rc);
                    }
                }
            }
        }
    }
    None
}

fn parse_u16_version(raw: &str) -> (u16, u16, u16) {
    let mut parts = raw.split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(1);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|s| s.split('-').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (major, minor, patch)
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../assets/branding/butterbuster.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir
        .join("../assets/branding/butterbuster.ico")
        .canonicalize()
        .expect("missing assets/branding/butterbuster.ico");
    let ico_escaped = strip_verbatim_prefix(&ico_path).replace('\\', "\\\\");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("butterbuster.rc");
    let res_path = out_dir.join("butterbuster.res");

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.0.0".to_string());
    let (maj, min, pat) = parse_u16_version(&pkg_ver);

    // Avoid #include <windows.h> so llvm-rc works cleanly without SDK include paths.
    let rc_src = format!(
        r#"1 ICON "{ico_escaped}"

1 VERSIONINFO
FILEVERSION {maj},{min},{pat},0
PRODUCTVERSION {maj},{min},{pat},0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "ButterBuster"
      VALUE "FileDescription", "ButterBuster Privacy Browser"
      VALUE "FileVersion", "{maj}.{min}.{pat}.0"
      VALUE "InternalName", "butterbuster-desktop"
      VALUE "OriginalFilename", "butterbuster-desktop.exe"
      VALUE "ProductName", "ButterBuster Desktop"
      VALUE "ProductVersion", "{maj}.{min}.{pat}.0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 1200
  END
END
"#
    );

    fs::write(&rc_path, rc_src).expect("failed to write butterbuster.rc");

    let compiler = find_rc_compiler().expect(
        "No Windows resource compiler (rc.exe or llvm-rc.exe) found on PATH or Windows Kits",
    );
    let status = Command::new(&compiler)
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .expect("failed to launch Windows resource compiler");
    assert!(
        status.success(),
        "resource compiler {} failed with {status}",
        compiler.display()
    );

    println!(
        "cargo:rustc-link-arg-bin=butterbuster-desktop={}",
        res_path.display()
    );
}
