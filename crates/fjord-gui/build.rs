use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    slint_build::compile("ui/app.slint").expect("Slint UI compilation failed");
    println!("cargo:rerun-if-changed=assets/fjord.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_icon();
    }
}

fn embed_windows_icon() {
    let input = Path::new("assets/fjord.ico");
    if !input.is_file() {
        println!("cargo:warning=Не найден assets/fjord.ico, иконка exe не встроена");
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let ico = out.join("fjord-app.ico");
    if let Err(e) = fs::copy(input, &ico) {
        println!("cargo:warning=Не удалось скопировать ICO: {e}");
        return;
    }
    let Some(rc) = find_rc() else {
        println!(
            "cargo:warning=rc.exe не найден (проверьте Windows SDK/MSVC); иконка exe не встроена"
        );
        return;
    };
    let rc_file = out.join("fjord-app.rc");
    let res_file = out.join("fjord-app.res");
    let ico_text = ico
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let version = env!("CARGO_PKG_VERSION");
    let revision = env!("CARGO_PKG_VERSION_PRE")
        .strip_prefix("rc.")
        .and_then(|n| n.parse::<u16>().ok())
        .unwrap_or(0);
    let numeric = format!(
        "{},{},{},{}",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH"),
        revision
    );
    let resources = format!(
        r#"IDI_FJORD ICON "{ico_text}"
1 VERSIONINFO
FILEVERSION {numeric}
PRODUCTVERSION {numeric}
FILEOS 0x40004
FILETYPE 1
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "FileDescription", "Fjord VPN\0"
            VALUE "FileVersion", "{version}\0"
            VALUE "OriginalFilename", "fjord-vpn.exe\0"
            VALUE "ProductName", "Fjord VPN\0"
            VALUE "ProductVersion", "{version}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    );
    if fs::write(&rc_file, resources).is_err() {
        println!("cargo:warning=Не удалось записать Windows resource script");
        return;
    }
    match Command::new(&rc)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status()
    {
        Ok(s) if s.success() => println!("cargo:rustc-link-arg={}", res_file.display()),
        Ok(s) => println!(
            "cargo:warning=rc.exe завершился с кодом {:?}; иконка exe не встроена",
            s.code()
        ),
        Err(e) => println!("cargo:warning=Не удалось запустить rc.exe: {e}"),
    }
}

fn find_rc() -> Option<PathBuf> {
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let p = dir.join("rc.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let pf = env::var_os("ProgramFiles(x86)").map(PathBuf::from)?;
    let kits = pf.join("Windows Kits").join("10").join("bin");
    if let Ok(entries) = fs::read_dir(kits) {
        let mut dirs: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        dirs.sort();
        dirs.reverse();
        for dir in dirs {
            for arch in ["x64", "x86", "arm64"] {
                let p = dir.join(arch).join("rc.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    // VS installs sometimes expose rc only through the Windows SDK PATH setup.
    None
}
