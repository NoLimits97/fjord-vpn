use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    slint_build::compile("ui/app.slint").expect("Slint UI compilation failed");
    println!("cargo:rerun-if-changed=assets/fjord-tray.rgba");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_icon();
    }
}

fn embed_windows_icon() {
    let input = Path::new("assets/fjord-tray.rgba");
    let Ok(rgba) = fs::read(input) else {
        println!("cargo:warning=Не найден assets/fjord-tray.rgba, иконка exe не встроена");
        return;
    };
    // The source is a raw 32x32 RGBA image (4096 bytes).
    if rgba.len() != 32 * 32 * 4 {
        println!("cargo:warning=assets/fjord-tray.rgba имеет размер {} байт; ожидается 4096 (32x32 RGBA)", rgba.len());
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let ico = out.join("fjord-app.ico");
    if let Err(e) = write_ico(&ico, &rgba) {
        println!("cargo:warning=Не удалось создать ICO: {e}");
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
    if fs::write(&rc_file, format!("IDI_FJORD ICON \"{ico_text}\"\n")).is_err() {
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

fn write_ico(path: &Path, rgba: &[u8]) -> std::io::Result<()> {
    let (w, h) = (32u32, 32u32);
    let xor_len = w * h * 4;
    let mask_len = w.div_ceil(32) * 4 * h;
    let image_len = 40 + xor_len + mask_len;
    let mut b = Vec::with_capacity(22 + image_len as usize);
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.push(w as u8);
    b.push(h as u8);
    b.push(0);
    b.push(0);
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&32u16.to_le_bytes());
    b.extend_from_slice(&image_len.to_le_bytes());
    b.extend_from_slice(&22u32.to_le_bytes());
    b.extend_from_slice(&40u32.to_le_bytes());
    b.extend_from_slice(&w.to_le_bytes());
    b.extend_from_slice(&(h * 2).to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&32u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&xor_len.to_le_bytes());
    b.extend_from_slice(&0i32.to_le_bytes());
    b.extend_from_slice(&0i32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    for row in (0..h as usize).rev() {
        for x in 0..w as usize {
            let i = (row * w as usize + x) * 4;
            b.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    b.resize(b.len() + mask_len as usize, 0);
    fs::write(path, b)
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
