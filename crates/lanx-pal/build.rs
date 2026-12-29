use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/macos_audio_tap.m");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos")
        || env::var_os("CARGO_FEATURE_ANDROID_PAL").is_some()
    {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let object = out.join("macos_audio_tap.o");
    let archive = out.join("liblanx_macos_audio_tap.a");
    let mut clang = Command::new("/usr/bin/clang");
    if let Ok(arch) = env::var("CARGO_CFG_TARGET_ARCH") {
        clang.args(["-arch", if arch == "aarch64" { "arm64" } else { &arch }]);
    }
    assert!(clang
        .args([
            "-fobjc-arc",
            "-O2",
            "-Wall",
            "-Wextra",
            "-c",
            "src/macos_audio_tap.m",
            "-o"
        ])
        .arg(&object)
        .status()
        .expect("compile CoreAudio tap")
        .success());
    assert!(Command::new("/usr/bin/ar")
        .arg("rcs")
        .arg(archive)
        .arg(object)
        .status()
        .expect("archive CoreAudio tap")
        .success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=lanx_macos_audio_tap");
    println!("cargo:rustc-link-lib=objc");
    for framework in ["CoreAudio", "AudioToolbox", "Foundation"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
