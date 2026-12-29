fn main() {
    println!("cargo:rerun-if-changed=assets/crashlens.rc");
    println!("cargo:rerun-if-changed=assets/crashlens.ico");
    println!("cargo:rerun-if-changed=assets/crashlens.manifest");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // Icon, version details and manifest for the Windows executables.
        embed_resource::compile("assets/crashlens.rc", embed_resource::NONE)
            .manifest_optional()
            .unwrap();
    }
}
