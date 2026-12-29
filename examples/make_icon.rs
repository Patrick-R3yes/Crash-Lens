//! Writes the app icon as raw RGBA files (used to build assets/crashlens.ico).
fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    for n in [16u32, 24, 32, 48, 64, 128, 256] {
        std::fs::write(format!("{dir}/icon{n}.rgba"), crashlens::app::icon_rgba(n)).unwrap();
    }
}
