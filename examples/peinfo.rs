//! Prints what CrashLens reads from a Windows PE file (driver, DLL or EXE).
fn main() {
    let path = std::path::PathBuf::from(std::env::args().nth(1).expect("path"));
    let bytes = std::fs::read(&path).unwrap();
    let f = crashlens::fileinfo::read_pe(&bytes, &path).expect("not a PE file");
    println!(
        "timestamp 0x{:08X} size_of_image 0x{:X}",
        f.pe_timestamp, f.size_of_image
    );
    println!(
        "version {:?}\ncompany {:?}\ndescription {:?}\nproduct {:?}",
        f.file_version, f.company, f.description, f.product
    );
    println!("{} exports", f.exports.len());
    for (rva, name) in f.exports.iter().take(5) {
        println!(
            "  0x{rva:X} {name}  -> symbol_for(rva+4) = {:?}",
            f.symbol_for(rva + 4)
        );
    }
}
