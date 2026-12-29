//! Looks up driver files on this PC: version details, whether the file on
//! disk is the same build that was loaded when the crash happened, and the
//! exported function nearest to an address (for readable crash addresses).

use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Default)]
pub struct DriverFile {
    pub path: PathBuf,
    pub file_version: Option<String>,
    pub company: Option<String>,
    pub description: Option<String>,
    pub product: Option<String>,
    pub pe_timestamp: u32,
    pub size_of_image: u32,
    #[serde(skip)]
    pub exports: Vec<(u32, String)>,
}

impl DriverFile {
    pub fn is_microsoft(&self) -> bool {
        self.company
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().contains("microsoft"))
    }

    /// Same build as the one in the dump (timestamp and size both match).
    pub fn matches(&self, timestamp: u32, size: u32) -> bool {
        self.pe_timestamp == timestamp && (size == 0 || self.size_of_image == size)
    }

    /// Nearest export at or below `rva`, if it is close enough to be useful.
    pub fn symbol_for(&self, rva: u32) -> Option<String> {
        let idx = self.exports.partition_point(|(r, _)| *r <= rva);
        if idx == 0 {
            return None;
        }
        let (r, name) = &self.exports[idx - 1];
        let off = rva - r;
        (off < 0x2000).then(|| {
            if off == 0 {
                name.clone()
            } else {
                format!("{name}+0x{off:X}")
            }
        })
    }
}

/// Parse what we need from a PE file's bytes.
pub fn read_pe(bytes: &[u8], path: &Path) -> Option<DriverFile> {
    let pe = PeInfo::parse(bytes)?;
    let mut f = DriverFile {
        path: path.to_path_buf(),
        pe_timestamp: pe.timestamp,
        size_of_image: pe.size_of_image,
        exports: pe.exports(bytes),
        ..Default::default()
    };
    if let Ok(file) = pelite::PeFile::from_bytes(bytes)
        && let Ok(res) = file.resources()
        && let Ok(vi) = res.version_info()
    {
        if let Some(fixed) = vi.fixed() {
            let v = fixed.dwFileVersion;
            f.file_version = Some(format!("{}.{}.{}.{}", v.Major, v.Minor, v.Patch, v.Build));
        }
        if let Some(&lang) = vi.translation().first() {
            let get = |k: &str| {
                vi.value(lang, k)
                    .map(|s| s.trim_end_matches('\0').trim().to_string())
                    .filter(|s| !s.is_empty())
            };
            f.company = get("CompanyName");
            f.description = get("FileDescription");
            f.product = get("ProductName");
            if let Some(v) = get("FileVersion") {
                f.file_version = Some(v);
            }
        }
    }
    Some(f)
}

struct Section {
    va: u32,
    vsize: u32,
    raw: u32,
    rawsize: u32,
}

struct PeInfo {
    timestamp: u32,
    size_of_image: u32,
    export_rva: u32,
    export_size: u32,
    sections: Vec<Section>,
}

impl PeInfo {
    fn parse(b: &[u8]) -> Option<Self> {
        use crate::dump::{rd_u16, rd_u32};
        if b.get(0..2)? != b"MZ" {
            return None;
        }
        let pe = rd_u32(b, 0x3C)? as usize;
        if b.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let coff = pe + 4;
        let nsec = rd_u16(b, coff + 2)? as usize;
        let timestamp = rd_u32(b, coff + 4)?;
        let opt_size = rd_u16(b, coff + 16)? as usize;
        let opt = coff + 20;
        let magic = rd_u16(b, opt)?;
        let size_of_image = rd_u32(b, opt + 56)?;
        let dd = match magic {
            0x10b => opt + 96,
            0x20b => opt + 112,
            _ => return None,
        };
        let export_rva = rd_u32(b, dd).unwrap_or(0);
        let export_size = rd_u32(b, dd + 4).unwrap_or(0);
        let sec = opt + opt_size;
        let sections = (0..nsec.min(96))
            .filter_map(|i| {
                let s = sec + i * 40;
                Some(Section {
                    vsize: rd_u32(b, s + 8)?,
                    va: rd_u32(b, s + 12)?,
                    rawsize: rd_u32(b, s + 16)?,
                    raw: rd_u32(b, s + 20)?,
                })
            })
            .collect();
        Some(PeInfo {
            timestamp,
            size_of_image,
            export_rva,
            export_size,
            sections,
        })
    }

    fn rva_to_off(&self, rva: u32) -> Option<usize> {
        self.sections.iter().find_map(|s| {
            let len = s.vsize.max(s.rawsize);
            (rva >= s.va && rva < s.va + len && rva - s.va < s.rawsize)
                .then(|| (s.raw + (rva - s.va)) as usize)
        })
    }

    fn exports(&self, b: &[u8]) -> Vec<(u32, String)> {
        use crate::dump::{rd_u16, rd_u32};
        let mut out = Vec::new();
        if self.export_rva == 0 || self.export_size == 0 {
            return out;
        }
        let Some(dir) = self.rva_to_off(self.export_rva) else {
            return out;
        };
        let (Some(nfuncs), Some(nnames), Some(funcs), Some(names), Some(ords)) = (
            rd_u32(b, dir + 20),
            rd_u32(b, dir + 24),
            rd_u32(b, dir + 28).and_then(|r| self.rva_to_off(r)),
            rd_u32(b, dir + 32).and_then(|r| self.rva_to_off(r)),
            rd_u32(b, dir + 36).and_then(|r| self.rva_to_off(r)),
        ) else {
            return out;
        };
        for i in 0..nnames.min(100_000) as usize {
            let Some(name_off) = rd_u32(b, names + i * 4).and_then(|r| self.rva_to_off(r)) else {
                continue;
            };
            let Some(ord) = rd_u16(b, ords + i * 2) else {
                continue;
            };
            if ord as u32 >= nfuncs {
                continue;
            }
            let Some(rva) = rd_u32(b, funcs + ord as usize * 4) else {
                continue;
            };
            // Skip forwarders (RVA inside the export directory).
            if rva >= self.export_rva && rva < self.export_rva + self.export_size {
                continue;
            }
            let end = b[name_off..]
                .iter()
                .take(256)
                .position(|&c| c == 0)
                .unwrap_or(0);
            if end == 0 {
                continue;
            }
            out.push((
                rva,
                String::from_utf8_lossy(&b[name_off..name_off + end]).to_string(),
            ));
        }
        out.sort_by_key(|(r, _)| *r);
        out
    }
}

/// Finds driver files under a Windows folder. On Windows this is the
/// running system's folder; a different one can be chosen (for example a
/// mounted disk from the PC that crashed).
pub struct DriverLocator {
    pub windows_dir: Option<PathBuf>,
    cache: Mutex<HashMap<String, Option<DriverFile>>>,
    repo_index: Mutex<Option<HashMap<String, Vec<PathBuf>>>>,
}

impl DriverLocator {
    pub fn system_default() -> Self {
        let dir = if cfg!(windows) {
            std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .or_else(|| Some(PathBuf::from(r"C:\Windows")))
        } else {
            None
        };
        Self::new(dir)
    }

    pub fn new(windows_dir: Option<PathBuf>) -> Self {
        DriverLocator {
            windows_dir,
            cache: Mutex::new(HashMap::new()),
            repo_index: Mutex::new(None),
        }
    }

    fn candidates(&self, name: &str) -> Vec<PathBuf> {
        let Some(win) = &self.windows_dir else {
            return Vec::new();
        };
        let sys32 = win.join("System32");
        let mut v = vec![
            sys32.join("drivers").join(name),
            sys32.join(name),
            win.join(name),
        ];
        // Drivers installed from packages often live only in the driver store.
        let mut idx = self.repo_index.lock().unwrap();
        let index = idx.get_or_insert_with(|| {
            let mut map: HashMap<String, Vec<PathBuf>> = HashMap::new();
            let repo = sys32.join("DriverStore").join("FileRepository");
            if let Ok(rd) = std::fs::read_dir(&repo) {
                for pkg in rd.flatten() {
                    if let Ok(files) = std::fs::read_dir(pkg.path()) {
                        for f in files.flatten() {
                            let fname = f.file_name().to_string_lossy().to_ascii_lowercase();
                            if fname.ends_with(".sys") || fname.ends_with(".dll") {
                                map.entry(fname).or_default().push(f.path());
                            }
                        }
                    }
                }
            }
            map
        });
        if let Some(list) = index.get(&name.to_ascii_lowercase()) {
            v.extend(list.iter().cloned());
        }
        v
    }

    /// Find the driver file, preferring the copy whose build matches the dump.
    pub fn lookup(&self, name: &str, timestamp: u32, size: u32) -> Option<DriverFile> {
        let key = format!("{}|{timestamp:08x}|{size:x}", name.to_ascii_lowercase());
        if let Some(hit) = self.cache.lock().unwrap().get(&key) {
            return hit.clone();
        }
        let mut first: Option<DriverFile> = None;
        let mut found: Option<DriverFile> = None;
        for p in self.candidates(name) {
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            let Some(f) = read_pe(&bytes, &p) else {
                continue;
            };
            if f.matches(timestamp, size) {
                found = Some(f);
                break;
            }
            first.get_or_insert(f);
        }
        let result = found.or(first);
        self.cache.lock().unwrap().insert(key, result.clone());
        result
    }

    pub fn available(&self) -> bool {
        self.windows_dir
            .as_ref()
            .is_some_and(|d| d.join("System32").is_dir())
    }
}
