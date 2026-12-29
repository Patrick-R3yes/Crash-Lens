//! Reader for Windows kernel crash dumps ("PAGEDU64" / "PAGEDUMP" files).
//!
//! The small memory dumps Windows writes to `C:\Windows\Minidump` are kernel
//! *triage* dumps: a fixed-size header followed by a `TRIAGE_DUMP` block that
//! points at the loaded driver list, the crashing thread's stack, the CPU
//! context and a few other pieces. Larger kernel/complete dumps (`MEMORY.DMP`)
//! share the same header, so for those we read the header-level details only.
//!
//! Everything here is read defensively: a field that points outside the file
//! or looks implausible is skipped and noted in `warnings`, instead of the
//! whole file failing to load.

use chrono::{DateTime, TimeZone, Utc};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub const HEADER64_SIZE: usize = 0x2000;
pub const HEADER32_SIZE: usize = 0x1000;

const MAX_DRIVERS: u32 = 4096;
const MAX_UNLOADED: u32 = 1024;
const MAX_DATA_BLOCKS: u32 = 4096;

// ---------------------------------------------------------------------------
// Little-endian helpers
// ---------------------------------------------------------------------------

#[inline]
pub(crate) fn rd_u16(d: &[u8], off: usize) -> Option<u16> {
    d.get(off..off.checked_add(2)?)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}
#[inline]
pub(crate) fn rd_u32(d: &[u8], off: usize) -> Option<u32> {
    d.get(off..off.checked_add(4)?)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}
#[inline]
pub(crate) fn rd_u64(d: &[u8], off: usize) -> Option<u64> {
    d.get(off..off.checked_add(8)?)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

fn ascii_z(d: &[u8], off: usize, max: usize) -> String {
    let Some(slice) = d.get(off..(off + max).min(d.len())) else {
        return String::new();
    };
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    slice[..end]
        .iter()
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '?'
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn utf16_at(d: &[u8], off: usize, chars: usize) -> Option<String> {
    let bytes = d.get(off..off.checked_add(chars.checked_mul(2)?)?)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16(&units).ok()
}

/// Windows FILETIME (100 ns ticks since 1601-01-01) to UTC.
pub fn filetime_to_utc(ft: u64) -> Option<DateTime<Utc>> {
    if ft == 0 {
        return None;
    }
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    let nanos = ((ft % 10_000_000) * 100) as u32;
    // Reject obviously broken values (before 1995 or after 2100).
    if !(788_918_400..4_102_444_800).contains(&secs) {
        return None;
    }
    Utc.timestamp_opt(secs, nanos).single()
}

pub fn unix_to_utc(secs: u32) -> Option<DateTime<Utc>> {
    if secs == 0 || secs == u32::MAX {
        return None;
    }
    Utc.timestamp_opt(secs as i64, 0).single()
}

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Arch {
    X64,
    X86,
    Arm64,
    Unknown(u32),
}

impl Arch {
    pub fn from_machine(m: u32) -> Self {
        match m {
            0x8664 => Arch::X64,
            0x014c => Arch::X86,
            0xAA64 => Arch::Arm64,
            other => Arch::Unknown(other),
        }
    }
    pub fn label(&self) -> String {
        match self {
            Arch::X64 => "x64".into(),
            Arch::X86 => "x86".into(),
            Arch::Arm64 => "ARM64".into(),
            Arch::Unknown(m) => format!("machine 0x{m:X}"),
        }
    }
    pub fn pointer_size(&self, is64: bool) -> usize {
        match self {
            Arch::X86 => 4,
            Arch::X64 | Arch::Arm64 => 8,
            Arch::Unknown(_) => {
                if is64 {
                    8
                } else {
                    4
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DumpKind {
    Full,
    Kernel,
    HeaderOnly,
    Small,
    BitmapFull,
    BitmapKernel,
    Automatic,
    Unknown(u32),
}

impl DumpKind {
    pub fn from_raw(v: u32) -> Self {
        match v {
            1 => DumpKind::Full,
            2 => DumpKind::Kernel,
            3 => DumpKind::HeaderOnly,
            4 => DumpKind::Small,
            5 => DumpKind::BitmapFull,
            6 => DumpKind::BitmapKernel,
            7 => DumpKind::Automatic,
            o => DumpKind::Unknown(o),
        }
    }
    pub fn label(&self) -> String {
        match self {
            DumpKind::Full => "Complete memory dump".into(),
            DumpKind::Kernel => "Kernel memory dump".into(),
            DumpKind::HeaderOnly => "Header only".into(),
            DumpKind::Small => "Small memory dump (minidump)".into(),
            DumpKind::BitmapFull => "Complete memory dump (bitmap)".into(),
            DumpKind::BitmapKernel => "Kernel memory dump (bitmap)".into(),
            DumpKind::Automatic => "Automatic memory dump".into(),
            DumpKind::Unknown(v) => format!("Unknown dump type {v}"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Driver {
    /// File name as stored in the dump, e.g. `nvlddmkm.sys`.
    pub name: String,
    pub base: u64,
    pub size: u32,
    pub timestamp: u32,
    pub checksum: u32,
}

impl Driver {
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.size as u64)
    }
    pub fn contains(&self, addr: u64) -> bool {
        self.size > 0 && addr >= self.base && addr < self.end()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UnloadedDriver {
    pub name: String,
    /// The dump keeps only the first 12 characters of the name.
    pub name_truncated: bool,
    pub start: u64,
    pub end: u64,
}

impl UnloadedDriver {
    pub fn contains(&self, addr: u64) -> bool {
        self.end > self.start && addr >= self.start && addr < self.end
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CpuContext {
    pub ip: u64,
    pub sp: u64,
    pub fp: u64,
    /// Named general registers, in display order.
    pub registers: Vec<(String, u64)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExceptionInfo {
    pub code: u32,
    pub flags: u32,
    pub address: u64,
    pub parameters: Vec<u64>,
}

/// A piece of the crashed machine's virtual memory that the dump kept.
#[derive(Debug, Clone, Serialize)]
pub struct MemoryRegion {
    pub va: u64,
    pub file_offset: usize,
    pub len: usize,
    pub kind: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrashDump {
    pub path: PathBuf,
    pub file_name: String,
    pub file_size: u64,
    pub file_modified: Option<DateTime<Utc>>,

    pub is_64bit: bool,
    pub arch: Arch,
    pub kind: DumpKind,
    pub major_version: u32,
    pub build: u32,
    pub service_pack_build: Option<u32>,
    pub product_type: u32,
    pub processors: u32,

    pub bugcheck_code: u32,
    pub params: [u64; 4],

    pub crash_time: Option<DateTime<Utc>>,
    pub uptime_secs: Option<u64>,
    pub comment: String,
    pub attributes: u32,

    pub context: Option<CpuContext>,
    pub exception: Option<ExceptionInfo>,
    pub drivers: Vec<Driver>,
    pub unloaded: Vec<UnloadedDriver>,
    /// Stack of the thread that crashed: start address and the bytes kept.
    pub stack_base: Option<u64>,
    #[serde(skip)]
    pub stack: Vec<u8>,
    pub stack_len: usize,
    pub process_name: Option<String>,
    pub regions: Vec<MemoryRegion>,

    /// Things that could not be read. Shown to the user instead of failing silently.
    pub warnings: Vec<String>,
}

impl CrashDump {
    pub fn ptr_size(&self) -> usize {
        self.arch.pointer_size(self.is_64bit)
    }

    pub fn driver_at(&self, addr: u64) -> Option<(usize, &Driver)> {
        self.drivers
            .iter()
            .enumerate()
            .find(|(_, d)| d.contains(addr))
    }

    pub fn unloaded_at(&self, addr: u64) -> Option<&UnloadedDriver> {
        self.unloaded.iter().find(|d| d.contains(addr))
    }

    pub fn format_address(&self, addr: u64) -> String {
        match self.driver_at(addr) {
            Some((_, d)) => format!("{}+0x{:X}", d.name, addr - d.base),
            None => match self.unloaded_at(addr) {
                Some(u) => format!("{} (unloaded)+0x{:X}", u.name, addr - u.start),
                None => self.hex(addr),
            },
        }
    }

    pub fn hex(&self, v: u64) -> String {
        if self.ptr_size() == 4 {
            format!("0x{:08X}", v as u32)
        } else {
            format!("0x{v:016X}")
        }
    }

    pub fn is_kernel_address(&self, v: u64) -> bool {
        if self.ptr_size() == 8 {
            v >= 0xFFFF_8000_0000_0000
        } else {
            (0x8000_0000..=0xFFFF_FFFF).contains(&v)
        }
    }

    /// Read memory of the crashed machine, if the dump kept that range.
    pub fn read_virtual<'a>(&self, data: &'a [u8], va: u64, len: usize) -> Option<&'a [u8]> {
        for r in &self.regions {
            if va >= r.va && va.checked_add(len as u64)? <= r.va + r.len as u64 {
                let start = r.file_offset + (va - r.va) as usize;
                return data.get(start..start + len);
            }
        }
        None
    }
}

#[derive(Debug)]
pub enum DumpError {
    Io(std::io::Error),
    NotADump(String),
}

impl std::fmt::Display for DumpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DumpError::Io(e) => write!(f, "could not read the file: {e}"),
            DumpError::NotADump(why) => write!(f, "{why}"),
        }
    }
}
impl std::error::Error for DumpError {}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Read and parse a dump file from disk.
pub fn load(path: &Path) -> Result<CrashDump, DumpError> {
    use std::io::Read;
    let meta = std::fs::metadata(path).map_err(DumpError::Io)?;
    let modified = meta.modified().ok().map(DateTime::<Utc>::from);
    let size = meta.len();
    let mut file = std::fs::File::open(path).map_err(DumpError::Io)?;
    // Kernel and complete dumps (MEMORY.DMP, live dumps) can be many GB and
    // only their header is used, so read the whole file only for small dumps.
    let mut head = Vec::with_capacity(HEADER64_SIZE);
    file.by_ref()
        .take(HEADER64_SIZE as u64)
        .read_to_end(&mut head)
        .map_err(DumpError::Io)?;
    let kind_raw = match &head.get(4..8) {
        Some(b"DU64") => rd_u32(&head, 0xF98),
        Some(b"DUMP") => rd_u32(&head, 0xF88),
        _ => None,
    };
    let data = if kind_raw == Some(4) || kind_raw.is_none() {
        const MAX_SMALL: u64 = 512 * 1024 * 1024;
        if size > MAX_SMALL {
            return Err(DumpError::NotADump(format!(
                "file is unexpectedly large for a small dump ({} MB)",
                size / (1024 * 1024)
            )));
        }
        let mut rest = Vec::new();
        file.read_to_end(&mut rest).map_err(DumpError::Io)?;
        head.extend_from_slice(&rest);
        head
    } else {
        head
    };
    let mut dump = parse(&data, path)?;
    dump.file_size = size;
    dump.file_modified = modified;
    Ok(dump)
}

/// Parse dump bytes. `path` is only used for naming.
pub fn parse(data: &[u8], path: &Path) -> Result<CrashDump, DumpError> {
    if data.len() < 8 {
        return Err(DumpError::NotADump(
            "file is too small to be a crash dump".into(),
        ));
    }
    let sig = &data[0..4];
    let valid = &data[4..8];
    if sig == b"MDMP" {
        return Err(DumpError::NotADump(
            "this is an application (user-mode) crash dump, not a Windows blue screen dump".into(),
        ));
    }
    if sig != b"PAGE" {
        return Err(DumpError::NotADump(
            "not a Windows crash dump (missing PAGE signature)".into(),
        ));
    }
    let is_64bit = match valid {
        b"DU64" => true,
        b"DUMP" => false,
        _ => {
            return Err(DumpError::NotADump(format!(
                "unknown dump flavour {:?}",
                String::from_utf8_lossy(valid)
            )));
        }
    };
    let header_size = if is_64bit {
        HEADER64_SIZE
    } else {
        HEADER32_SIZE
    };
    let mut warnings = Vec::new();
    if data.len() < header_size {
        warnings.push(format!(
            "the file is cut short ({} bytes, the header alone needs {header_size}); details may be missing",
            data.len()
        ));
    }

    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());

    let u32_or0 = |off: usize| rd_u32(data, off).unwrap_or(0);
    let u64_or0 = |off: usize| rd_u64(data, off).unwrap_or(0);

    let (
        major,
        build,
        machine,
        procs,
        code,
        params,
        kind_raw,
        sys_time,
        uptime,
        comment_off,
        product,
        attrs,
        ctx_off,
        exc_off,
    ) = if is_64bit {
        (
            u32_or0(0x08),
            u32_or0(0x0C),
            u32_or0(0x30),
            u32_or0(0x34),
            u32_or0(0x38),
            [u64_or0(0x40), u64_or0(0x48), u64_or0(0x50), u64_or0(0x58)],
            u32_or0(0xF98),
            u64_or0(0xFA8),
            u64_or0(0x1030),
            0xFB0usize,
            u32_or0(0x1040),
            u32_or0(0x1050),
            0x348usize,
            0xF00usize,
        )
    } else {
        (
            u32_or0(0x08),
            u32_or0(0x0C),
            u32_or0(0x20),
            u32_or0(0x24),
            u32_or0(0x28),
            [
                u32_or0(0x2C) as u64,
                u32_or0(0x30) as u64,
                u32_or0(0x34) as u64,
                u32_or0(0x38) as u64,
            ],
            u32_or0(0xF88),
            u64_or0(0xFC0),
            u64_or0(0xFB8),
            0x820usize,
            u32_or0(0xF94),
            u32_or0(0x8A0),
            0x320usize,
            0x7D0usize,
        )
    };

    let mut arch = Arch::from_machine(machine);
    if matches!(arch, Arch::Unknown(_)) {
        warnings.push(format!("unrecognised CPU type 0x{machine:X}"));
        arch = if is_64bit { Arch::X64 } else { Arch::X86 };
    }
    let kind = DumpKind::from_raw(kind_raw);
    let crash_time = filetime_to_utc(sys_time);
    if crash_time.is_none() {
        warnings.push(
            "the crash time in the dump is missing or invalid; using the file date instead".into(),
        );
    }
    let uptime_secs = if uptime > 0 && uptime < 10_000_000u64 * 86_400 * 3650 {
        Some(uptime / 10_000_000)
    } else {
        None
    };
    let comment = ascii_z(data, comment_off, 128);
    // Unused comment fields are filled with "PAGE" padding.
    let comment = if comment.starts_with("PAGEPAGE") {
        String::new()
    } else {
        comment
    };

    let mut dump = CrashDump {
        path: path.to_path_buf(),
        file_name,
        file_size: data.len() as u64,
        file_modified: None,
        is_64bit,
        arch,
        kind,
        major_version: major,
        build,
        service_pack_build: None,
        product_type: product,
        processors: procs,
        bugcheck_code: code,
        params,
        crash_time,
        uptime_secs,
        comment,
        attributes: attrs,
        context: None,
        exception: None,
        drivers: Vec::new(),
        unloaded: Vec::new(),
        stack_base: None,
        stack: Vec::new(),
        stack_len: 0,
        process_name: None,
        regions: Vec::new(),
        warnings,
    };

    // Header copies of the context and exception record. Triage data below
    // overrides them when present.
    dump.context = parse_context(data, ctx_off, arch);
    dump.exception = parse_exception(data, exc_off, is_64bit);

    if kind == DumpKind::Small {
        parse_triage(data, header_size, &mut dump);
    } else {
        dump.warnings.push(format!(
            "{}: only the summary (bug check, time, parameters) is read from this kind of dump",
            kind.label()
        ));
    }
    Ok(dump)
}

fn parse_context(d: &[u8], off: usize, arch: Arch) -> Option<CpuContext> {
    let q = |o: usize| rd_u64(d, off + o);
    let l = |o: usize| rd_u32(d, off + o).map(|v| v as u64);
    let ctx = match arch {
        Arch::X64 => {
            let names = [
                ("rax", 0x78),
                ("rbx", 0x90),
                ("rcx", 0x80),
                ("rdx", 0x88),
                ("rsi", 0xA8),
                ("rdi", 0xB0),
                ("rbp", 0xA0),
                ("rsp", 0x98),
                ("r8", 0xB8),
                ("r9", 0xC0),
                ("r10", 0xC8),
                ("r11", 0xD0),
                ("r12", 0xD8),
                ("r13", 0xE0),
                ("r14", 0xE8),
                ("r15", 0xF0),
                ("rip", 0xF8),
            ];
            let registers: Vec<(String, u64)> = names
                .iter()
                .filter_map(|(n, o)| q(*o).map(|v| (n.to_string(), v)))
                .collect();
            CpuContext {
                ip: q(0xF8)?,
                sp: q(0x98)?,
                fp: q(0xA0)?,
                registers,
            }
        }
        Arch::X86 => {
            let names = [
                ("eax", 0xB0),
                ("ebx", 0xA4),
                ("ecx", 0xAC),
                ("edx", 0xA8),
                ("esi", 0xA0),
                ("edi", 0x9C),
                ("ebp", 0xB4),
                ("esp", 0xC4),
                ("eip", 0xB8),
                ("eflags", 0xC0),
            ];
            let registers: Vec<(String, u64)> = names
                .iter()
                .filter_map(|(n, o)| l(*o).map(|v| (n.to_string(), v)))
                .collect();
            CpuContext {
                ip: l(0xB8)?,
                sp: l(0xC4)?,
                fp: l(0xB4)?,
                registers,
            }
        }
        Arch::Arm64 => {
            let mut registers = Vec::new();
            for i in 0..29 {
                if let Some(v) = q(0x08 + i * 8) {
                    registers.push((format!("x{i}"), v));
                }
            }
            for (n, o) in [("fp", 0xF0), ("lr", 0xF8), ("sp", 0x100), ("pc", 0x108)] {
                if let Some(v) = q(o) {
                    registers.push((n.to_string(), v));
                }
            }
            CpuContext {
                ip: q(0x108)?,
                sp: q(0x100)?,
                fp: q(0xF0)?,
                registers,
            }
        }
        Arch::Unknown(_) => return None,
    };
    if ctx.ip == 0 && ctx.sp == 0 {
        return None;
    }
    Some(ctx)
}

fn parse_exception(d: &[u8], off: usize, is64: bool) -> Option<ExceptionInfo> {
    let code = rd_u32(d, off)?;
    let flags = rd_u32(d, off + 4)?;
    let (address, nparams, params_off, step) = if is64 {
        (
            rd_u64(d, off + 0x10)?,
            rd_u32(d, off + 0x18)?,
            off + 0x20,
            8,
        )
    } else {
        (
            rd_u32(d, off + 0x0C)? as u64,
            rd_u32(d, off + 0x10)?,
            off + 0x14,
            4,
        )
    };
    if code == 0 && address == 0 {
        return None;
    }
    // "PAGE" filler means the record was never written.
    if code == 0x4547_4150 {
        return None;
    }
    let n = nparams.min(15) as usize;
    let parameters = (0..n)
        .filter_map(|i| {
            if is64 {
                rd_u64(d, params_off + i * step)
            } else {
                rd_u32(d, params_off + i * step).map(|v| v as u64)
            }
        })
        .collect();
    Some(ExceptionInfo {
        code,
        flags,
        address,
        parameters,
    })
}

struct Triage {
    service_pack_build: u32,
    valid_offset: u32,
    context_offset: u32,
    exception_offset: u32,
    unloaded_offset: u32,
    process_offset: u32,
    stack_offset: u32,
    stack_size: u32,
    driver_list_offset: u32,
    driver_count: u32,
    top_of_stack: u64,
    data_page_address: u64,
    data_page_offset: u32,
    data_page_size: u32,
    data_blocks_offset: u32,
    data_blocks_count: u32,
}

fn read_triage(d: &[u8], t: usize, is64: bool) -> Option<Triage> {
    let f = |o: usize| rd_u32(d, t + o);
    Some(if is64 {
        Triage {
            service_pack_build: f(0x00)?,
            valid_offset: f(0x08)?,
            context_offset: f(0x0C)?,
            exception_offset: f(0x10)?,
            unloaded_offset: f(0x18)?,
            process_offset: f(0x20)?,
            stack_offset: f(0x28)?,
            stack_size: f(0x2C)?,
            driver_list_offset: f(0x30)?,
            driver_count: f(0x34)?,
            top_of_stack: rd_u64(d, t + 0x48)?,
            data_page_address: rd_u64(d, t + 0x60)?,
            data_page_offset: f(0x68)?,
            data_page_size: f(0x6C)?,
            data_blocks_offset: f(0x78)?,
            data_blocks_count: f(0x7C)?,
        }
    } else {
        Triage {
            service_pack_build: f(0x00)?,
            valid_offset: f(0x08)?,
            context_offset: f(0x0C)?,
            exception_offset: f(0x10)?,
            unloaded_offset: f(0x18)?,
            process_offset: f(0x20)?,
            stack_offset: f(0x28)?,
            stack_size: f(0x2C)?,
            driver_list_offset: f(0x30)?,
            driver_count: f(0x34)?,
            top_of_stack: f(0x48)? as u64,
            data_page_address: f(0x4C)? as u64,
            data_page_offset: f(0x50)?,
            data_page_size: f(0x54)?,
            data_blocks_offset: f(0x60)?,
            data_blocks_count: f(0x64)?,
        }
    })
}

fn in_file(d: &[u8], off: u32, len: usize) -> bool {
    off != 0
        && (off as usize)
            .checked_add(len)
            .is_some_and(|e| e <= d.len())
}

fn parse_triage(d: &[u8], t: usize, dump: &mut CrashDump) {
    let is64 = dump.is_64bit;
    let Some(tr) = read_triage(d, t, is64) else {
        dump.warnings
            .push("the small-dump section is missing (file cut short?)".into());
        return;
    };
    if in_file(d, tr.valid_offset, 4)
        && &d[tr.valid_offset as usize..tr.valid_offset as usize + 4] != b"TRGD"
    {
        dump.warnings.push(
            "the dump's completion marker is missing: Windows may not have finished writing it"
                .into(),
        );
    }
    dump.service_pack_build = Some(tr.service_pack_build).filter(|&v| v != 0);

    if in_file(d, tr.context_offset, 0x100)
        && let Some(c) = parse_context(d, tr.context_offset as usize, dump.arch)
    {
        dump.context = Some(c);
    }
    if in_file(d, tr.exception_offset, 0x20)
        && let Some(e) = parse_exception(d, tr.exception_offset as usize, is64)
    {
        dump.exception = Some(e);
    }

    // Drivers
    if tr.driver_count > MAX_DRIVERS {
        dump.warnings.push(format!(
            "driver count {} looks wrong; driver list skipped",
            tr.driver_count
        ));
    } else if tr.driver_count > 0 && in_file(d, tr.driver_list_offset, 4) {
        dump.drivers = parse_drivers(
            d,
            tr.driver_list_offset as usize,
            tr.driver_count as usize,
            is64,
        );
        if dump.drivers.len() < tr.driver_count as usize {
            dump.warnings.push(format!(
                "read {} of {} loaded drivers; the rest could not be decoded",
                dump.drivers.len(),
                tr.driver_count
            ));
        }
    } else {
        dump.warnings
            .push("no loaded-driver list in this dump".into());
    }

    // Unloaded drivers
    if in_file(d, tr.unloaded_offset, 4) {
        dump.unloaded = parse_unloaded(d, tr.unloaded_offset as usize, is64);
    }

    // Stack of the crashing thread
    if tr.stack_size > 0
        && in_file(d, tr.stack_offset, tr.stack_size as usize)
        && tr.top_of_stack != 0
    {
        let s = tr.stack_offset as usize;
        dump.stack = d[s..s + tr.stack_size as usize].to_vec();
        dump.stack_len = dump.stack.len();
        dump.stack_base = Some(tr.top_of_stack);
        dump.regions.push(MemoryRegion {
            va: tr.top_of_stack,
            file_offset: s,
            len: tr.stack_size as usize,
            kind: "stack",
        });
    } else if tr.stack_size > 0 {
        dump.warnings
            .push("the crashing thread's stack points outside the file".into());
    }

    if tr.data_page_size > 0 && in_file(d, tr.data_page_offset, tr.data_page_size as usize) {
        dump.regions.push(MemoryRegion {
            va: tr.data_page_address,
            file_offset: tr.data_page_offset as usize,
            len: tr.data_page_size as usize,
            kind: "data page",
        });
    }

    if tr.data_blocks_count > 0 && tr.data_blocks_count <= MAX_DATA_BLOCKS {
        let entry = if is64 { 16 } else { 12 };
        for i in 0..tr.data_blocks_count as usize {
            let o = tr.data_blocks_offset as usize + i * entry;
            let (va, foff, size) = if is64 {
                match (rd_u64(d, o), rd_u32(d, o + 8), rd_u32(d, o + 12)) {
                    (Some(a), Some(b), Some(c)) => (a, b, c),
                    _ => break,
                }
            } else {
                match (rd_u32(d, o), rd_u32(d, o + 4), rd_u32(d, o + 8)) {
                    (Some(a), Some(b), Some(c)) => (a as u64, b, c),
                    _ => break,
                }
            };
            if size > 0 && in_file(d, foff, size as usize) {
                dump.regions.push(MemoryRegion {
                    va,
                    file_offset: foff as usize,
                    len: size as usize,
                    kind: "data block",
                });
            }
        }
    }

    if tr.process_offset != 0 && in_file(d, tr.process_offset, 0x100) {
        dump.process_name =
            guess_process_name(d, tr.process_offset as usize, dump.build, dump.arch);
    }
}

/// Reads `TRIAGE_DRIVER_ENTRY` records. The record size is 0x90 on 64-bit
/// and 0x4C on 32-bit Windows; other sizes are tried if those decode badly.
fn parse_drivers(d: &[u8], off: usize, count: usize, is64: bool) -> Vec<Driver> {
    let candidates: &[usize] = if is64 {
        &[0x90, 0x98, 0x88, 0xA0]
    } else {
        &[0x4C, 0x50, 0x48, 0x54]
    };
    let mut best: Vec<Driver> = Vec::new();
    for &stride in candidates {
        let list: Vec<Driver> = (0..count)
            .map_while(|i| read_driver(d, off + i * stride, is64))
            .collect();
        if list.len() == count {
            return list;
        }
        if list.len() > best.len() {
            best = list;
        }
    }
    best
}

fn read_driver(d: &[u8], o: usize, is64: bool) -> Option<Driver> {
    let name_off = rd_u32(d, o)? as usize;
    // LoaderEntry follows the name offset (+ padding on 64-bit).
    let (base, size, checksum, timestamp) = if is64 {
        let e = o + 8;
        (
            rd_u64(d, e + 0x30)?,
            rd_u32(d, e + 0x40)?,
            rd_u32(d, e + 0x78)?,
            rd_u32(d, e + 0x80)?,
        )
    } else {
        let e = o + 4;
        (
            rd_u32(d, e + 0x18)? as u64,
            rd_u32(d, e + 0x20)?,
            rd_u32(d, e + 0x40)?,
            rd_u32(d, e + 0x44)?,
        )
    };
    let name = read_dump_string(d, name_off)?;
    if name.is_empty() || base == 0 || size == 0 {
        return None;
    }
    Some(Driver {
        name,
        base,
        size,
        timestamp,
        checksum,
    })
}

/// `DUMP_STRING`: ULONG length in characters, then UTF-16 text.
fn read_dump_string(d: &[u8], off: usize) -> Option<String> {
    let len = rd_u32(d, off)? as usize;
    if len == 0 || len > 1024 {
        return None;
    }
    let s = utf16_at(d, off + 4, len)?;
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    // The pool may hold a full path; keep the file name.
    let name = s.rsplit(['\\', '/']).next().unwrap_or(&s).to_string();
    Some(name)
}

/// `MmUnloadedDrivers` copy: a ULONG count, then fixed-size records holding
/// a truncated (12 character) name and the old address range.
fn parse_unloaded(d: &[u8], off: usize, is64: bool) -> Vec<UnloadedDriver> {
    let Some(count) = rd_u32(d, off) else {
        return Vec::new();
    };
    if count == 0 || count > MAX_UNLOADED {
        return Vec::new();
    }
    let (us_size, rec) = if is64 { (16, 56) } else { (8, 40) };
    let starts: &[usize] = if is64 {
        &[off + 8, off + 4]
    } else {
        &[off + 4, off + 8]
    };
    let mut best: Vec<UnloadedDriver> = Vec::new();
    for &start in starts {
        let mut list = Vec::new();
        for i in 0..count as usize {
            let r = start + i * rec;
            let Some(name_len_bytes) = rd_u16(d, r) else {
                break;
            };
            let Some(short) = utf16_at(d, r + us_size, 12) else {
                break;
            };
            let (s, e) = if is64 {
                match (rd_u64(d, r + us_size + 24), rd_u64(d, r + us_size + 32)) {
                    (Some(a), Some(b)) => (a, b),
                    _ => break,
                }
            } else {
                match (rd_u32(d, r + us_size + 24), rd_u32(d, r + us_size + 28)) {
                    (Some(a), Some(b)) => (a as u64, b as u64),
                    _ => break,
                }
            };
            let plausible = !short.is_empty()
                && short.chars().all(|c| !c.is_control())
                && e > s
                && e - s < 0x1000_0000;
            if !plausible {
                break;
            }
            let full_chars = (name_len_bytes / 2) as usize;
            list.push(UnloadedDriver {
                name_truncated: full_chars > short.chars().count(),
                name: short,
                start: s,
                end: e,
            });
        }
        if list.len() == count as usize {
            return list;
        }
        if list.len() > best.len() {
            best = list;
        }
    }
    best
}

/// The dump keeps a copy of the crashing process's EPROCESS block. Its
/// ImageFileName field moves between Windows builds, so try the known spot
/// for this build first and then look for a plausible name.
fn guess_process_name(d: &[u8], off: usize, build: u32, arch: Arch) -> Option<String> {
    let known: &[usize] = match arch {
        Arch::X64 => match build {
            7600..=7601 => &[0x2E0],
            9200..=9600 => &[0x438],
            10240..=18363 => &[0x450],
            19041..=22631 => &[0x5A8],
            26100.. => &[0x338, 0x5A8],
            _ => &[],
        },
        Arch::X86 => match build {
            7600..=7601 => &[0x16C],
            9200..=9600 => &[0x170],
            10240.. => &[0x17C],
            _ => &[],
        },
        _ => &[],
    };
    let region = d.get(off..(off + 0xC00).min(d.len()))?;
    for &k in known {
        if let Some(n) = image_name_at(region, k) {
            return Some(n);
        }
    }
    // Fallback: first 15-byte ASCII field that looks like an image name.
    (0..region.len().saturating_sub(16))
        .step_by(8)
        .find_map(|k| image_name_at(region, k).filter(|n| n.to_ascii_lowercase().ends_with(".exe")))
}

fn image_name_at(region: &[u8], k: usize) -> Option<String> {
    let f = region.get(k..k + 15)?;
    let end = f.iter().position(|&c| c == 0).unwrap_or(15);
    if end < 3 {
        return None;
    }
    let name = &f[..end];
    let ok = name
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || b"._- ".contains(&c))
        && name[0].is_ascii_alphanumeric()
        && f[end..].iter().all(|&c| c == 0);
    if !ok {
        return None;
    }
    let s = String::from_utf8_lossy(name).to_string();
    let lower = s.to_ascii_lowercase();
    if lower.ends_with(".exe")
        || [
            "system",
            "registry",
            "memory compression",
            "secure system",
            "idle",
        ]
        .contains(&lower.as_str())
    {
        Some(s)
    } else {
        None
    }
}

/// Windows release name for a build number.
pub fn windows_version_name(build: u32, product_type: u32) -> String {
    let server = product_type == 2 || product_type == 3;
    let name = if server {
        match build {
            7600 | 7601 => "Windows Server 2008 R2",
            9200 => "Windows Server 2012",
            9600 => "Windows Server 2012 R2",
            14393 => "Windows Server 2016",
            17763 => "Windows Server 2019",
            20348 => "Windows Server 2022",
            26100 => "Windows Server 2025",
            _ => "Windows Server",
        }
    } else {
        match build {
            7600 => "Windows 7",
            7601 => "Windows 7 SP1",
            9200 => "Windows 8",
            9600 => "Windows 8.1",
            10240 => "Windows 10 1507",
            10586 => "Windows 10 1511",
            14393 => "Windows 10 1607",
            15063 => "Windows 10 1703",
            16299 => "Windows 10 1709",
            17134 => "Windows 10 1803",
            17763 => "Windows 10 1809",
            18362 => "Windows 10 1903",
            18363 => "Windows 10 1909",
            19041 => "Windows 10 2004",
            19042 => "Windows 10 20H2",
            19043 => "Windows 10 21H1",
            19044 => "Windows 10 21H2",
            19045 => "Windows 10 22H2",
            22000 => "Windows 11 21H2",
            22621 => "Windows 11 22H2",
            22631 => "Windows 11 23H2",
            26100 => "Windows 11 24H2",
            26200 => "Windows 11 25H2",
            b if b > 26200 => "Windows 11 (newer build)",
            b if b > 22000 => "Windows 11",
            b if b > 10240 => "Windows 10",
            _ => "Windows",
        }
    };
    format!("{name} (build {build})")
}
