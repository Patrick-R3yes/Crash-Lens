//! One loaded crash: the parsed dump, its analysis, and driver file details.

use crate::analysis::{self, Analysis, Culprit};
use crate::dump::{self, CrashDump};
use crate::fileinfo::{DriverFile, DriverLocator};
use chrono::{DateTime, Local, Utc};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct CrashRecord {
    pub dump: CrashDump,
    pub analysis: Analysis,
    /// Same order as `dump.drivers`. `None` when the file isn't on this PC.
    pub driver_files: Vec<Option<DriverFile>>,
    /// Crash address with the nearest exported function, when it can be resolved.
    pub crash_symbol: Option<String>,
}

impl CrashRecord {
    pub fn build(dump: CrashDump, locator: &DriverLocator) -> Self {
        let driver_files: Vec<Option<DriverFile>> = if locator.available() {
            dump.drivers
                .iter()
                .map(|d| locator.lookup(&d.name, d.timestamp, d.size))
                .collect()
        } else {
            vec![None; dump.drivers.len()]
        };
        let lookup_ms = |name: &str| -> Option<bool> {
            dump.drivers
                .iter()
                .position(|d| d.name.eq_ignore_ascii_case(name))
                .and_then(|i| driver_files[i].as_ref())
                .map(|f| f.is_microsoft())
        };
        let analysis = analysis::analyze(&dump, &lookup_ms);
        let crash_symbol = analysis.crash_address.and_then(|a| {
            let (i, d) = dump.driver_at(a)?;
            let f = driver_files[i]
                .as_ref()
                .filter(|f| f.matches(d.timestamp, d.size))?;
            f.symbol_for((a - d.base) as u32)
                .map(|s| format!("{}!{s}", d.name))
        });
        CrashRecord {
            dump,
            analysis,
            driver_files,
            crash_symbol,
        }
    }

    pub fn time(&self) -> Option<DateTime<Utc>> {
        self.dump.crash_time.or(self.dump.file_modified)
    }

    pub fn time_local(&self) -> String {
        self.time()
            .map(|t| {
                t.with_timezone(&Local)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string()
            })
            .unwrap_or_else(|| "unknown".into())
    }

    pub fn code_hex(&self) -> String {
        format!("0x{:08X}", self.dump.bugcheck_code)
    }

    pub fn os_label(&self) -> String {
        dump::windows_version_name(self.dump.build, self.dump.product_type)
    }

    pub fn culprit_driver_index(&self) -> Option<usize> {
        match &self.analysis.culprit {
            Culprit::Driver(_) => self.analysis.suspects.first().and_then(|s| s.driver_index),
            _ => None,
        }
    }

    /// Driver file details for the likely culprit, if found on this PC.
    pub fn culprit_file(&self) -> Option<&DriverFile> {
        self.culprit_driver_index()
            .and_then(|i| self.driver_files[i].as_ref())
    }

    /// True when the culprit's file on this PC is a newer/different build
    /// than the one that crashed (the driver was updated since).
    pub fn culprit_updated_since(&self) -> Option<bool> {
        let i = self.culprit_driver_index()?;
        let d = &self.dump.drivers[i];
        let f = self.driver_files[i].as_ref()?;
        Some(!f.matches(d.timestamp, d.size))
    }

    /// A short plain-text summary suitable for pasting into a forum post.
    pub fn summary_text(&self) -> String {
        let a = &self.analysis;
        let mut s = String::new();
        s += &format!("Crash: {} ({})\n", a.bugcheck_name, self.code_hex());
        s += &format!("Time: {}\n", self.time_local());
        s += &format!(
            "Likely cause: {} (confidence: {})\n",
            a.culprit_label,
            a.confidence.label()
        );
        if !a.crash_address_text.is_empty() {
            s += &format!(
                "Crash address: {}\n",
                self.crash_symbol
                    .clone()
                    .unwrap_or_else(|| a.crash_address_text.clone())
            );
        }
        for p in &a.params {
            s += &format!(
                "  P{}: {}  {}{}\n",
                p.index + 1,
                self.dump.hex(p.value),
                p.label,
                p.meaning
                    .as_ref()
                    .map(|m| format!(" = {m}"))
                    .unwrap_or_default()
            );
        }
        s += &format!(
            "System: {}, {}, {} CPU(s)\n",
            self.os_label(),
            self.dump.arch.label(),
            self.dump.processors
        );
        if let Some(p) = &self.dump.process_name {
            s += &format!("Process: {p}\n");
        }
        s += &format!("File: {}\n", self.dump.file_name);
        s += &format!("\n{}\n", a.explanation);
        s
    }
}

pub struct LoadResult {
    pub records: Vec<CrashRecord>,
    pub errors: Vec<(PathBuf, String)>,
}

/// Collect dump files from a list of files and folders.
pub fn collect_paths(inputs: &[PathBuf]) -> Vec<PathBuf> {
    fn walk(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for f in entries {
            if f.is_dir() {
                // LiveKernelReports keeps dumps in sub-folders (WATCHDOG, USBHUB3, ...).
                if depth > 0 {
                    walk(&f, depth - 1, out);
                }
            } else if f.extension().is_some_and(|e| e.eq_ignore_ascii_case("dmp")) {
                out.push(f);
            }
        }
    }
    let mut out = Vec::new();
    for p in inputs {
        if p.is_dir() {
            walk(p, 2, &mut out);
        } else {
            out.push(p.clone());
        }
    }
    out.dedup();
    out
}

pub fn load_all(paths: &[PathBuf], locator: &DriverLocator) -> LoadResult {
    let mut records = Vec::new();
    let mut errors = Vec::new();
    for p in paths {
        match dump::load(p) {
            Ok(d) => records.push(CrashRecord::build(d, locator)),
            Err(e) => errors.push((p.clone(), e.to_string())),
        }
    }
    records.sort_by(|a, b| b.time().cmp(&a.time()));
    LoadResult { records, errors }
}

/// The folders Windows writes crash dumps to.
pub fn default_dump_locations() -> Vec<PathBuf> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut v = vec![root.join("Minidump")];
    let mem = root.join("MEMORY.DMP");
    if mem.is_file() {
        v.push(mem);
    }
    v.push(root.join("LiveKernelReports"));
    v.into_iter().filter(|p| p.exists()).collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct Group {
    pub key: String,
    pub bugcheck: String,
    pub culprit: String,
    pub count: usize,
    pub first: Option<DateTime<Utc>>,
    pub last: Option<DateTime<Utc>>,
    pub members: Vec<usize>,
}

/// Group crashes that share a stop code and likely cause.
pub fn group(records: &[CrashRecord]) -> Vec<Group> {
    let mut map: BTreeMap<String, Group> = BTreeMap::new();
    for (i, r) in records.iter().enumerate() {
        let g = map
            .entry(r.analysis.group_key.clone())
            .or_insert_with(|| Group {
                key: r.analysis.group_key.clone(),
                bugcheck: r.analysis.bugcheck_name.clone(),
                culprit: r.analysis.culprit_label.clone(),
                count: 0,
                first: None,
                last: None,
                members: Vec::new(),
            });
        g.count += 1;
        g.members.push(i);
        if let Some(t) = r.time() {
            g.first = Some(g.first.map_or(t, |f| f.min(t)));
            g.last = Some(g.last.map_or(t, |l| l.max(t)));
        }
    }
    let mut v: Vec<Group> = map.into_values().collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(b.last.cmp(&a.last)));
    v
}

pub fn path_display(p: &Path) -> String {
    p.display().to_string()
}
