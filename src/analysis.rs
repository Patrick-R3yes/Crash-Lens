//! Works out which driver most likely caused a crash, and explains why.
//!
//! BlueScreenView-style tools take the first driver they find on the stack,
//! which very often blames ntoskrnl.exe or hal.dll (they are on nearly every
//! stack). Here each piece of evidence is weighted: the bug check parameter
//! that Windows documents as "address of the failing code" counts most, then
//! the exception address and instruction pointer, then stack mentions with
//! earlier frames counting more. Core Windows modules are discounted, and
//! hardware-type stop codes are reported as likely hardware.

use crate::bugcheck::{self, BugCheckInfo, Category};
use crate::dump::CrashDump;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, PartialOrd, Ord)]
pub enum Tier {
    /// Kernel and HAL: present on nearly every stack.
    Core,
    /// Other Windows components: sometimes guilty, often just passing work along.
    Windows,
    ThirdParty,
}

impl Tier {
    fn weight(self) -> f32 {
        match self {
            Tier::Core => 0.15,
            Tier::Windows => 0.5,
            Tier::ThirdParty => 1.0,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Tier::Core => "Windows kernel",
            Tier::Windows => "Windows component",
            Tier::ThirdParty => "Third-party",
        }
    }
}

const CORE: &[&str] = &[
    "ntoskrnl.exe",
    "ntkrnlmp.exe",
    "ntkrnlpa.exe",
    "ntkrpamp.exe",
    "ntkrla57.exe",
    "hal.dll",
    "halmacpi.dll",
    "halacpi.dll",
    "halaacpi.dll",
    "kdcom.dll",
    "kd.dll",
    "werkernel.sys",
    "pshed.dll",
    "clfs.sys",
    "ci.dll",
    "securekernel.exe",
    "skci.dll",
];

const WINDOWS: &[&str] = &[
    "wdf01000.sys",
    "wdfldr.sys",
    "ndis.sys",
    "netio.sys",
    "tcpip.sys",
    "afd.sys",
    "fltmgr.sys",
    "storport.sys",
    "ataport.sys",
    "classpnp.sys",
    "disk.sys",
    "partmgr.sys",
    "volmgr.sys",
    "volmgrx.sys",
    "volsnap.sys",
    "ntfs.sys",
    "refs.sys",
    "fastfat.sys",
    "exfat.sys",
    "fileinfo.sys",
    "wof.sys",
    "cng.sys",
    "ksecdd.sys",
    "ksecpkg.sys",
    "acpi.sys",
    "pci.sys",
    "msrpc.sys",
    "win32k.sys",
    "win32kbase.sys",
    "win32kfull.sys",
    "win32kns.sys",
    "dxgkrnl.sys",
    "dxgmms1.sys",
    "dxgmms2.sys",
    "watchdog.sys",
    "usbport.sys",
    "usbhub.sys",
    "usbhub3.sys",
    "usbxhci.sys",
    "ucx01000.sys",
    "hidclass.sys",
    "hidusb.sys",
    "kbdclass.sys",
    "mouclass.sys",
    "stornvme.sys",
    "storahci.sys",
    "msahci.sys",
    "pdc.sys",
    "intelppm.sys",
    "amdppm.sys",
    "processr.sys",
    "spaceport.sys",
    "mountmgr.sys",
    "rdyboost.sys",
    "fvevol.sys",
    "iorate.sys",
    "ks.sys",
    "portcls.sys",
    "hdaudbus.sys",
    "hdaudio.sys",
    "wmilib.sys",
    "wd.sys",
    "wdfilter.sys",
    "wdboot.sys",
    "wdnisdrv.sys",
    "netbt.sys",
    "http.sys",
    "mrxsmb.sys",
    "mrxsmb20.sys",
    "rdbss.sys",
    "srv2.sys",
    "srvnet.sys",
    "nsiproxy.sys",
    "wfplwfs.sys",
    "fwpkclnt.sys",
    "vmbus.sys",
    "storvsc.sys",
    "hvsocket.sys",
    "bam.sys",
    "cldflt.sys",
    "bindflt.sys",
    "luafv.sys",
    "npfs.sys",
    "msfs.sys",
    "cdrom.sys",
    "basicdisplay.sys",
    "basicrender.sys",
    "monitor.sys",
    "dxgkrnl.sys",
    "tpm.sys",
    "acpiex.sys",
    "msisadrv.sys",
    "vdrvroot.sys",
    "pcw.sys",
    "tm.sys",
    "cmimcext.sys",
    "ntosext.sys",
    "storqosflt.sys",
    "bthport.sys",
    "bthusb.sys",
    "wpprecorder.sys",
    "mssecflt.sys",
];

/// How a driver is classified. `is_microsoft` comes from the driver file's
/// version info when it can be read on this PC.
pub fn tier_of(name: &str, is_microsoft: Option<bool>) -> Tier {
    let l = name.to_ascii_lowercase();
    if CORE.contains(&l.as_str()) {
        Tier::Core
    } else if WINDOWS.contains(&l.as_str()) || is_microsoft == Some(true) {
        Tier::Windows
    } else {
        Tier::ThirdParty
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StackHit {
    pub stack_addr: u64,
    pub value: u64,
    pub module: String,
    pub offset: u64,
    pub driver_index: Option<usize>,
    pub unloaded: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Suspect {
    pub name: String,
    pub score: f32,
    pub tier: Tier,
    pub unloaded: bool,
    pub driver_index: Option<usize>,
    pub reasons: Vec<String>,
    pub stack_mentions: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, PartialOrd, Ord, Hash)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "Low",
            Confidence::Medium => "Medium",
            Confidence::High => "High",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub enum Culprit {
    Driver(String),
    Hardware,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParamNote {
    pub index: usize,
    pub label: String,
    pub value: u64,
    pub meaning: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub bugcheck_name: String,
    pub category: Category,
    #[serde(skip)]
    pub info: &'static BugCheckInfo,
    pub culprit: Culprit,
    pub culprit_label: String,
    pub confidence: Confidence,
    pub explanation: String,
    pub suspects: Vec<Suspect>,
    pub crash_address: Option<u64>,
    pub crash_address_text: String,
    pub params: Vec<ParamNote>,
    pub stack_hits: Vec<StackHit>,
    pub group_key: String,
}

/// Scan the saved stack for values that point into a driver or unloaded driver.
pub fn scan_stack(dump: &CrashDump) -> Vec<StackHit> {
    let Some(base) = dump.stack_base else {
        return Vec::new();
    };
    let ps = dump.ptr_size();
    let mut hits = Vec::new();
    for (i, chunk) in dump.stack.chunks_exact(ps).enumerate() {
        let value = if ps == 8 {
            u64::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u32::from_le_bytes(chunk.try_into().unwrap()) as u64
        };
        if value == 0 || !dump.is_kernel_address(value) {
            continue;
        }
        let stack_addr = base + (i * ps) as u64;
        if let Some((idx, d)) = dump.driver_at(value) {
            hits.push(StackHit {
                stack_addr,
                value,
                module: d.name.clone(),
                offset: value - d.base,
                driver_index: Some(idx),
                unloaded: false,
            });
        } else if let Some(u) = dump.unloaded_at(value) {
            hits.push(StackHit {
                stack_addr,
                value,
                module: u.name.clone(),
                offset: value - u.start,
                driver_index: None,
                unloaded: true,
            });
        }
    }
    hits
}

struct Acc {
    name: String,
    points: f32,
    reasons: Vec<String>,
    unloaded: bool,
    driver_index: Option<usize>,
    stack_mentions: usize,
    first_stack_rank: Option<usize>,
}

/// Analyse one dump. `is_microsoft` answers whether a driver file is
/// Microsoft's, when that can be checked on this PC.
pub fn analyze(dump: &CrashDump, is_microsoft: &dyn Fn(&str) -> Option<bool>) -> Analysis {
    let info = bugcheck::lookup(dump.bugcheck_code);
    let hits = scan_stack(dump);
    let mut acc: HashMap<String, Acc> = HashMap::new();

    let add = |dump: &CrashDump,
               addr: u64,
               pts: f32,
               why: String,
               acc: &mut HashMap<String, Acc>|
     -> bool {
        let (name, idx, unloaded) = if let Some((i, d)) = dump.driver_at(addr) {
            (d.name.clone(), Some(i), false)
        } else if let Some(u) = dump.unloaded_at(addr) {
            (u.name.clone(), None, true)
        } else {
            return false;
        };
        let e = acc.entry(name.to_ascii_lowercase()).or_insert(Acc {
            name: name.clone(),
            points: 0.0,
            reasons: Vec::new(),
            unloaded,
            driver_index: idx,
            stack_mentions: 0,
            first_stack_rank: None,
        });
        e.points += pts;
        if !why.is_empty() {
            e.reasons.push(why);
        }
        true
    };

    // Bug check parameters.
    let mut used_code_addr = None;
    for (i, &p) in dump.params.iter().enumerate() {
        if p == 0 || !dump.is_kernel_address(p) {
            continue;
        }
        if info.code_param == Some(i) {
            let unloaded_note = if dump.driver_at(p).is_none() && dump.unloaded_at(p).is_some() {
                " (a driver that had already been unloaded)"
            } else {
                ""
            };
            if add(
                dump,
                p,
                10.0,
                format!(
                    "Bug check parameter {} is the address of the failing code, and it's inside this driver{unloaded_note}.",
                    i + 1
                ),
                &mut acc,
            ) {
                used_code_addr = Some(p);
            }
        } else if dump.unloaded_at(p).is_some() && dump.driver_at(p).is_none() {
            add(
                dump,
                p,
                8.0,
                format!(
                    "Bug check parameter {} points into this driver after it was unloaded.",
                    i + 1
                ),
                &mut acc,
            );
        } else {
            add(
                dump,
                p,
                2.5,
                format!("Bug check parameter {} points into this driver.", i + 1),
                &mut acc,
            );
        }
    }

    // Exception record.
    if let Some(e) = &dump.exception
        && e.address != 0
        && Some(e.address) != used_code_addr
    {
        add(
            dump,
            e.address,
            6.0,
            "The exception happened inside this driver.".into(),
            &mut acc,
        );
    }

    // Instruction pointer.
    let ip = dump.context.as_ref().map(|c| c.ip);
    if let Some(ip) = ip
        && Some(ip) != used_code_addr
    {
        add(
            dump,
            ip,
            4.0,
            "The processor was running this driver's code when Windows stopped.".into(),
            &mut acc,
        );
    }

    // Stack mentions: earlier (closer to the crash) count more.
    for (rank, h) in hits.iter().enumerate() {
        let pts = 3.0 / (1.0 + rank as f32 / 4.0);
        let key = h.module.to_ascii_lowercase();
        add(dump, h.value, pts, String::new(), &mut acc);
        if let Some(e) = acc.get_mut(&key) {
            e.stack_mentions += 1;
            e.first_stack_rank.get_or_insert(rank);
        }
    }

    let mut suspects: Vec<Suspect> = acc
        .into_values()
        .map(|mut a| {
            if a.stack_mentions > 0 {
                let first = a.first_stack_rank.unwrap_or(0) + 1;
                a.reasons.push(format!(
                    "Found {} time{} on the crashing thread's stack (first at entry {first}).",
                    a.stack_mentions,
                    if a.stack_mentions == 1 { "" } else { "s" }
                ));
            }
            let tier = if a.unloaded {
                Tier::ThirdParty
            } else {
                tier_of(&a.name, is_microsoft(&a.name))
            };
            let name = match (a.unloaded, a.driver_index) {
                (true, _) => {
                    let truncated = dump
                        .unloaded
                        .iter()
                        .any(|u| u.name == a.name && u.name_truncated);
                    if truncated {
                        format!("{}…", a.name)
                    } else {
                        a.name.clone()
                    }
                }
                _ => a.name.clone(),
            };
            Suspect {
                score: a.points * tier.weight(),
                name,
                tier,
                unloaded: a.unloaded,
                driver_index: a.driver_index,
                reasons: a.reasons,
                stack_mentions: a.stack_mentions,
            }
        })
        .collect();

    suspects.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    // Verdict
    let top = suspects.first();
    let top_score = top.map(|s| s.score).unwrap_or(0.0);
    let second = suspects.get(1).map(|s| s.score).unwrap_or(0.0);
    let mut confidence = if top_score >= 8.0 && (second == 0.0 || top_score / second >= 2.0) {
        Confidence::High
    } else if top_score >= 3.0 && (second == 0.0 || top_score / second >= 1.3) {
        Confidence::Medium
    } else {
        Confidence::Low
    };

    let third_party_strong = top.is_some_and(|s| s.tier == Tier::ThirdParty && s.score >= 8.0);
    let (culprit, culprit_label, explanation) = if info.hardware_first && !third_party_strong {
        confidence = if info.category == Category::Hardware {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        let driver_note = match top {
            Some(s) if s.tier == Tier::ThirdParty => {
                format!(" {} also shows up, so it's worth updating too.", s.name)
            }
            _ => String::new(),
        };
        (
            Culprit::Hardware,
            "Likely hardware".to_string(),
            format!(
                "{} is usually caused by hardware or settings (RAM, CPU, overclocking, power, firmware) rather than one driver.{driver_note}",
                info.name
            ),
        )
    } else if info.category == Category::Manual {
        confidence = Confidence::High;
        (
            Culprit::Unknown,
            "Triggered on purpose".to_string(),
            info.summary.to_string(),
        )
    } else if let Some(s) = top {
        let label = if s.unloaded {
            format!("{} (unloaded)", s.name)
        } else {
            s.name.clone()
        };
        let mut ex = match s.tier {
            Tier::ThirdParty => format!("{label} is the most likely cause."),
            Tier::Windows => format!(
                "{label} is a Windows component. It is where the crash surfaced, but a third-party driver or hardware problem often sets it off."
            ),
            Tier::Core => format!(
                "Only the Windows kernel ({label}) could be identified. That usually means the real cause left no trace in the small dump; RAM tests or Driver Verifier can help narrow it down."
            ),
        };
        if s.tier == Tier::Core {
            confidence = Confidence::Low;
        }
        if let Some(r) = s.reasons.first() {
            ex.push(' ');
            ex.push_str(r);
        }
        (Culprit::Driver(label.clone()), label, ex)
    } else {
        confidence = Confidence::Low;
        (
            Culprit::Unknown,
            "Not identified".to_string(),
            "No driver could be singled out from this dump.".to_string(),
        )
    };

    // Crash address: the failing code address if known, else exception / IP.
    let crash_address = used_code_addr
        .or_else(|| {
            dump.exception
                .as_ref()
                .map(|e| e.address)
                .filter(|a| dump.driver_at(*a).is_some())
        })
        .or(ip);
    let crash_address_text = crash_address
        .map(|a| dump.format_address(a))
        .unwrap_or_default();

    let params = dump
        .params
        .iter()
        .enumerate()
        .map(|(i, &v)| ParamNote {
            index: i,
            label: if info.params[i].is_empty() {
                format!("Parameter {}", i + 1)
            } else {
                info.params[i].to_string()
            },
            value: v,
            meaning: param_meaning(dump, info, i, v),
        })
        .collect();

    let group_key = format!(
        "{}|{}",
        bugcheck::display_name(dump.bugcheck_code),
        match &culprit {
            Culprit::Driver(n) => n.to_ascii_lowercase(),
            Culprit::Hardware => "hardware".into(),
            Culprit::Unknown => "unknown".into(),
        }
    );

    Analysis {
        bugcheck_name: bugcheck::display_name(dump.bugcheck_code),
        category: info.category,
        info,
        culprit,
        culprit_label,
        confidence,
        explanation,
        suspects,
        crash_address,
        crash_address_text,
        params,
        stack_hits: hits,
        group_key,
    }
}

fn param_meaning(dump: &CrashDump, info: &BugCheckInfo, i: usize, v: u64) -> Option<String> {
    let label = info.params[i];
    if label.starts_with("Exception code") {
        return Some(match bugcheck::exception_name(v as u32) {
            Some(n) => format!("0x{:08X}: {n}", v as u32),
            None => format!("0x{:08X}", v as u32),
        });
    }
    if label.starts_with("Error status") {
        return bugcheck::exception_name(v as u32).map(|n| n.to_string());
    }
    if label.starts_with("IRQL") {
        let name = match v {
            0 => "PASSIVE_LEVEL",
            1 => "APC_LEVEL",
            2 => "DISPATCH_LEVEL",
            _ => "device interrupt level or higher",
        };
        return Some(format!("{v} ({name})"));
    }
    if label.starts_with("Operation (0 read, 1 write") {
        return Some(
            match v {
                0 => "read",
                1 => "write",
                8 => "execute",
                _ => return Some(format!("{v}")),
            }
            .to_string(),
        );
    }
    if label.starts_with("Operation (0 read, 2 write") {
        return Some(
            match v {
                0 => "read",
                1 | 2 => "write",
                10 => "execute",
                _ => return Some(format!("{v}")),
            }
            .to_string(),
        );
    }
    if dump.is_kernel_address(v) && (dump.driver_at(v).is_some() || dump.unloaded_at(v).is_some()) {
        return Some(dump.format_address(v));
    }
    None
}
