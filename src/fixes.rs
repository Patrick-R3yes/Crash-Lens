//! "Try fixes": Windows repair tools matched to the likely cause of a crash.
//!
//! Nothing here runs by itself. The window shows each fix with what it does
//! and the exact command, asks for confirmation, and only then starts it.
//! Fixes that need administrator rights open in a visible console window
//! through the normal Windows permission (UAC) prompt, so the user sees
//! every step and its output.

use crate::analysis::Culprit;
use crate::bugcheck::Category;
use crate::record::CrashRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixId {
    RestorePoint,
    RepairSystemFiles,
    CheckDisk,
    MemoryTest,
    DeviceManager,
    FindDriverUpdate,
    ShowDriverFile,
    WindowsUpdate,
    InstalledApps,
    EventViewer,
    FastStartupOff,
    VerifierReset,
}

#[derive(Debug, Clone)]
pub struct Fix {
    pub id: FixId,
    pub title: String,
    /// Why it's suggested for this crash.
    pub why: String,
    /// What happens when it runs, in plain words.
    pub what: String,
    /// The command shown to the user (and run on Windows).
    pub command: String,
    pub needs_admin: bool,
    /// Changes Windows settings or files (a restore point is offered first).
    pub changes_system: bool,
    pub needs_restart: bool,
}

/// How a fix is started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Launch {
    /// Elevated, visible console running these cmd.exe commands.
    AdminConsole(String),
    /// Open a program, settings page or folder without elevation.
    Open(Vec<String>),
    /// Open a web page in the browser.
    Url(String),
}

const RESTORE_POINT_CMD: &str = "powershell -NoProfile -Command \"Checkpoint-Computer -Description 'CrashLens before fixes' -RestorePointType MODIFY_SETTINGS\"";

fn system_drive() -> String {
    std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())
}

impl Fix {
    fn new(id: FixId, why: &str) -> Fix {
        let drive = system_drive();
        let (title, what, command, admin, changes, restart) = match id {
            FixId::RestorePoint => (
                "Create a restore point",
                "Saves a restore point so you can undo driver or system changes later from System Restore. Windows makes at most one every 24 hours by default.",
                RESTORE_POINT_CMD.to_string(),
                true,
                false,
                false,
            ),
            FixId::RepairSystemFiles => (
                "Repair Windows system files",
                "Checks Windows' own files and replaces damaged ones (sfc), then repairs the component store they come from (DISM). Takes 10 to 30 minutes and may download files from Windows Update.",
                "sfc /scannow & DISM /Online /Cleanup-Image /RestoreHealth".to_string(),
                true,
                true,
                false,
            ),
            FixId::CheckDisk => (
                "Check the system drive for errors",
                "Scans the drive for file system errors while Windows keeps running. This scan only reports; it doesn't change anything.",
                format!("chkdsk {drive} /scan"),
                true,
                false,
                false,
            ),
            FixId::MemoryTest => (
                "Test the memory (RAM)",
                "Opens Windows Memory Diagnostic. It asks whether to restart now or test at the next start, so nothing restarts without your say. Results show after Windows starts again.",
                "mdsched.exe".to_string(),
                false,
                false,
                true,
            ),
            FixId::DeviceManager => (
                "Open Device Manager",
                "Opens Device Manager so you can find the device that uses this driver, then choose Roll Back Driver, Update driver or Uninstall device.",
                "devmgmt.msc".to_string(),
                false,
                false,
                false,
            ),
            FixId::FindDriverUpdate => (
                "Find a newer driver",
                "Searches the web for the latest version of this driver. Download it from the device or PC maker's own site.",
                String::new(),
                false,
                false,
                false,
            ),
            FixId::ShowDriverFile => (
                "Show the driver file",
                "Opens the folder that holds this driver file, so you can check its details (right-click, Properties).",
                String::new(),
                false,
                false,
                false,
            ),
            FixId::WindowsUpdate => (
                "Check Windows Update",
                "Opens Windows Update. Also look under Advanced options, Optional updates for driver updates.",
                "ms-settings:windowsupdate".to_string(),
                false,
                false,
                false,
            ),
            FixId::InstalledApps => (
                "Review recently installed apps",
                "Opens the installed apps list. Sort by install date and uninstall anything added just before the crashes started (antivirus, VPN, RGB or fan tools, anti-cheat).",
                "ms-settings:appsfeatures".to_string(),
                false,
                false,
                false,
            ),
            FixId::EventViewer => (
                "Look for hardware errors in Event Viewer",
                "Opens Event Viewer. Under Windows Logs, System, look for WHEA-Logger entries; they name the part (CPU, memory, PCIe) that reported the error.",
                "eventvwr.msc".to_string(),
                false,
                false,
                false,
            ),
            FixId::FastStartupOff => (
                "Turn off Fast Startup",
                "Fast Startup can leave drivers in a bad state after shutdown. This turns it off; you can turn it back on in Control Panel, Power Options, 'Choose what the power buttons do'.",
                "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\" /v HiberbootEnabled /t REG_DWORD /d 0 /f".to_string(),
                true,
                true,
                false,
            ),
            FixId::VerifierReset => (
                "Turn off Driver Verifier",
                "Driver Verifier deliberately crashes the PC when a driver breaks the rules. Once you've found the driver, turn it off so normal use doesn't keep crashing. Takes effect after a restart.",
                "verifier /reset".to_string(),
                true,
                true,
                true,
            ),
        };
        Fix {
            id,
            title: title.to_string(),
            why: why.to_string(),
            what: what.to_string(),
            command,
            needs_admin: admin,
            changes_system: changes,
            needs_restart: restart,
        }
    }

    /// How to start this fix. `restore_point_first` adds a restore point to
    /// admin fixes that change the system.
    pub fn launch(&self, rec: &CrashRecord, restore_point_first: bool) -> Option<Launch> {
        Some(match self.id {
            FixId::RestorePoint
            | FixId::RepairSystemFiles
            | FixId::CheckDisk
            | FixId::FastStartupOff
            | FixId::VerifierReset => {
                let mut steps = vec![format!("title CrashLens - {}", self.title)];
                if restore_point_first && self.changes_system && self.id != FixId::RestorePoint {
                    steps.push("echo Creating a restore point first...".into());
                    steps.push(RESTORE_POINT_CMD.into());
                }
                steps.push(format!("echo Running: {}", self.title));
                steps.push(self.command.clone());
                steps.push("echo.".into());
                if self.needs_restart {
                    steps.push("echo Finished. Restart Windows for this to take effect. You can close this window.".into());
                } else {
                    steps.push("echo Finished. You can close this window.".into());
                }
                Launch::AdminConsole(steps.join(" & "))
            }
            FixId::MemoryTest => Launch::Open(vec!["mdsched.exe".into()]),
            FixId::DeviceManager => Launch::Open(vec!["mmc.exe".into(), "devmgmt.msc".into()]),
            FixId::EventViewer => Launch::Open(vec!["mmc.exe".into(), "eventvwr.msc".into()]),
            FixId::WindowsUpdate | FixId::InstalledApps => {
                Launch::Open(vec!["explorer.exe".into(), self.command.clone()])
            }
            FixId::FindDriverUpdate => {
                let name = culprit_driver(rec)?;
                let company = rec
                    .culprit_file()
                    .and_then(|f| f.company.clone())
                    .unwrap_or_default();
                let q = format!("{name} {company} driver download");
                Launch::Url(format!(
                    "https://www.bing.com/search?q={}",
                    url_encode(q.trim())
                ))
            }
            FixId::ShowDriverFile => {
                let f = rec.culprit_file()?;
                Launch::Open(vec![
                    "explorer.exe".into(),
                    format!("/select,{}", f.path.display()),
                ])
            }
        })
    }
}

fn culprit_driver(rec: &CrashRecord) -> Option<String> {
    match &rec.analysis.culprit {
        Culprit::Driver(_) => rec
            .culprit_driver_index()
            .map(|i| rec.dump.drivers[i].name.clone()),
        _ => None,
    }
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b' ' => "+".into(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Fixes that fit this crash, most useful first.
pub fn suggest(rec: &CrashRecord) -> Vec<Fix> {
    use FixId::*;
    let a = &rec.analysis;
    let code = rec.dump.bugcheck_code & 0x0FFF_FFFF;
    let driver = culprit_driver(rec);
    let third_party = a
        .suspects
        .first()
        .is_some_and(|s| s.tier == crate::analysis::Tier::ThirdParty)
        && driver.is_some();
    let mut out: Vec<Fix> = Vec::new();
    let mut add = |id: FixId, why: &str| {
        if !out.iter().any(|f| f.id == id) {
            out.push(Fix::new(id, why));
        }
    };

    if a.category == Category::Manual {
        return out;
    }

    let verifier_codes = [0xC4, 0xC1, 0xC9, 0xD5, 0xD6, 0xE6];
    if verifier_codes.contains(&code) {
        add(
            VerifierReset,
            "This crash came from Driver Verifier, which only runs when someone turned it on.",
        );
    }

    if let Some(d) = &driver {
        if third_party {
            let why = format!("{d} is the likely cause.");
            add(FindDriverUpdate, &why);
            add(DeviceManager, &why);
            if rec.culprit_file().is_some() {
                add(ShowDriverFile, &why);
            }
        }
    }

    match a.category {
        Category::Hardware => {
            add(
                EventViewer,
                "Hardware errors are logged with details about the part that failed.",
            );
            add(
                MemoryTest,
                "Faulty RAM is a common cause of hardware-type crashes.",
            );
            add(CheckDisk, "Rules out disk problems.");
        }
        Category::Memory | Category::Corruption => {
            add(
                MemoryTest,
                "Damaged memory structures often come from faulty RAM.",
            );
            add(
                RepairSystemFiles,
                "Damaged Windows files can cause memory corruption crashes.",
            );
        }
        Category::Storage | Category::FileSystem => {
            add(
                CheckDisk,
                "This stop code often comes from disk or file system errors.",
            );
            add(
                RepairSystemFiles,
                "Repairs Windows files that a disk problem may have damaged.",
            );
            add(MemoryTest, "Bad RAM can also cause read errors.");
        }
        Category::Power => {
            add(
                FastStartupOff,
                "Sleep and shutdown problems are often linked to Fast Startup.",
            );
            add(
                DeviceManager,
                "Update or roll back the driver for the device that failed to change power state.",
            );
            add(
                WindowsUpdate,
                "Chipset and power-management updates often fix this.",
            );
        }
        Category::Graphics => {
            add(
                WindowsUpdate,
                "Graphics fixes often come through Windows Update.",
            );
            add(DeviceManager, "Roll back or update the graphics driver.");
        }
        Category::System => {
            add(
                RepairSystemFiles,
                "This stop code often comes from damaged Windows files.",
            );
            add(
                CheckDisk,
                "Rules out disk problems behind the damaged files.",
            );
        }
        _ => {}
    }

    if matches!(
        a.category,
        Category::Driver | Category::Corruption | Category::Graphics | Category::Unknown
    ) {
        add(
            WindowsUpdate,
            "Driver and Windows fixes often arrive through Windows Update.",
        );
        add(
            InstalledApps,
            "Security, VPN, overclocking and anti-cheat apps install kernel drivers that commonly cause this.",
        );
        add(RepairSystemFiles, "Rules out damaged Windows files.");
        add(MemoryTest, "Bad RAM can make any driver look guilty.");
    }

    // Offer a restore point whenever something on the list changes the system.
    if out.iter().any(|f| f.changes_system) {
        out.insert(
            0,
            Fix::new(
                RestorePoint,
                "Lets you undo the changes below if something goes wrong.",
            ),
        );
    }
    out
}

/// Start a fix. Only does something on Windows.
pub fn run(launch: &Launch) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        match launch {
            Launch::AdminConsole(cmdline) => {
                let script = format!(
                    "Start-Process -FilePath cmd.exe -ArgumentList '/k {}' -Verb RunAs",
                    cmdline.replace('\'', "''")
                );
                std::process::Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-EncodedCommand",
                        &encode_powershell(&script),
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status()
                    .map_err(|e| e.to_string())
                    .and_then(|s| {
                        if s.success() {
                            Ok(())
                        } else {
                            Err(
                                "the permission prompt was cancelled or the command couldn't start"
                                    .into(),
                            )
                        }
                    })
            }
            Launch::Open(args) => std::process::Command::new(&args[0])
                .args(&args[1..])
                .spawn()
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Launch::Url(_) => Err("open URLs through the window".into()),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = launch;
        Err("fix tools only run on Windows".into())
    }
}

/// PowerShell -EncodedCommand takes base64 of UTF-16LE text; this avoids
/// any quoting problems with the command line.
pub fn encode_powershell(script: &str) -> String {
    let bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}
